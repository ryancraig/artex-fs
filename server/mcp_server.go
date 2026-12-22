package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

// This file implements Lantern's MCP server: a stateless Streamable HTTP endpoint, /mcp, that
// exposes the allowlisted tools in mcp_server_tools.go to external agents. It supports only
// initialize / ping / tools/list / tools/call, always answers with application/json, opens no
// SSE stream and keeps no session.
//
// In standalone mode, authentication accepts access tokens only (Authorization: Bearer
// lantern_mcp_...). In ACP mode, it accepts only the JWT that Oathkeeper signs, and keto-cue decides
// each tool (mcp_acp.go, ADR-0013). /mcp does not go through the HTTP Basic Auth gate. It does not
// accept the administrator JWT. A request has a single Authorization header, so an external client
// cannot send both Basic credentials and a Bearer token.

const (
	mcpEndpointPath = "/mcp"
	mcpMaxBodyBytes = 1 << 20
	mcpCallTimeout  = 2 * time.Minute
	mcpAuditArgsMax = 2000
	mcpAuditResMax  = 500
)

// mcpProtocolVersions gives the protocol revisions that this server can speak, newest first.
// The server answers all of them in the same way, because it has only the tools capability.
func mcpProtocolVersions() []string {
	versions := []string{"2025-06-18", "2025-03-26", "2024-11-05"}
	assert.That(len(versions) > 0, "the server must speak at least one protocol version")
	return versions
}

// JSON-RPC error codes.
const (
	rpcParseError     = -32700
	rpcInternalError  = -32603
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
)

// mcpStore is the storage that the endpoint itself needs. *db.DB satisfies it.
type mcpStore interface {
	GetBool(key string, def bool) bool
	GetSetting(key string) (string, bool, error)
	APITokenByHash(hash string) (*db.APIToken, error)
	TouchAPIToken(id int64) error
	InsertMCPAudit(e db.MCPAuditEntry) error
}

func (s *Server) mcpStore() mcpStore {
	assert.That(s != nil, "server must not be nil")
	if s.mcpStoreOverride != nil {
		return s.mcpStoreOverride
	}
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg
}

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpRPCError    `json:"error,omitempty"`
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	assert.That(w != nil, "writer must not be nil")
	assert.That(len(id) > 0, "a result must answer a request id")
	writeJSON(w, http.StatusOK, mcpRPCResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func writeMCPError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	assert.That(w != nil, "writer must not be nil")
	assert.That(code < 0 && msg != "", "a JSON-RPC error must have a negative code and a message")
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, status, mcpRPCResponse{JSONRPC: "2.0", ID: id, Error: &mcpRPCError{Code: code, Message: msg}})
}

// mcpOriginAllowed rejects cross-origin browser requests (DNS rebind attacks and
// drive-by pages). Non-browser MCP clients send no Origin header.
func mcpOriginAllowed(r *http.Request) bool {
	assert.That(r != nil, "request must not be nil")
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// mcpBearerToken reads the access token. It accepts only the Authorization header:
// with cookies and query strings, a browser or a logged URL can carry the token.
func mcpBearerToken(r *http.Request) string {
	assert.That(r != nil, "request must not be nil")
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func mcpRemoteAddr(r *http.Request) string {
	assert.That(r != nil, "request must not be nil")
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	w.Header().Set("Cache-Control", "no-store")
	store := s.mcpStore()
	if store == nil || !store.GetBool(db.SettingMCPServerEnabled, false) {
		// Indistinguishable from an unknown path while the feature is off.
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	client, clientKnown, allowed := checkMCPSource(w, r, store)
	if !allowed {
		return
	}
	ctx, token, authErr := s.authenticateMCPCaller(r.Context(), store, r)
	if authErr != "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="lantern-mcp"`)
		writeErr(w, http.StatusUnauthorized, authErr)
		return
	}
	if r.Method != http.MethodPost {
		// No server-initiated stream and no session to delete.
		w.Header().Set("Allow", http.MethodPost)
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	req, ok := readMCPRequest(w, r)
	if !ok {
		return
	}
	// Notifications and client responses carry no id (or no method) and get no body.
	if len(req.ID) == 0 || bytes.Equal(req.ID, []byte("null")) || req.Method == "" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		writeMCPInitialize(w, req, s.buildVersion())
	case "ping":
		writeMCPResult(w, req.ID, map[string]any{})
	case "tools/list":
		s.serveMCPToolList(ctx, w, token, req.ID)
	case "tools/call":
		remote := mcpRemoteAddr(r)
		if clientKnown {
			remote = client.String()
		}
		s.serveMCPToolCall(ctx, w, store, token, req, remote)
	default:
		writeMCPError(w, http.StatusOK, req.ID, rpcMethodNotFound, "method not found: "+req.Method)
	}
}

// checkMCPSource checks the source allowlist and the Origin of a /mcp request, and
// writes the error when it refuses the request. The allowlist comes first: a source
// that is not allowed learns nothing about tokens. A configuration that the server
// cannot read refuses the request.
func checkMCPSource(w http.ResponseWriter, r *http.Request, store mcpStore) (client netip.Addr, clientKnown, allowed bool) {
	assert.That(w != nil && r != nil && store != nil, "writer, request, and store must not be nil")
	_, access, err := loadMCPAccess(store)
	if err != nil {
		log.Printf("[mcp-server] failed to read the source allowlist: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "access configuration unavailable")
		return client, false, false
	}
	client, clientKnown = access.clientAddr(r)
	if !access.permits(client, clientKnown) {
		log.Printf("[mcp-server] rejected source %s outside the allowlist", client)
		writeErr(w, http.StatusForbidden, fmt.Sprintf("source address %s is not allowed", client))
		return client, clientKnown, false
	}
	if !mcpOriginAllowed(r) {
		writeErr(w, http.StatusForbidden, "origin not allowed")
		return client, clientKnown, false
	}
	return client, clientKnown, true
}

// readMCPRequest reads and checks the JSON-RPC request in the body. It writes the
// JSON-RPC error and gives ok=false when the body is not a valid single request.
func readMCPRequest(w http.ResponseWriter, r *http.Request) (req mcpRPCRequest, ok bool) {
	assert.That(w != nil && r != nil, "writer and request must not be nil")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpMaxBodyBytes))
	if err != nil {
		writeMCPError(w, http.StatusRequestEntityTooLarge, nil, rpcInvalidRequest, "request body too large")
		return req, false
	}
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		writeMCPError(w, http.StatusBadRequest, nil, rpcInvalidRequest, "batch requests are not supported")
		return req, false
	}
	if !json.Valid(body) {
		writeMCPError(w, http.StatusBadRequest, nil, rpcParseError, "parse error")
		return req, false
	}
	v, err := cueschema.Shared()
	if err != nil {
		log.Printf("[mcp-server] schema validator: %v", err)
		writeMCPError(w, http.StatusServiceUnavailable, nil, rpcInternalError, "the contract validator is not available")
		return req, false
	}
	if err := v.Verify("#MCPRPCRequest", body, &req); err != nil {
		writeMCPError(w, http.StatusBadRequest, nil, rpcInvalidRequest, err.Error())
		return req, false
	}
	if req.JSONRPC != "2.0" {
		writeMCPError(w, http.StatusBadRequest, req.ID, rpcInvalidRequest, "jsonrpc must be \"2.0\"")
		return req, false
	}
	return req, true
}

// writeMCPInitialize answers initialize. It agrees to the protocol version of the
// client when the server can speak it, else it offers the newest version.
func writeMCPInitialize(w http.ResponseWriter, req mcpRPCRequest, buildVersion string) {
	assert.That(w != nil, "writer must not be nil")
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		p.ProtocolVersion = "" // params that do not decode get the newest version
	}
	versions := mcpProtocolVersions()
	version := versions[0]
	for _, v := range versions {
		if v == p.ProtocolVersion {
			version = v
		}
	}
	writeMCPResult(w, req.ID, map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "lantern", "title": "Lantern", "version": buildVersion},
		"instructions":    mcpInstructions,
	})
}

// authenticateMCPCaller checks the caller of /mcp: the Oathkeeper JWT in ACP
// mode, else an access token of Lantern. A non-empty message means reject.
// ctx is the request context; in ACP mode, the result context also has the principal.
func (s *Server) authenticateMCPCaller(ctx context.Context, store mcpStore, r *http.Request) (callerCtx context.Context, token *db.APIToken, reject string) {
	assert.That(s != nil && ctx != nil && r != nil, "server, context, and request must not be nil")
	if s.mcpACP != nil {
		return s.authenticateMCPACP(r)
	}
	token, reject = s.authenticateMCP(store, r)
	return ctx, token, reject
}

// serveMCPToolList answers tools/list with the tools that the caller may call.
func (s *Server) serveMCPToolList(ctx context.Context, w http.ResponseWriter, token *db.APIToken, id json.RawMessage) {
	assert.That(s != nil && ctx != nil && w != nil, "server, context, and writer must not be nil")
	assert.That(token != nil, "an authenticated caller must have a token")
	out := make([]map[string]any, 0)
	for _, tool := range s.mcpTools() {
		if !token.HasScope(tool.Scope) {
			continue
		}
		permitted, err := s.mcpToolPermitted(ctx, tool.Name)
		if err != nil {
			writeMCPError(w, http.StatusOK, id, rpcInternalError, "the permission check failed")
			return
		}
		if !permitted {
			continue
		}
		schema, err := cueschema.ToolSchema("MCP", tool.Name)
		if err != nil {
			log.Printf("[mcp-server] tool schema: %v", err)
			writeMCPError(w, http.StatusOK, id, rpcInternalError, "the tool contracts are not available")
			return
		}
		out = append(out, map[string]any{
			"name":        tool.Name,
			"description": tool.Description,
			"inputSchema": schema,
			"annotations": map[string]any{
				"readOnlyHint":    tool.Scope == db.APIScopeRead,
				"destructiveHint": false,
			},
		})
	}
	writeMCPResult(w, id, map[string]any{"tools": out})
}

// authenticateMCP resolves the bearer token. A non-empty message means reject.
func (s *Server) authenticateMCP(store mcpStore, r *http.Request) (token *db.APIToken, reject string) {
	assert.That(s != nil && store != nil && r != nil, "server, store, and request must not be nil")
	plaintext := mcpBearerToken(r)
	if plaintext == "" {
		return nil, "missing access token: send Authorization: Bearer <token>"
	}
	if !strings.HasPrefix(plaintext, db.APITokenPrefix) {
		return nil, "invalid access token"
	}
	token, err := store.APITokenByHash(db.HashAPIToken(plaintext))
	if err != nil {
		log.Printf("[mcp-server] token lookup failed: %v", err)
		return nil, "access token could not be verified"
	}
	if token == nil {
		return nil, "invalid access token"
	}
	if !token.Usable(time.Now()) {
		return nil, "access token revoked or expired"
	}
	if err := store.TouchAPIToken(token.ID); err != nil {
		log.Printf("[mcp-server] failed to update the token last-used time: %v", err)
	}
	return token, ""
}

func (s *Server) serveMCPToolCall(ctx context.Context, w http.ResponseWriter, store mcpStore, token *db.APIToken, req mcpRPCRequest, remote string) {
	assert.That(s != nil && ctx != nil && w != nil, "server, context, and writer must not be nil")
	assert.That(store != nil && token != nil, "store and caller token must not be nil")
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
		writeMCPError(w, http.StatusOK, req.ID, rpcInvalidParams, "params.name is required")
		return
	}
	tool := s.findMCPTool(p.Name)
	if tool == nil {
		writeMCPError(w, http.StatusOK, req.ID, rpcInvalidParams, "unknown tool: "+p.Name)
		return
	}
	args := bytes.TrimSpace(p.Arguments)
	if len(args) == 0 || bytes.Equal(args, []byte("null")) {
		args = []byte("{}")
	}
	start := time.Now()
	delegator, agent := mcpAttribution(ctx)
	audit := db.MCPAuditEntry{
		TokenID: token.ID, TokenName: token.Name, Tool: tool.Name,
		Args: truncateRunes(compactJSON(args), mcpAuditArgsMax), RemoteAddr: remote,
		Delegator: delegator, Agent: agent,
	}
	permitted, permErr := s.mcpToolPermitted(ctx, tool.Name)
	if permErr != nil || !permitted {
		code, msg := rpcForbidden, "the agent may not call the tool "+tool.Name
		if permErr != nil {
			code, msg = rpcInternalError, "the permission check failed"
		}
		audit.Result, audit.DurationMS = msg, time.Since(start).Milliseconds()
		if err := store.InsertMCPAudit(audit); err != nil {
			log.Printf("[mcp-server] audit write failed (tool=%s): %v", tool.Name, err)
		}
		writeMCPError(w, http.StatusOK, req.ID, code, msg)
		return
	}
	var result actool.Result
	switch {
	case !token.HasScope(tool.Scope):
		result = actool.Errorf(fmt.Sprintf("the access token lacks the %s scope and cannot call %s", tool.Scope, tool.Name))
	case args[0] != '{':
		result = actool.Errorf("arguments must be a JSON object")
	default:
		result = s.runMCPTool(ctx, tool, token, args)
	}
	text := result.Flatten()
	audit.OK, audit.Result = !result.IsError, truncateRunes(text, mcpAuditResMax)
	audit.DurationMS = time.Since(start).Milliseconds()
	if err := store.InsertMCPAudit(audit); err != nil {
		log.Printf("[mcp-server] audit write failed (token=%d tool=%s): %v", token.ID, tool.Name, err)
	}
	writeMCPResult(w, req.ID, map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": result.IsError,
	})
}

// findMCPTool gives the MCP tool with the name, or nil when there is no such tool.
func (s *Server) findMCPTool(name string) *mcpTool {
	assert.That(s != nil, "server must not be nil")
	for _, candidate := range s.mcpTools() {
		if candidate.Name == name {
			return &candidate
		}
	}
	return nil
}

// runMCPTool executes one tool with a deadline. The caller gets a tool failure
// as an isError result, never as a transport error.
func (s *Server) runMCPTool(ctx context.Context, tool *mcpTool, token *db.APIToken, args json.RawMessage) (result actool.Result) {
	assert.That(s != nil && tool != nil && token != nil, "server, tool, and token must not be nil")
	assert.That(len(args) > 0 && args[0] == '{', "tool arguments must be a JSON object")
	ctx, cancel := context.WithTimeout(ctx, mcpCallTimeout)
	defer cancel()
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[mcp-server] tool %s panicked: %v", tool.Name, rec)
			result = actool.Errorf("tool execution failed")
		}
	}()
	input, err := cueschema.VerifyTool("MCP", tool.Name, args)
	if err != nil {
		return actool.Errorf("invalid arguments: " + err.Error())
	}
	result, err = tool.Run(ctx, token, input)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	return checkMCPResult(tool, result)
}

// checkMCPResult compares a result with its closed contract. An incorrect result
// of a read tool does not go out. The other tools already made their change, and
// an error could cause the client to do it again: then only the log shows it.
func checkMCPResult(tool *mcpTool, result actool.Result) actool.Result {
	assert.That(tool != nil && tool.Name != "", "tool must have a name")
	if result.IsError || tool.NoResultContract {
		return result
	}
	err := cueschema.VerifyResult("MCP", tool.Name, result.Flatten())
	if err == nil {
		return result
	}
	log.Printf("[mcp-server] the result of %s does not agree with its contract: %v", tool.Name, err)
	if tool.Scope != db.APIScopeRead {
		return result
	}
	return actool.Errorf("the result does not agree with its contract; the server log has the cause")
}

func compactJSON(raw []byte) string {
	assert.That(raw != nil, "raw JSON must not be nil")
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(raw)
	}
	return buf.String()
}

func truncateRunes(s string, limit int) string {
	assert.That(limit > 0, "rune limit must be positive")
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "…"
}

// --- admin API (JWT + optional Basic Auth, like every other /api route) ---

func (s *Server) getMCPServerSettings(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cfg, access, err := loadMCPAccess(pg)
	if err != nil {
		writeErr(w, 503, "failed to read the source allowlist: "+err.Error())
		return
	}
	out := map[string]any{
		"enabled":            pg.GetBool(db.SettingMCPServerEnabled, false),
		"path":               mcpEndpointPath,
		"basic_auth_enabled": s.basicAuth.snapshot().Enabled,
		"allowed_ips":        cfg.AllowedIPs,
		"trusted_proxies":    cfg.TrustedProxies,
	}
	// This is how the server sees the request of the administrator, found in the same way
	// as /mcp finds it. It is the value to put on the allowlist, and a quick
	// check that the trusted-proxy setting is right.
	if client, ok := access.clientAddr(r); ok {
		out["client_ip"] = client.String()
	}
	assert.That(out["path"] == mcpEndpointPath, "settings must name the MCP endpoint path")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, out)
}

func (s *Server) putMCPServerSettings(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled        *bool     `json:"enabled"`
		AllowedIPs     *[]string `json:"allowed_ips"`
		TrustedProxies *[]string `json:"trusted_proxies"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#MCPServerSettingsRequest", &req); err != nil || (req.Enabled == nil && req.AllowedIPs == nil && req.TrustedProxies == nil) {
		writeErr(w, 400, "malformed request")
		return
	}
	if req.AllowedIPs != nil || req.TrustedProxies != nil {
		if !saveMCPAccessConfig(w, pg, req.AllowedIPs, req.TrustedProxies) {
			return
		}
	}
	assert.That(req.Enabled != nil || req.AllowedIPs != nil || req.TrustedProxies != nil, "a settings request must change a field")
	if req.Enabled != nil {
		if err := pg.SetBool(db.SettingMCPServerEnabled, *req.Enabled); err != nil {
			writeErr(w, 500, "save failed: "+err.Error())
			return
		}
		log.Printf("[mcp-server] MCP server %s", map[bool]string{true: "turned on", false: "turned off"}[*req.Enabled])
	}
	s.getMCPServerSettings(w, r)
}

// saveMCPAccessConfig saves the new allowlist and trusted proxies. A nil list keeps the
// saved value. It writes the HTTP error and gives false when the save fails.
func saveMCPAccessConfig(w http.ResponseWriter, pg *db.DB, allowedIPs, trustedProxies *[]string) bool {
	assert.That(w != nil && pg != nil, "writer and database must not be nil")
	cfg, _, err := loadMCPAccess(pg)
	if err != nil {
		// The UI must be able to replace a corrupt saved value.
		cfg = mcpAccessConfig{}
	}
	if allowedIPs != nil {
		cfg.AllowedIPs = *allowedIPs
	}
	if trustedProxies != nil {
		cfg.TrustedProxies = *trustedProxies
	}
	cfg, _, err = normalizeMCPAccessConfig(cfg)
	if err != nil {
		writeErr(w, 400, err.Error())
		return false
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		writeErr(w, 500, "save failed: "+err.Error())
		return false
	}
	if err := pg.SetSetting(db.SettingMCPServerAccess, string(data)); err != nil {
		writeErr(w, 500, "save failed: "+err.Error())
		return false
	}
	log.Printf("[mcp-server] source allowlist updated: %d allowed entries, %d trusted proxies", len(cfg.AllowedIPs), len(cfg.TrustedProxies))
	return true
}

func (s *Server) listMCPServerTokens(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tokens, err := pg.ListAPITokens()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"tokens": tokens})
}

func (s *Server) createMCPServerToken(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name            string   `json:"name"`
		Scopes          []string `json:"scopes"`
		CompanyIDs      []int64  `json:"company_ids"`
		MaxActiveTasks  int      `json:"max_active_tasks"`
		MaxTasksPerHour int      `json:"max_tasks_per_hour"`
		ExpiresInDays   int      `json:"expires_in_days"` // 0 = never expires
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#CreateMCPTokenRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "malformed request")
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > 3650 {
		writeErr(w, 400, "the validity period must be between 0 and 3650 days")
		return
	}
	in := db.APITokenInput{
		Name: req.Name, Scopes: req.Scopes, CompanyIDs: req.CompanyIDs,
		MaxActiveTasks: req.MaxActiveTasks, MaxTasksPerHour: req.MaxTasksPerHour,
	}
	if req.ExpiresInDays > 0 {
		expires := time.Now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		in.ExpiresAt = &expires
	}
	in, err := db.NormalizeAPITokenInput(in)
	if err != nil {
		writeErr(w, 400, strings.TrimPrefix(err.Error(), db.ErrAPITokenInvalid.Error()+": "))
		return
	}
	for _, id := range in.CompanyIDs {
		if company, getErr := pg.Companies().GetCompany(id); getErr != nil || company == nil {
			writeErr(w, 400, fmt.Sprintf("company #%d not found", id))
			return
		}
	}
	token, plaintext, err := pg.CreateAPIToken(in)
	if err != nil {
		writeErr(w, 500, "create failed: "+err.Error())
		return
	}
	assert.That(token != nil && plaintext != "", "a new token must have a row and a plaintext")
	log.Printf("[mcp-server] created access token #%d «%s» scopes=%v companies=%v", token.ID, token.Name, token.Scopes, token.CompanyIDs)
	w.Header().Set("Cache-Control", "no-store")
	// The response has the plaintext exactly once; the database keeps only its hash.
	writeJSON(w, 201, map[string]any{"token": plaintext, "item": token})
}

func (s *Server) revokeMCPServerToken(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	s.mutateMCPServerToken(w, r, "revoked")
}

func (s *Server) deleteMCPServerToken(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	s.mutateMCPServerToken(w, r, "deleted")
}

// mutateMCPServerToken revokes (verb "revoked") or deletes (verb "deleted") the access token in the path.
func (s *Server) mutateMCPServerToken(w http.ResponseWriter, r *http.Request, verb string) {
	assert.That(verb == "revoked" || verb == "deleted", "token change must be revoked or deleted")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid token id")
		return
	}
	var err error
	if verb == "revoked" {
		err = pg.RevokeAPIToken(id)
	} else {
		err = pg.DeleteAPIToken(id)
	}
	if err != nil {
		if errors.Is(err, db.ErrAPITokenNotFound) {
			writeErr(w, 404, "access token not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[mcp-server] access token #%d %s", id, verb)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) listMCPServerAudit(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tokenID := parseInt64Default(r.URL.Query().Get("token_id"), 0)
	entries, err := pg.ListMCPAudit(tokenID, atoiDefault(r.URL.Query().Get("limit"), 100))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"entries": entries})
}
