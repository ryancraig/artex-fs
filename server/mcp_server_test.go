package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"golang.org/x/crypto/bcrypt"

	"github.com/infrashift/lantern/db"
	cueschema "github.com/infrashift/lantern/internal/schema"
	"github.com/infrashift/lantern/mcphttp"
)

// mcpMemoryStore backs the endpoint without PostgreSQL.
type mcpMemoryStore struct {
	mu      sync.Mutex
	enabled bool
	tokens  map[string]*db.APIToken
	access  string // JSON stored under db.SettingMCPServerAccess
	touched []int64
	audit   []db.MCPAuditEntry
}

func (m *mcpMemoryStore) GetBool(key string, def bool) bool {
	if key == db.SettingMCPServerEnabled {
		return m.enabled
	}
	return def
}

func (m *mcpMemoryStore) GetSetting(key string) (value string, ok bool, err error) {
	if key == db.SettingMCPServerAccess && m.access != "" {
		return m.access, true, nil
	}
	return "", false, nil
}

func (m *mcpMemoryStore) APITokenByHash(hash string) (*db.APIToken, error) {
	return m.tokens[hash], nil
}

func (m *mcpMemoryStore) TouchAPIToken(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.touched = append(m.touched, id)
	return nil
}

func (m *mcpMemoryStore) InsertMCPAudit(e db.MCPAuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audit = append(m.audit, e)
	return nil
}

func (m *mcpMemoryStore) add(id int64, plaintext string, scopes ...string) *db.APIToken {
	token := &db.APIToken{ID: id, Name: "token-" + strconv.FormatInt(id, 10), Scopes: scopes}
	m.tokens[db.HashAPIToken(plaintext)] = token
	return token
}

const (
	mcpTestReadToken = db.APITokenPrefix + "read-only"
	mcpTestFullToken = db.APITokenPrefix + "full"
)

func mcpTestServer(t *testing.T) (*Server, *mcpMemoryStore) {
	t.Helper()
	store := &mcpMemoryStore{enabled: true, tokens: map[string]*db.APIToken{}}
	store.add(1, mcpTestReadToken, db.APIScopeRead)
	store.add(2, mcpTestFullToken, db.APIScopeRead, db.APIScopeTaskCreate, db.APIScopeTaskControl)
	s := &Server{jwtKey: []byte("test-only-signing-key-32-characters"), mcpStoreOverride: store}
	if err := s.basicAuth.load(&basicAuthMemoryStore{}); err != nil {
		t.Fatal(err)
	}
	return s, store
}

// mcpPost sends body to the MCP endpoint of s. Other test files call it
// without a test value, so the request uses the background context.
func mcpPost(s *Server, token, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, mcpEndpointPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

type mcpTestResponse struct {
	ID     json.RawMessage `json:"id"`
	Result struct {
		ProtocolVersion string `json:"protocolVersion"`
		Tools           []struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
			Annotations struct {
				ReadOnlyHint bool `json:"readOnlyHint"`
			} `json:"annotations"`
		} `json:"tools"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *mcpRPCError `json:"error"`
}

func decodeMCP(t *testing.T, w *httptest.ResponseRecorder) mcpTestResponse {
	t.Helper()
	var out mcpTestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return out
}

func TestMCPServerDisabledByDefault(t *testing.T) {
	s, store := mcpTestServer(t)
	store.enabled = false
	if w := mcpPost(s, mcpTestFullToken, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); w.Code != http.StatusNotFound {
		t.Fatalf("disabled endpoint status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestMCPServerAuthentication(t *testing.T) {
	s, store := mcpTestServer(t)
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	past := time.Now().Add(-time.Minute)
	store.add(3, db.APITokenPrefix+"revoked", db.APIScopeRead).RevokedAt = &past
	store.add(4, db.APITokenPrefix+"expired", db.APIScopeRead).ExpiresAt = &past
	adminJWT, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"missing": "", "unknown": db.APITokenPrefix + "nope", "revoked": db.APITokenPrefix + "revoked",
		"expired": db.APITokenPrefix + "expired", "admin jwt": adminJWT,
	} {
		w := mcpPost(s, token, ping)
		if w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s: status=%d challenge=%q", name, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
	if w := mcpPost(s, mcpTestReadToken, ping); w.Code != http.StatusOK || decodeMCP(t, w).Error != nil {
		t.Fatalf("valid token status=%d body=%s", w.Code, w.Body.String())
	}
	if len(store.touched) != 1 || store.touched[0] != 1 {
		t.Fatalf("touched=%v, want only the valid token", store.touched)
	}
	// The endpoint accepts the token only from the Authorization header.
	r := newTestRequest(t, http.MethodPost, mcpEndpointPath+"?token="+mcpTestReadToken, strings.NewReader(ping))
	r.AddCookie(g3RequestCookie("lantern_token", mcpTestReadToken))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("query/cookie token status=%d", w.Code)
	}
}

// /mcp must stay reachable with an access token while the Basic Auth gate is
// on, and Basic credentials must not open it.
func TestMCPServerBypassesBasicAuthGate(t *testing.T) {
	s, _ := mcpTestServer(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("gate-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	s.basicAuth.cfg = basicAuthConfig{Enabled: true, Username: "gate", PasswordHash: string(hash), Revision: "r1"}

	health := httptest.NewRecorder()
	s.Handler().ServeHTTP(health, newTestRequest(t, http.MethodGet, "/api/health", http.NoBody))
	if health.Code != http.StatusUnauthorized || health.Header().Get("X-Lantern-Auth") != "basic" {
		t.Fatalf("gate should still protect /api: status=%d", health.Code)
	}
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	if w := mcpPost(s, mcpTestReadToken, ping); w.Code != http.StatusOK {
		t.Fatalf("token behind gate status=%d body=%s", w.Code, w.Body.String())
	}
	r := newTestRequest(t, http.MethodPost, mcpEndpointPath, strings.NewReader(ping))
	r.SetBasicAuth("gate", "gate-password")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("basic credentials on /mcp status=%d, want 401", w.Code)
	}
}

func TestMCPServerTransportRules(t *testing.T) {
	s, _ := mcpTestServer(t)
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	if w := mcpPost(s, mcpTestReadToken, ping, "Origin", "https://evil.example"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin status=%d", w.Code)
	}
	if w := mcpPost(s, mcpTestReadToken, ping, "Origin", "http://example.com"); w.Code != http.StatusOK {
		t.Fatalf("same-origin status=%d", w.Code)
	}
	if w := mcpPost(s, mcpTestReadToken, ping); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("/mcp must not send CORS headers")
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		r := newTestRequest(t, method, mcpEndpointPath, http.NoBody)
		r.Header.Set("Authorization", "Bearer "+mcpTestReadToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
			t.Errorf("%s status=%d allow=%q", method, w.Code, w.Header().Get("Allow"))
		}
	}
	if w := mcpPost(s, mcpTestReadToken, `[`+ping+`]`); w.Code != http.StatusBadRequest || decodeMCP(t, w).Error.Code != rpcInvalidRequest {
		t.Fatalf("batch status=%d body=%s", w.Code, w.Body.String())
	}
	if w := mcpPost(s, mcpTestReadToken, `{not json`); w.Code != http.StatusBadRequest || decodeMCP(t, w).Error.Code != rpcParseError {
		t.Fatalf("bad json status=%d body=%s", w.Code, w.Body.String())
	}
	if w := mcpPost(s, mcpTestReadToken, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Fatalf("notification status=%d body=%q", w.Code, w.Body.String())
	}
	if out := decodeMCP(t, mcpPost(s, mcpTestReadToken, `{"jsonrpc":"2.0","id":"a","method":"resources/list"}`)); out.Error == nil || out.Error.Code != rpcMethodNotFound || string(out.ID) != `"a"` {
		t.Fatalf("unknown method: %+v", out)
	}
	if w := mcpPost(s, mcpTestReadToken, `{"jsonrpc":"2.0","id":1,"method":"ping","params":"`+strings.Repeat("x", mcpMaxBodyBytes)+`"}`); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d", w.Code)
	}
}

// mcpPostFrom sends a ping from a given TCP peer with optional X-Forwarded-For.
func mcpPostFrom(s *Server, peer string, forwarded ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, mcpEndpointPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.RemoteAddr = peer
	r.Header.Set("Authorization", "Bearer "+mcpTestReadToken)
	for _, value := range forwarded {
		r.Header.Add("X-Forwarded-For", value)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestMCPServerSourceAllowlist(t *testing.T) {
	s, store := mcpTestServer(t)
	// No allowlist: any source.
	if w := mcpPostFrom(s, "203.0.113.9:4000"); w.Code != http.StatusOK {
		t.Fatalf("no allowlist status=%d", w.Code)
	}

	store.access = `{"allowed_ips":["198.51.100.7","10.1.0.0/16","2001:db8::/32"]}`
	for peer, want := range map[string]int{
		"198.51.100.7:1":          http.StatusOK,
		"10.1.200.3:1":            http.StatusOK,
		"[2001:db8::5]:1":         http.StatusOK,
		"[::ffff:198.51.100.7]:1": http.StatusOK, // IPv4-mapped peer matches the IPv4 entry
		"198.51.100.8:1":          http.StatusForbidden,
		"10.2.0.1:1":              http.StatusForbidden,
		"[2001:db9::1]:1":         http.StatusForbidden,
		"not-an-address":          http.StatusForbidden,
	} {
		if w := mcpPostFrom(s, peer); w.Code != want {
			t.Errorf("peer %s status=%d want %d", peer, w.Code, want)
		}
	}
	// The endpoint checks the allowlist before the token. A blocked source gets 403
	// whether or not it holds a valid token, and the endpoint never touches the token.
	before := len(store.touched)
	r := newTestRequest(t, http.MethodPost, mcpEndpointPath, strings.NewReader(`{}`))
	r.RemoteAddr = "198.51.100.8:1"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "198.51.100.8") {
		t.Fatalf("blocked source without token status=%d body=%s", w.Code, w.Body.String())
	}
	mcpPostFrom(s, "198.51.100.8:1")
	if len(store.touched) != before {
		t.Fatal("token was looked up for a blocked source")
	}

	// Without a trusted proxy, the endpoint ignores X-Forwarded-For. A client cannot use it
	// to claim an allowed address, and it does not change the result for an allowed peer.
	if w := mcpPostFrom(s, "203.0.113.9:1", "198.51.100.7"); w.Code != http.StatusForbidden {
		t.Fatalf("spoofed X-Forwarded-For status=%d", w.Code)
	}
	if w := mcpPostFrom(s, "198.51.100.7:1", "203.0.113.9"); w.Code != http.StatusOK {
		t.Fatalf("allowed peer with foreign X-Forwarded-For status=%d", w.Code)
	}

	// Behind a trusted proxy the rightmost untrusted hop is the client.
	store.access = `{"allowed_ips":["198.51.100.7"],"trusted_proxies":["127.0.0.1","10.9.0.0/24"]}`
	for name, tc := range map[string]struct {
		peer      string
		forwarded []string
		want      int
	}{
		"client via proxy":               {"127.0.0.1:1", []string{"198.51.100.7"}, http.StatusOK},
		"other client via proxy":         {"127.0.0.1:1", []string{"203.0.113.9"}, http.StatusForbidden},
		"client forges leftmost entry":   {"127.0.0.1:1", []string{"198.51.100.7, 203.0.113.9"}, http.StatusForbidden},
		"two trusted proxies":            {"127.0.0.1:1", []string{"203.0.113.1, 198.51.100.7, 10.9.0.4"}, http.StatusOK},
		"header split across lines":      {"127.0.0.1:1", []string{"198.51.100.7", "10.9.0.4"}, http.StatusOK},
		"proxy sends no header":          {"127.0.0.1:1", nil, http.StatusForbidden},
		"malformed hop stops the chain":  {"127.0.0.1:1", []string{"198.51.100.7, garbage, 10.9.0.4"}, http.StatusForbidden},
		"untrusted peer ignores header":  {"203.0.113.9:1", []string{"198.51.100.7"}, http.StatusForbidden},
		"allowed client connects direct": {"198.51.100.7:1", nil, http.StatusOK},
	} {
		if w := mcpPostFrom(s, tc.peer, tc.forwarded...); w.Code != tc.want {
			t.Errorf("%s: status=%d want %d", name, w.Code, tc.want)
		}
	}

	// The audit records the resolved client, not the proxy.
	call := newTestRequest(t, http.MethodPost, mcpEndpointPath, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"spawn_task","arguments":{"goal":"x"}}}`))
	call.RemoteAddr = "127.0.0.1:1"
	call.Header.Set("Authorization", "Bearer "+mcpTestReadToken)
	call.Header.Set("X-Forwarded-For", "198.51.100.7")
	s.Handler().ServeHTTP(httptest.NewRecorder(), call)
	if len(store.audit) != 1 || store.audit[0].RemoteAddr != "198.51.100.7" {
		t.Fatalf("audit=%+v", store.audit)
	}

	// A corrupt configuration makes the endpoint refuse requests. It does not let all requests through.
	store.access = `{"allowed_ips":["nonsense"]}`
	if w := mcpPostFrom(s, "198.51.100.7:1"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("corrupt config status=%d", w.Code)
	}
}

func TestNormalizeMCPAccessConfig(t *testing.T) {
	cfg, _, err := normalizeMCPAccessConfig(mcpAccessConfig{
		AllowedIPs:     []string{" 10.0.0.5 ", "10.0.0.5/32", "192.168.1.77/24", "", "::ffff:1.2.3.4", "2001:DB8::1"},
		TrustedProxies: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.AllowedIPs, " "); got != "10.0.0.5 192.168.1.0/24 1.2.3.4 2001:db8::1" {
		t.Fatalf("allowed=%q", got)
	}
	if len(cfg.TrustedProxies) != 1 || cfg.TrustedProxies[0] != "127.0.0.1" {
		t.Fatalf("proxies=%v", cfg.TrustedProxies)
	}
	for _, bad := range []string{"example.com", "10.0.0.1/33", "10.0.0", "1.2.3.4:80", "fe80::1%eth0/64"} {
		if _, _, err := normalizeMCPAccessConfig(mcpAccessConfig{AllowedIPs: []string{bad}}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, _, err := normalizeMCPAccessConfig(mcpAccessConfig{TrustedProxies: []string{"bad"}}); err == nil || !strings.Contains(err.Error(), "trusted proxies") {
		t.Fatalf("proxy error=%v", err)
	}
	tooMany := make([]string, 0, maxMCPAccessEntries+1)
	for i := 0; i <= maxMCPAccessEntries; i++ {
		tooMany = append(tooMany, "10.0."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256))
	}
	if _, _, err := normalizeMCPAccessConfig(mcpAccessConfig{AllowedIPs: tooMany}); err == nil {
		t.Fatal("oversized list accepted")
	}
}

func TestMCPServerInitializeNegotiatesVersion(t *testing.T) {
	s, _ := mcpTestServer(t)
	for requested, want := range map[string]string{
		"2025-03-26": "2025-03-26", "2024-11-05": "2024-11-05", "1999-01-01": mcpProtocolVersions()[0], "": mcpProtocolVersions()[0],
	} {
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + requested + `","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
		if got := decodeMCP(t, mcpPost(s, mcpTestReadToken, body)).Result.ProtocolVersion; got != want {
			t.Errorf("requested %q: got %q want %q", requested, got, want)
		}
	}
}

func TestMCPServerToolsFollowTokenScopes(t *testing.T) {
	s, store := mcpTestServer(t)
	read := mcpListedTools(t, s, mcpTestReadToken)
	for _, name := range []string{"list_tasks", "get_task", "get_task_graph", "list_task_findings", "export_task_sarif", "export_task_envelope", "list_task_retests", "list_companies", "list_task_categories", "list_llm_profiles"} {
		if readOnly, ok := read[name]; !ok || !readOnly {
			t.Errorf("read token: %s listed=%v readOnly=%v", name, ok, readOnly)
		}
	}
	for _, name := range []string{"spawn_task", "pause_task", "resume_task", "add_task_hint", "retest_task_findings"} {
		if _, ok := read[name]; ok {
			t.Errorf("read token must not list %s", name)
		}
	}
	full := mcpListedTools(t, s, mcpTestFullToken)
	if len(full) != 15 || full["spawn_task"] || full["pause_task"] || full["retest_task_findings"] {
		t.Fatalf("full token tools=%v", full)
	}
	checkMCPNoEditTools(t, full)

	// The endpoint refuses and audits a write tool call with a read-only token.
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"spawn_task","arguments":{"goal":"https://example.com"}}}`
	out := decodeMCP(t, mcpPost(s, mcpTestReadToken, call))
	if out.Error != nil || !out.Result.IsError || !strings.Contains(out.Result.Content[0].Text, db.APIScopeTaskCreate) {
		t.Fatalf("scope refusal: %+v", out)
	}
	if len(store.audit) != 1 || store.audit[0].OK || store.audit[0].Tool != "spawn_task" || store.audit[0].TokenID != 1 ||
		!strings.Contains(store.audit[0].Args, "example.com") {
		t.Fatalf("audit=%+v", store.audit)
	}
	unknown := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_custom_tool","arguments":{}}}`
	if out := decodeMCP(t, mcpPost(s, mcpTestFullToken, unknown)); out.Error == nil || out.Error.Code != rpcInvalidParams {
		t.Fatalf("unknown tool: %+v", out)
	}
	if len(store.audit) != 1 {
		t.Fatalf("unknown tool must not be audited as a call: %+v", store.audit)
	}
}

// mcpListedTools lists the tools of s for token. It maps each tool name to
// its read-only hint and checks that each input schema is an object.
func mcpListedTools(t *testing.T, s *Server, token string) map[string]bool {
	t.Helper()
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	out := map[string]bool{}
	for _, tool := range decodeMCP(t, mcpPost(s, token, list)).Result.Tools {
		if tool.InputSchema["type"] != "object" {
			t.Errorf("%s: inputSchema.type=%v", tool.Name, tool.InputSchema["type"])
		}
		out[tool.Name] = tool.Annotations.ReadOnlyHint
	}
	return out
}

// checkMCPNoEditTools checks that no tool in tools edits tools, skills, MCP
// servers, files or settings.
func checkMCPNoEditTools(t *testing.T, tools map[string]bool) {
	t.Helper()
	for name := range tools {
		for _, banned := range []string{"custom", "skill", "mcp", "workspace", "_file", "setting", "report", "create_", "update_", "delete_"} {
			if strings.Contains(name, banned) {
				t.Errorf("tool %s must not be exposed", name)
			}
		}
	}
}

func TestNormalizeAPITokenInput(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	for name, in := range map[string]db.APITokenInput{
		"empty name":    {Scopes: []string{db.APIScopeRead}},
		"no scope":      {Name: "x"},
		"unknown scope": {Name: "x", Scopes: []string{"admin"}},
		"bad company":   {Name: "x", Scopes: []string{db.APIScopeRead}, CompanyIDs: []int64{0}},
		"bad limit":     {Name: "x", Scopes: []string{db.APIScopeRead}, MaxActiveTasks: -1},
		"past expiry":   {Name: "x", Scopes: []string{db.APIScopeRead}, ExpiresAt: &past},
	} {
		if _, err := db.NormalizeAPITokenInput(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, err := db.NormalizeAPITokenInput(db.APITokenInput{
		Name: "  my   bot ", Scopes: []string{db.APIScopeTaskCreate, db.APIScopeRead, db.APIScopeRead}, CompanyIDs: []int64{7, 3, 7},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "my bot" || strings.Join(got.Scopes, ",") != "read,task:create" || len(got.CompanyIDs) != 2 || got.CompanyIDs[0] != 3 {
		t.Fatalf("normalized=%+v", got)
	}
}

// mcpCallTool calls one tool through the repository's own MCP client.
func mcpCallTool(t *testing.T, c *mcphttp.Client, name string, args map[string]any, out any) (string, error) {
	t.Helper()
	text, err := c.Call(context.Background(), name, args)
	if err == nil && out != nil {
		if uerr := json.Unmarshal([]byte(text), out); uerr != nil {
			t.Fatalf("%s: decode %q: %v", name, text, uerr)
		}
	}
	return text, err
}

// mcpE2E is the fixture of TestMCPServerPostgresEndToEnd.
type mcpE2E struct {
	t        *testing.T
	m        *Manager
	srv      *httptest.Server
	adminJWT string
	suffix   string
	// Company scope attributes by registrable domain, so each company owns its own.
	inScope, outOfScope string
	allowedID, otherID  int64
	created             []string
	tokenIDs            []int64
}

// mcpSpawned is the result of the spawn_task, pause_task and resume_task tools.
type mcpSpawned struct {
	TaskID string `json:"task_id"`
	Status string `json:"status"`
}

// newMCPE2E starts the server of the end-to-end test. All cleanups go to
// t.Cleanup in the order of the test, so they run in the reverse order.
func newMCPE2E(t *testing.T) *mcpE2E {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { closeManagerForTest(t, m) })
	t.Cleanup(restoreConcurrencySetting(t, m))
	if setErr := m.SetConcurrency(false, defaultConcurrencyLimit); setErr != nil {
		t.Fatal(setErr)
	}
	t.Cleanup(g3RestoreSettings(t, m.pg, db.SettingMCPServerEnabled, db.SettingMCPServerAccess, basicAuthKey))
	if setErr := m.pg.SetSetting(basicAuthKey, `{"enabled":false}`); setErr != nil {
		t.Fatal(setErr)
	}
	// Start without a source allowlist whatever the database held before.
	if setErr := m.pg.SetSetting(db.SettingMCPServerAccess, `{}`); setErr != nil {
		t.Fatal(setErr)
	}
	s := newAdmissionTestServer(m, nil)
	s.jwtKey = []byte("test-only-signing-key-32-characters")
	m.SetTaskControlMutex(&s.concMu)
	if loadErr := s.basicAuth.load(m.pg); loadErr != nil {
		t.Fatal(loadErr)
	}
	adminJWT, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	e := &mcpE2E{t: t, m: m, srv: srv, adminJWT: adminJWT, suffix: strconv.FormatInt(time.Now().UnixNano(), 36)}
	inRoot, outRoot := "mcp-in-"+e.suffix+".com", "mcp-out-"+e.suffix+".org"
	e.inScope, e.outOfScope = "app."+inRoot, "app."+outRoot
	allowedRes, err := m.pg.Companies().CreateCompanyWithScope("mcp-allowed-"+e.suffix, "", []db.ScopeInput{{Value: inRoot}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	e.allowedID = allowedRes.ID
	otherRes, err := m.pg.Companies().CreateCompanyWithScope("mcp-other-"+e.suffix, "", []db.ScopeInput{{Value: outRoot}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	e.otherID = otherRes.ID
	t.Cleanup(e.cleanup)
	return e
}

// cleanup deletes the tasks, the tokens and the companies of the test.
func (e *mcpE2E) cleanup() {
	t := e.t
	for _, id := range e.created {
		g3DeleteTask(t, e.m, id)
	}
	for _, id := range e.tokenIDs {
		// The test deletes the full token through the admin API, so ErrAPITokenNotFound is the expected result.
		if err := e.m.pg.DeleteAPIToken(id); !errors.Is(err, db.ErrAPITokenNotFound) {
			checkCleanup(t, "delete API token", err)
		}
		g3Exec(t, e.m.pg, `DELETE FROM mcp_audit_log WHERE token_id=$1`, id)
	}
	checkCleanup(t, "delete allowed company", e.m.pg.Companies().DeleteCompany(e.allowedID))
	checkCleanup(t, "delete other company", e.m.pg.Companies().DeleteCompany(e.otherID))
}

// admin sends an admin API request and decodes the body into out.
func (e *mcpE2E) admin(method, path, body string, out any) int {
	t := e.t
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+e.adminJWT)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { checkCleanup(t, "close response body", resp.Body.Close()) }()
	if out != nil {
		if decodeErr := json.NewDecoder(resp.Body).Decode(out); decodeErr != nil {
			t.Fatalf("%s %s: decode: %v", method, path, decodeErr)
		}
	}
	return resp.StatusCode
}

// newToken creates an API token through the admin API.
func (e *mcpE2E) newToken(body string) (token string, id int64) {
	e.t.Helper()
	var out struct {
		Token string      `json:"token"`
		Item  db.APIToken `json:"item"`
	}
	if code := e.admin(http.MethodPost, "/api/mcp-server/tokens", body, &out); code != http.StatusCreated {
		e.t.Fatalf("create token status=%d", code)
	}
	e.tokenIDs = append(e.tokenIDs, out.Item.ID)
	return out.Token, out.Item.ID
}

// connect opens an MCP client with token.
func (e *mcpE2E) connect(token string) (*mcphttp.Client, error) {
	return mcphttp.New(context.Background(), "lantern", e.srv.URL+mcpEndpointPath, map[string]string{"Authorization": "Bearer " + token}, false)
}

// spawn calls spawn_task and records the new task for the cleanup.
func (e *mcpE2E) spawn(c *mcphttp.Client, args map[string]any) (mcpSpawned, error) {
	var out mcpSpawned
	_, err := mcpCallTool(e.t, c, "spawn_task", args, &out)
	if err == nil {
		e.created = append(e.created, out.TaskID)
	}
	return out, err
}

// End to end against PostgreSQL: the admin API issues tokens. Then the in-repo MCP
// client uses the endpoint to create tasks, hit the quota, test the company limit,
// control tasks and revoke a token.
func TestMCPServerPostgresEndToEnd(t *testing.T) {
	e := newMCPE2E(t)
	full, fullID := checkMCPE2ETokensAndTools(e)
	defer func() { checkCleanup(t, "close full client", full.Close()) }()
	parent, child, stored := spawnMCPE2ETasks(e, full)
	checkMCPE2EControl(e, full, parent, stored)
	// A company-restricted token sees and controls only that company's tasks.
	scopedToken, _ := e.newToken(`{"name":"scoped","scopes":["read","task:create","task:control"],"company_ids":[` + strconv.FormatInt(e.allowedID, 10) + `],"max_active_tasks":1}`)
	scoped, err := e.connect(scopedToken)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { checkCleanup(t, "close scoped client", scoped.Close()) }()
	checkMCPE2EScopedVisibility(e, full, scoped, child)
	checkMCPE2EScopedSpawn(e, scoped, child)
	checkMCPE2EAllowlist(e, full)
	checkMCPE2EAuditAndRevoke(e, full, fullID)
}

// checkMCPE2ETokensAndTools turns the MCP server on, checks the token admin
// API and returns a client of a full token with the token id.
func checkMCPE2ETokensAndTools(e *mcpE2E) (full *mcphttp.Client, fullID int64) {
	t := e.t
	t.Helper()
	// Disabled until an administrator turns it on.
	if code := e.admin(http.MethodPut, "/api/mcp-server/settings", `{"enabled":false}`, nil); code != http.StatusOK {
		t.Fatalf("disable status=%d", code)
	}
	fullToken, fullID := e.newToken(`{"name":"full","scopes":["read","task:create","task:control"],"max_tasks_per_hour":2}`)
	if !strings.HasPrefix(fullToken, db.APITokenPrefix) {
		t.Fatalf("token=%q", fullToken)
	}
	if _, err := e.connect(fullToken); err == nil {
		t.Fatal("connected while the MCP server is disabled")
	}
	if code := e.admin(http.MethodPut, "/api/mcp-server/settings", `{"enabled":true}`, nil); code != http.StatusOK {
		t.Fatalf("enable status=%d", code)
	}
	// The plaintext is never stored or listed again.
	var listed struct {
		Tokens []map[string]any `json:"tokens"`
	}
	e.admin(http.MethodGet, "/api/mcp-server/tokens", "", &listed)
	raw := mustMarshal(t, listed)
	if strings.Contains(string(raw), fullToken) || strings.Contains(string(raw), db.HashAPIToken(fullToken)) {
		t.Fatal("token list leaks the token or its hash")
	}
	if code := e.admin(http.MethodPost, "/api/mcp-server/tokens", `{"name":"bad","scopes":["read"],"company_ids":[999999999]}`, nil); code != http.StatusBadRequest {
		t.Fatalf("unknown company status=%d", code)
	}

	full, err := e.connect(fullToken)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := full.Tools(context.Background())
	if err != nil {
		checkCleanup(t, "close full client", full.Close())
		t.Fatal(err)
	}
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name()[strings.LastIndex(tool.Name(), "__")+2:])
	}
	slices.Sort(names)
	wantNames := []string{
		"add_task_hint", "export_task_envelope", "export_task_sarif", "get_task", "get_task_graph",
		"list_companies", "list_llm_profiles", "list_task_categories", "list_task_findings", "list_task_retests", "list_tasks",
		"pause_task", "resume_task", "retest_task_findings", "spawn_task",
	}
	if !slices.Equal(names, wantNames) {
		checkCleanup(t, "close full client", full.Close())
		t.Fatalf("tools = %v, want %v", names, wantNames)
	}
	return full, fullID
}

// spawnMCPE2ETasks spawns a parent task and a child task with the full token
// and checks the quota, get_task and list_tasks.
func spawnMCPE2ETasks(e *mcpE2E, full *mcphttp.Client) (parent, child mcpSpawned, stored *Task) {
	t := e.t
	t.Helper()
	parent, err := e.spawn(full, map[string]any{"description": "mcp parent " + e.suffix, "goal": "test https://" + e.inScope, "company_ids": []int64{e.allowedID}})
	if err != nil || parent.TaskID == "" {
		t.Fatalf("spawn parent: %+v err=%v", parent, err)
	}
	child, err = e.spawn(full, map[string]any{"description": "mcp child " + e.suffix, "goal": "test https://" + e.outOfScope, "parent_ref": parent.TaskID})
	if err != nil {
		t.Fatalf("spawn child: %v", err)
	}
	if _, spawnErr := e.spawn(full, map[string]any{"goal": "third task"}); spawnErr == nil || !strings.Contains(spawnErr.Error(), "per hour") {
		t.Fatalf("hourly quota not enforced: %v", spawnErr)
	}
	if _, spawnErr := e.spawn(full, map[string]any{"goal": "x", "company_ids": []int64{999999999}}); spawnErr == nil {
		t.Fatal("unknown company accepted")
	}

	var task map[string]any
	if _, callErr := mcpCallTool(t, full, "get_task", map[string]any{"task_id": child.TaskID}, &task); callErr != nil {
		t.Fatal(callErr)
	}
	if task["parent_ref"] != parent.TaskID || task["id"] != child.TaskID {
		t.Fatalf("get_task=%v", task)
	}
	stored, ok := e.m.Task(parent.TaskID)
	if !ok || !strings.Contains(stored.lifecycleSnapshot().Remark, "full") {
		t.Fatalf("task remark does not name the token: %+v", stored)
	}

	var tasks struct {
		Tasks []map[string]any `json:"tasks"`
		Total int              `json:"total"`
	}
	if _, callErr := mcpCallTool(t, full, "list_tasks", map[string]any{"company_id": e.allowedID}, &tasks); callErr != nil {
		t.Fatal(callErr)
	}
	if tasks.Total != 1 || tasks.Tasks[0]["id"] != parent.TaskID {
		t.Fatalf("list_tasks by company=%+v", tasks)
	}
	return parent, child, stored
}

// checkMCPE2EControl pauses and resumes the parent task, adds hints and reads
// the findings and the graph through the full token.
func checkMCPE2EControl(e *mcpE2E, full *mcphttp.Client, parent mcpSpawned, stored *Task) {
	t := e.t
	t.Helper()
	// pause → paused, resume → running again, hint accepted.
	var control mcpSpawned
	var task map[string]any
	if _, err := mcpCallTool(t, full, "pause_task", map[string]any{"task_id": parent.TaskID}, &control); err != nil || control.Status != "paused" {
		t.Fatalf("pause: %+v err=%v", control, err)
	}
	if _, err := mcpCallTool(t, full, "get_task", map[string]any{"task_id": parent.TaskID}, &task); err != nil || task["status"] != "paused" {
		t.Fatalf("status after pause=%v err=%v", task["status"], err)
	}
	if _, err := mcpCallTool(t, full, "resume_task", map[string]any{"task_id": parent.TaskID}, &control); err != nil || control.Status == "paused" {
		t.Fatalf("resume: %+v err=%v", control, err)
	}
	if _, err := mcpCallTool(t, full, "add_task_hint", map[string]any{"task_id": parent.TaskID, "text": "focus on the login endpoint"}, nil); err != nil {
		t.Fatalf("add_task_hint: %v", err)
	}
	if _, err := mcpCallTool(t, full, "add_task_hint", map[string]any{"task_id": parent.TaskID}, nil); err == nil {
		t.Fatal("empty hint accepted")
	}
	if _, err := stored.Store.RecordFinding(t.Context(), db.RecordFindingInput{TaskID: mustTaskID(t, parent.TaskID), VulnClass: "IDOR", Severity: "low", Summary: "mcp finding"}); err != nil {
		t.Fatal(err)
	}
	if text, err := mcpCallTool(t, full, "list_task_findings", map[string]any{"task_id": parent.TaskID}, nil); err != nil || !strings.Contains(text, "mcp finding") {
		t.Fatalf("list_task_findings: %s %v", text, err)
	}
	for _, name := range []string{"get_task_graph", "list_task_findings"} {
		if _, err := mcpCallTool(t, full, name, map[string]any{"task_id": parent.TaskID}, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"list_companies", "list_task_categories", "list_llm_profiles"} {
		if _, err := mcpCallTool(t, full, name, map[string]any{}, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// checkMCPE2EScopedVisibility checks that the scoped token does not see the
// child task of the other company, also not through a linked task graph.
func checkMCPE2EScopedVisibility(e *mcpE2E, full, scoped *mcphttp.Client, child mcpSpawned) {
	t := e.t
	t.Helper()
	var tasks struct {
		Tasks []map[string]any `json:"tasks"`
		Total int              `json:"total"`
	}
	if _, err := mcpCallTool(t, scoped, "list_tasks", map[string]any{}, &tasks); err != nil {
		t.Fatal(err)
	}
	for _, row := range tasks.Tasks {
		if row["id"] == child.TaskID {
			t.Fatal("restricted token lists a task outside its companies")
		}
	}
	for _, name := range []string{"get_task", "pause_task", "list_task_findings"} {
		if _, err := mcpCallTool(t, scoped, name, map[string]any{"task_id": child.TaskID}, nil); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Errorf("%s on hidden task: %v", name, err)
		}
	}
	var companies struct {
		Companies []map[string]any `json:"companies"`
	}
	if _, err := mcpCallTool(t, scoped, "list_companies", map[string]any{}, &companies); err != nil || len(companies.Companies) != 1 {
		t.Fatalf("restricted list_companies=%+v err=%v", companies, err)
	}
	// A linked task of another company must not go out with the graph.
	linked, err := e.m.CreateTaskWithOptions("mcp linked "+e.suffix, "test https://"+e.inScope, db.TaskCreateOptions{CompanyIDs: []int64{e.allowedID}, SourceTaskIDs: []int64{mustTaskID(t, child.TaskID)}})
	if err != nil {
		t.Fatal(err)
	}
	e.created = append(e.created, linked.ID)
	for client, want := range map[*mcphttp.Client]int{full: 1, scoped: 0} {
		var graph struct {
			Related []any `json:"related_tasks"`
		}
		text, err := mcpCallTool(t, client, "get_task_graph", map[string]any{"task_id": linked.ID}, &graph)
		if err != nil || len(graph.Related) != want || (want == 0 && strings.Contains(text, "mcp child "+e.suffix)) {
			t.Errorf("linked tasks: got %d, want %d, err=%v: %.300s", len(graph.Related), want, err, text)
		}
	}
}

// checkMCPE2EScopedSpawn checks the spawn limits of the scoped token: scope,
// company, target, parent and the active-task quota.
func checkMCPE2EScopedSpawn(e *mcpE2E, scoped *mcphttp.Client, child mcpSpawned) {
	t := e.t
	t.Helper()
	inScope, outOfScope := e.inScope, e.outOfScope
	scope := map[string]any{"allowed_hosts": []string{inScope}}
	otherScope := map[string]any{"allowed_hosts": []string{inScope, outOfScope}}
	for name, args := range map[string]map[string]any{
		"no scope":         {"goal": "test https://" + inScope, "company_ids": []int64{e.allowedID}},
		"other scope":      {"goal": "test https://" + inScope, "company_ids": []int64{e.allowedID}, "scope": otherScope},
		"no company":       {"goal": "test https://" + inScope, "scope": scope},
		"other company":    {"goal": "test https://" + inScope, "company_ids": []int64{e.otherID}, "scope": scope},
		"target elsewhere": {"goal": "test https://" + outOfScope, "company_ids": []int64{e.allowedID}, "scope": scope},
		"hidden parent":    {"goal": "test https://" + inScope, "company_ids": []int64{e.allowedID}, "parent_ref": child.TaskID, "scope": scope},
	} {
		if _, err := e.spawn(scoped, args); err == nil {
			t.Errorf("restricted token: %s accepted", name)
		}
	}
	if _, err := e.spawn(scoped, map[string]any{"goal": "test https://" + inScope, "company_ids": []int64{e.allowedID}, "scope": scope}); err != nil {
		t.Fatalf("restricted spawn in scope: %v", err)
	}
	if _, err := e.spawn(scoped, map[string]any{"goal": "test https://" + inScope, "company_ids": []int64{e.allowedID}, "scope": scope}); err == nil || !strings.Contains(err.Error(), "unfinished") {
		t.Fatalf("active-task quota not enforced: %v", err)
	}
}

// checkMCPE2EAllowlist checks the source allowlist through the admin API. The
// test client is on loopback.
func checkMCPE2EAllowlist(e *mcpE2E, full *mcphttp.Client) {
	t := e.t
	t.Helper()
	var settings struct {
		AllowedIPs []string `json:"allowed_ips"`
		ClientIP   string   `json:"client_ip"`
	}
	if code := e.admin(http.MethodPut, "/api/mcp-server/settings", `{"allowed_ips":["not-an-ip"]}`, nil); code != http.StatusBadRequest {
		t.Fatalf("invalid allowlist status=%d", code)
	}
	if code := e.admin(http.MethodPut, "/api/mcp-server/settings", `{"allowed_ips":["203.0.113.0/24"]}`, &settings); code != http.StatusOK ||
		len(settings.AllowedIPs) != 1 || settings.ClientIP != "127.0.0.1" {
		t.Fatalf("set allowlist status=%d settings=%+v", code, settings)
	}
	if _, err := mcpCallTool(t, full, "list_tasks", map[string]any{}, nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("source outside the allowlist still works: %v", err)
	}
	if code := e.admin(http.MethodPut, "/api/mcp-server/settings", `{"allowed_ips":["203.0.113.0/24","127.0.0.1"]}`, nil); code != http.StatusOK {
		t.Fatalf("extend allowlist status=%d", code)
	}
	if _, err := mcpCallTool(t, full, "list_tasks", map[string]any{}, nil); err != nil {
		t.Fatalf("allowed source rejected: %v", err)
	}
	if code := e.admin(http.MethodPut, "/api/mcp-server/settings", `{"allowed_ips":[]}`, &settings); code != http.StatusOK || len(settings.AllowedIPs) != 0 {
		t.Fatalf("clear allowlist status=%d settings=%+v", code, settings)
	}
}

// checkMCPE2EAuditAndRevoke checks the audit log of the full token, then
// revokes and deletes the token.
func checkMCPE2EAuditAndRevoke(e *mcpE2E, full *mcphttp.Client, fullID int64) {
	t := e.t
	t.Helper()
	// The endpoint audited every call above, refused calls included.
	var audit struct {
		Entries []db.MCPAuditEntry `json:"entries"`
	}
	e.admin(http.MethodGet, "/api/mcp-server/audit?token_id="+strconv.FormatInt(fullID, 10)+"&limit=500", "", &audit)
	seen, refused := map[string]bool{}, 0
	for _, entry := range audit.Entries {
		seen[entry.Tool] = true
		if !entry.OK {
			refused++
		}
	}
	if !seen["spawn_task"] || !seen["pause_task"] || !seen["get_task"] || refused < 3 {
		t.Fatalf("audit tools=%v refused=%d", seen, refused)
	}

	// When the admin revokes the token, the change applies to the next request.
	if code := e.admin(http.MethodPost, "/api/mcp-server/tokens/"+strconv.FormatInt(fullID, 10)+"/revoke", "", nil); code != http.StatusOK {
		t.Fatalf("revoke status=%d", code)
	}
	if _, err := mcpCallTool(t, full, "list_tasks", map[string]any{}, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("revoked token still works: %v", err)
	}
	if code := e.admin(http.MethodDelete, "/api/mcp-server/tokens/"+strconv.FormatInt(fullID, 10), "", nil); code != http.StatusOK {
		t.Fatalf("delete status=%d", code)
	}
	if code := e.admin(http.MethodDelete, "/api/mcp-server/tokens/"+strconv.FormatInt(fullID, 10), "", nil); code != http.StatusNotFound {
		t.Fatalf("second delete status=%d", code)
	}
}

func TestMCPResultContracts(t *testing.T) {
	for _, tool := range (&Server{}).mcpTools() {
		if tool.NoResultContract {
			continue
		}
		v, err := cueschema.Shared()
		if err != nil {
			t.Fatal(err)
		}
		if !v.HasDefinition(cueschema.ResultDefinition("MCP", tool.Name)) {
			t.Errorf("%s has no contract for its result", tool.Name)
		}
	}
	leak := actool.Text(`{"profiles":[{"id":1,"name":"a","model":"m","format":"f","is_active":true,"api_key":"SECRET"}]}`)
	got := checkMCPResult(&mcpTool{Name: "list_llm_profiles", Scope: db.APIScopeRead}, leak)
	if !got.IsError || strings.Contains(got.Flatten(), "SECRET") {
		t.Fatalf("a secret went out: %s", got.Flatten())
	}
	// The task exists. An error could make the client create it again.
	made := actool.Text(`{"task_id":"7","status":"running","more":1}`)
	if got := checkMCPResult(&mcpTool{Name: "spawn_task", Scope: db.APIScopeTaskCreate}, made); got.IsError {
		t.Fatal("a completed change must not give an error")
	}
}
