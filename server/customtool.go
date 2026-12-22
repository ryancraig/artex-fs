package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/guard"
	"github.com/infrashift/lantern/internal/httpidentity"
	"github.com/infrashift/lantern/internal/toolguard"
)

// This file holds the custom-tool executor (see the custom-tool design doc).
// The executor runs a tools row with system=false by its kind:
//   - command: it fills in the command and uses the run of the Bash tool.
//   - script: Python only. It writes a temp file, puts the params JSON on stdin
//     and TOOL_* in the env, and runs the set interpreter.
//   - http: it sends a native request, through a proxy if the spec has one.
//
// The rows are already in the tools table, so these tools need no seed.
// hostTools adds them, and the binding filters them.

// ---------- custom tool CRUD ----------

type customToolReq struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"` // command | script | http
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
}

// reToolKey has the same rule as agent keys: a lowercase letter first, then
// lowercase letters, digits and underscores.
var reToolKey = regexp.MustCompile(reAgentKey.String()) // semscope: allow(NASA-P10-06) compiled regexp constant

func (s *Server) pgCreateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req customToolReq
	if err := decodeBody(w, r, maxFileBodyBytes, "#CustomToolRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	if !reToolKey.MatchString(req.Key) {
		writeErr(w, 400, "key must start with a lowercase letter and contain only lowercase letters/digits/underscores")
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind must be command / script / http / shell")
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, "http tools must provide a parameter JSON Schema (it must not be empty)")
		return
	}
	exist, err := pg.GetTool(req.Key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if exist != nil {
		writeErr(w, 409, "key already exists (built-in or custom tool)")
		return
	}
	if err := pg.CreateCustomTool(&db.Tool{
		Key: req.Key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"key": req.Key})
}

func (s *Server) pgUpdateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	existing, err := pg.GetTool(key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil || existing.System {
		writeErr(w, 400, "only custom tools can be edited")
		return
	}
	var req customToolReq
	if err := decodeBody(w, r, maxFileBodyBytes, "#CustomToolRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind must be command / script / http / shell")
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, "http tools must provide a parameter JSON Schema (it must not be empty)")
		return
	}
	if err := pg.UpdateCustomTool(&db.Tool{
		Key: key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgDeleteCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	if err := pg.DeleteCustomTool(key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": key})
}

// testToolReq is a dry-run request from the editor. It runs the given exec spec
// with sample params and does not save the tool. The editor can send a spec
// that it did not save. It uses the same executor as a real tool call. It runs a
// command, script or http request on the server. The custom-tool feature
// already permits this, so it gives no new capability.
type testToolReq struct {
	Kind   string          `json:"kind"` // command | script | http
	Exec   json.RawMessage `json:"exec"`
	Params map[string]any  `json:"params"`
}

// pgTestCustomTool runs an exec spec one time and returns its raw output and
// error flag. So the editor can debug a tool before it saves the tool. The
// timeouts of the exec spec and their defaults apply. The outer limit is a
// hard stop.
func (s *Server) pgTestCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req testToolReq
	if err := decodeBody(w, r, maxFileBodyBytes, "#TestToolRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid request body")
		return
	}
	params := req.Params
	if params == nil {
		params = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	tc := &actool.ToolContext{WorkingDir: s.m.dir} // run in the project dir, like a real call
	var res actool.Result
	var err error
	switch req.Kind {
	case "command":
		res, err = s.runCommandTool(ctx, req.Exec, params, tc)
	case "script":
		res, err = s.runScriptTool(ctx, "test", req.Exec, params, tc)
	case "http":
		res, err = s.runHTTPTool(ctx, req.Exec, params, tc)
	case "shell":
		writeErr(w, 400, "shell-kind tools are bash environment declarations and have nothing to execute")
		return
	default:
		writeErr(w, 400, "unknown tool kind: "+req.Kind)
		return
	}
	if err != nil {
		res = actool.Errorf(maskSecrets(err.Error()))
	}
	writeJSON(w, 200, map[string]any{"output": res.Flatten(), "is_error": res.IsError})
}

// ---------- Python interpreter (detect + persist + override) ----------

const settingPythonInterp = "python_interpreter"

// detectPython finds a python interpreter absolute path (python3 preferred).
func detectPython() string {
	for _, c := range []string{"python3", "python"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// pythonInterpreter resolves the interpreter: user-set > stored auto-detect > live
// detect. "" only when truly none found.
func (s *Server) pythonInterpreter() string {
	v, ok, err := s.m.pg.GetSetting(settingPythonInterp)
	if err != nil {
		log.Printf("[custom-tool] read python interpreter setting: %v", err)
	}
	if ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return detectPython()
}

// seedPythonInterpreter stores the auto-detected interpreter on startup if unset
// (never clobbers a user-set value).
func (s *Server) seedPythonInterpreter() {
	v, ok, err := s.m.pg.GetSetting(settingPythonInterp)
	if err != nil {
		log.Printf("[custom-tool] read python interpreter setting: %v", err)
	}
	if ok && strings.TrimSpace(v) != "" {
		return
	}
	if p := detectPython(); p != "" {
		if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
			log.Printf("[custom-tool] save python interpreter setting: %v", err)
		}
		log.Printf("[custom-tool] auto-detected python interpreter: %s", p)
	}
}

// ---------- exec specs ----------

type commandExec struct {
	Command   string `json:"command"`
	TimeoutMs int    `json:"timeout_ms"`
}
type scriptExec struct {
	Code      string `json:"code"`
	TimeoutMs int    `json:"timeout_ms"`
}
type httpExec struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	TimeoutMs         int               `json:"timeout_ms"`
	Proxy             string            `json:"proxy"`
	UseRecordingProxy bool              `json:"use_recording_proxy"`
}

func timeoutOr(ms, def int) time.Duration {
	if ms <= 0 {
		return time.Duration(def) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

// ---------- generic tool build ----------

// customTools builds CoreTools for every user-defined (system=false) tool row.
// shell-kind tools are environment hints only — they surface in the Bash tool
// description via ToolResolve and do NOT create callable tool entries here.
func (s *Server) customTools() ([]actool.CoreTool, error) {
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(rows))
	for _, t := range rows {
		if t.Kind == "shell" {
			continue // ToolResolve puts shell hints in the Bash description
		}
		out = append(out, s.buildCustomTool(t))
	}
	return out, nil
}

// buildCustomTool turns one custom-tool row into a CoreTool. Empty schema → a thin
// {args:string} (thin-shell tool), so command/http templates can use {args}.
func (s *Server) buildCustomTool(t *db.Tool) actool.CoreTool {
	schema := ensureSchema(t.Schema)
	key, kind, execRaw := t.Key, t.Kind, t.Exec
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var params map[string]any
		if len(in) > 0 {
			if err := json.Unmarshal(in, &params); err != nil {
				log.Printf("[custom-tool] %s: decode tool input: %v", key, err)
			}
		}
		if params == nil {
			params = map[string]any{}
		}
		switch kind {
		case "command":
			return s.runCommandTool(ctx, execRaw, params, tc)
		case "script":
			return s.runScriptTool(ctx, key, execRaw, params, tc)
		case "http":
			return s.runHTTPTool(ctx, execRaw, params, tc)
		default:
			return actool.Errorf("unknown custom tool kind: " + kind), nil
		}
	}
	return actool.Build(actool.Spec{
		Name: key, Description: t.Description, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// hasSchemaProps reports whether raw is a JSON-Schema object with ≥1 property.
// http tools require an explicit schema (the auto {args} shell can't name the
// {param} placeholders in URL/headers/body), so an empty schema is rejected.
func hasSchemaProps(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	props, ok := m["properties"].(map[string]any)
	return ok && len(props) > 0
}

// ensureSchema returns the tool's schema, or a thin {args:string} when none given.
func ensureSchema(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			log.Printf("[custom-tool] decode tool schema, use the {args} schema: %v", err)
		}
	}
	if props, ok := m["properties"].(map[string]any); ok && len(props) > 0 {
		return m
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"args": map[string]any{"type": "string", "description": "command/arguments (free text)"},
		},
	}
}

// ---------- command: fill in the command, then use the Bash run ----------

// decodeExecSpec decodes the exec spec of a custom tool into spec. An empty spec
// keeps the zero value.
func decodeExecSpec(execRaw json.RawMessage, spec any) error {
	if len(execRaw) == 0 {
		return nil
	}
	if err := json.Unmarshal(execRaw, spec); err != nil {
		return fmt.Errorf("decode exec spec: %w", err)
	}
	return nil
}

func (s *Server) runCommandTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec commandExec
	if err := decodeExecSpec(execRaw, &spec); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(spec.Command) == "" {
		return actool.Errorf("command is empty"), nil
	}
	cmd := renderTemplate(spec.Command, params, true)
	// Use the same run as Bash, with its resource caps. So the tool gets the
	// safety floor, the memory and timeout limits, the proxy env and the output
	// overflow rules. The tool is adjacent to Bash and shares its internals. The
	// model does not call it through the Bash tool.
	payload := map[string]any{"command": cmd}
	if spec.TimeoutMs > 0 {
		payload["timeout_ms"] = spec.TimeoutMs
	}
	bashIn, err := json.Marshal(payload)
	if err != nil {
		return actool.Result{}, fmt.Errorf("encode bash input: %w", err)
	}
	if msg := s.bashScopeBlock(ctx, bashIn); msg != "" {
		return actool.Errorf(msg), nil
	}
	return toolguard.NewBash().Call(ctx, bashIn, tc)
}

// bashScopeBlock returns the message for the model when the scope policy
// blocks the Bash input, or does not load. It returns "" when the input can run.
func (s *Server) bashScopeBlock(ctx context.Context, bashIn json.RawMessage) string {
	scope, err := s.toolScope(ctx)
	if err != nil {
		return "scope policy failed to load: " + err.Error()
	}
	if blocked, reason := scope.CheckToolInput("Bash", bashIn); blocked {
		return "blocked by the scope policy: " + reason
	}
	return ""
}

// ---------- script (Python only): temp file + stdin JSON + env ----------

func (s *Server) runScriptTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec scriptExec
	if err := decodeExecSpec(execRaw, &spec); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(spec.Code) == "" {
		return actool.Errorf("script code is empty"), nil
	}
	interp := s.pythonInterpreter()
	if interp == "" {
		return actool.Errorf("no python interpreter configured or detected (set one in the system settings)"), nil
	}
	workDir := s.m.dir
	var sessionEnv []string
	if tc != nil {
		if tc.WorkingDir != "" {
			workDir = tc.WorkingDir
		}
		sessionEnv = tc.Env
	}
	body, err := execPython(ctx, interp, key, spec.Code, params, workDir, sessionEnv, toolguard.FromEnv().ResolveTimeout(spec.TimeoutMs))
	if err != nil {
		out := actool.Capture(tc, body)
		if out != "" {
			out += "\n\n"
		}
		return actool.Errorf(out + maskSecrets(err.Error())), nil
	}
	return actool.Text(actool.Capture(tc, body)), nil
}

// execPython writes the code to a temp .py file in workDir/.tools and runs it
// with interp. The params JSON goes on stdin, and each scalar param goes in the
// env as TOOL_<NAME>. It returns the stdout and stderr together, and the error
// of the run if the run fails.
func execPython(ctx context.Context, interp, key, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration) (string, error) {
	tmp, err := writePythonScript(filepath.Join(workDir, ".tools"), key, code)
	if err != nil {
		return "", err
	}
	defer removeTempScript(tmp)

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := pythonCommand(interp, tmp)
	c.Dir = workDir
	extraEnv := append(toolguard.EnsureTempEnv(workDir, sessionEnv), "PYTHONSAFEPATH=1")
	for k, v := range params { // mirror scalar params to TOOL_<NAME>
		if sv, ok := scalarStr(v); ok {
			extraEnv = append(extraEnv, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	c.Env = toolguard.MergeEnv(os.Environ(), extraEnv) // session proxy + isolated temp dir + param env
	pj, err := json.Marshal(params)
	if err != nil {
		return "", fmt.Errorf("encode script params: %w", err)
	}
	c.Stdin = bytes.NewReader(pj) // params JSON goes on stdin
	res := toolguard.Run(runCtx, toolguard.FromEnv(), c)
	body := res.Output
	if res.OutputTruncated {
		body += "\n\n[output truncated at capture limit]"
	}
	if res.MemoryKilled {
		return body, errors.New(toolguard.FormatMemoryKilled(res.PeakMemoryBytes, res.MemoryLimitBytes, res.KilledByCgroup))
	}
	if res.TimedOut {
		return body, fmt.Errorf("[command timed out (configured limit %s)]", timeout)
	}
	if res.Err != nil {
		return body, fmt.Errorf("[exit: %w]", res.Err)
	}
	return body, nil
}

// writePythonScript writes code to a new temp .py file in toolsDir and returns
// the path of the file.
func writePythonScript(toolsDir, key, code string) (string, error) {
	if err := os.MkdirAll(toolsDir, 0o750); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(toolsDir, key+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if _, err := f.WriteString(code); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			log.Printf("[custom-tool] close temp script %s: %v", tmp, closeErr)
		}
		removeTempScript(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		removeTempScript(tmp)
		return "", err
	}
	return tmp, nil
}

// removeTempScript removes a temp script and logs a failure.
func removeTempScript(path string) {
	if err := os.Remove(path); err != nil {
		log.Printf("[custom-tool] remove temp script %s: %v", path, err)
	}
}

// pythonCommand returns the command that runs script with interp. It finds
// interp in PATH when interp is a bare name, as exec.Command does.
func pythonCommand(interp, script string) *exec.Cmd {
	c := &exec.Cmd{Path: interp, Args: []string{interp, script}}
	if filepath.Base(interp) == interp {
		lp, err := exec.LookPath(interp)
		if lp != "" {
			c.Path = lp
		}
		c.Err = err
	}
	return c
}

// ---------- http: native request + proxy ----------

func (s *Server) runHTTPTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec httpExec
	if err := decodeExecSpec(execRaw, &spec); err != nil {
		return actool.Result{}, err
	}
	rawURL := renderTemplate(spec.URL, params, false)
	if strings.TrimSpace(rawURL) == "" {
		return actool.Errorf("http url is empty"), nil
	}
	parsedURL, perr := url.Parse(rawURL)
	if perr != nil {
		return actool.Errorf("invalid http url: " + maskSecrets(perr.Error())), nil
	}
	scope, serr := s.toolScope(ctx)
	if serr != nil {
		return actool.Errorf("scope policy failed to load: " + serr.Error()), nil
	}
	if err := checkCustomHTTPTarget(parsedURL, scope); err != nil {
		return actool.Errorf("blocked custom http target: " + err.Error()), nil
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 30000))
	defer cancel()
	req, err := newCustomHTTPRequest(runCtx, spec, rawURL, params)
	if err != nil {
		return actool.Errorf(maskSecrets(err.Error())), nil
	}
	resp, err := s.newCustomHTTPClient(spec, scope).Do(req)
	if err != nil {
		if s.m != nil && (spec.UseRecordingProxy || strings.TrimSpace(spec.Proxy) == strings.TrimSpace(s.m.GlobalProxy())) {
			s.handleProxyToolFailure(runCtx, err)
		}
		return actool.Errorf("request failed: " + maskSecrets(err.Error())), nil
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("[custom-tool] close http response body: %v", closeErr)
		}
	}()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		log.Printf("[custom-tool] read http response body: %v", err)
	}
	out := map[string]any{"status": resp.StatusCode, "body": string(respBody)}
	b, err := json.Marshal(out)
	if err != nil {
		return actool.Result{}, fmt.Errorf("encode http tool result: %w", err)
	}
	return actool.Text(actool.Capture(tc, string(b))), nil
}

// newCustomHTTPRequest builds the request of an http tool, with the params
// filled in to the body and the headers.
func newCustomHTTPRequest(ctx context.Context, spec httpExec, rawURL string, params map[string]any) (*http.Request, error) {
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(renderTemplate(spec.Body, params, false))
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}
	httpidentity.Apply(req)
	for k, v := range spec.Headers {
		req.Header.Set(k, renderTemplate(v, params, false))
	}
	return req, nil
}

// newCustomHTTPClient returns the client of an http tool. Without a proxy, the
// client dials only addresses that the scope permits.
func (s *Server) newCustomHTTPClient(spec httpExec, scope *guard.ScopeEnforcer) *http.Client {
	tr := s.httpProxyTransport(spec)
	if tr == nil {
		tr = &http.Transport{DialContext: safeCustomHTTPDialer(scope)}
	}
	return &http.Client{
		Timeout:   timeoutOr(spec.TimeoutMs, 30000),
		Transport: tr,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return checkCustomHTTPTarget(nextReq.URL, scope)
		},
	}
}

// httpProxyTransport builds a Transport for the proxy config of the http tool.
// It returns nil for a direct connection. With use_recording_proxy, the tool
// goes through the recording proxy and trusts its CA.
func (s *Server) httpProxyTransport(spec httpExec) *http.Transport {
	proxyStr := strings.TrimSpace(spec.Proxy)
	var caFile string
	if spec.UseRecordingProxy {
		proxyStr, caFile = s.recordingProxyFor(proxyStr)
	}
	if proxyStr == "" {
		return nil
	}
	pu, err := url.Parse(proxyStr)
	if err != nil {
		return nil
	}
	// Go 1.26+ supports http, https, socks5 and socks5h in ProxyURL directly,
	// with the proxy userinfo. One code path keeps the current HTTP tool
	// behavior and proxy authentication the same.
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	if caFile != "" {
		if pem, err := os.ReadFile(filepath.Clean(caFile)); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return tr
}

// recordingProxyFor returns the proxy URL and the CA file for an http tool with
// use_recording_proxy. It returns proxyStr and no CA file when it finds no proxy.
func (s *Server) recordingProxyFor(proxyStr string) (proxy, caFile string) {
	// ProxyAddr is already a full URL while capture is on. It returns the
	// global proxy URL when capture is off. Keep both forms as they are, with
	// socks5:// and the credentials.
	if s.m.TrafficEnabled() {
		if addr := s.m.ProxyAddr(); addr != "" {
			return addr, s.m.ProxyCACert()
		}
		return proxyStr, ""
	}
	if global := strings.TrimSpace(s.m.GlobalProxy()); global != "" {
		return global, ""
	}
	return proxyStr, ""
}

func checkCustomHTTPTarget(u *url.URL, scope *guard.ScopeEnforcer) error {
	if u == nil {
		return errors.New("nil url")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported url scheme %q", u.Scheme)
	}
	host := strings.ToLower(strings.Trim(strings.TrimSpace(u.Hostname()), "[]"))
	if host == "" {
		return errors.New("empty host")
	}
	if host == "metadata.google.internal" || host == "metadata.goog" {
		return fmt.Errorf("cloud metadata host %q is blocked", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedMetadataIP(addr.Unmap()) {
			return fmt.Errorf("link-local or metadata IP %s is blocked", addr)
		}
	}
	if scope != nil {
		if reason := scope.CheckTarget(host, customHTTPPort(u, scheme)); reason != "" {
			return errors.New(reason)
		}
	}
	return nil
}

// customHTTPPort returns the port of u, or the default port of the scheme.
func customHTTPPort(u *url.URL, scheme string) int {
	port := 80
	if scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	return port
}

func isBlockedMetadataIP(addr netip.Addr) bool {
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	if addr == netip.MustParseAddr("fd00:ec2::254") {
		return true
	}
	return false
}

// safeCustomHTTPDialer returns the DialContext of an http tool. It dials only
// resolved addresses that are not metadata addresses and that the scope permits.
//
// semscope: allow(NASA-P10-09) http.Transport.DialContext needs a function
func safeCustomHTTPDialer(scope *guard.ScopeEnforcer) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if err := checkResolvedIPs(ips, scope); err != nil {
			return nil, err
		}
		// Connect to a checked address. A second DNS lookup can give a different one.
		dialErr := fmt.Errorf("no address found for %s", host)
		for _, ip := range ips {
			conn, cerr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if cerr == nil {
				return conn, nil
			}
			dialErr = cerr
		}
		return nil, dialErr
	}
}

// checkResolvedIPs returns an error when one of ips is a metadata or link-local
// address, or when the scope does not permit it.
func checkResolvedIPs(ips []netip.Addr, scope *guard.ScopeEnforcer) error {
	for _, ip := range ips {
		u := ip.Unmap()
		if isBlockedMetadataIP(u) {
			return fmt.Errorf("resolved IP %s is a blocked metadata/link-local address", u)
		}
		if scope != nil {
			if reason := scope.CheckResolvedIP(u); reason != "" {
				return errors.New(reason)
			}
		}
	}
	return nil
}

// ---------- helpers ----------

// shellQuote puts a value in single quotes, so that a shell gets it as one word.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// renderTemplate replaces each {name} placeholder with the value of the param.
// With shell set, it puts each value in shell quotes.
func renderTemplate(tmpl string, params map[string]any, shell bool) string {
	out := tmpl
	for k, v := range params {
		val := valToStr(v)
		if shell {
			val = shellQuote(val)
		}
		out = strings.ReplaceAll(out, "{"+k+"}", val)
	}
	return out
}

// valToStr renders a param value: scalars as-is, arrays/objects as compact JSON.
func valToStr(v any) string {
	if sv, ok := scalarStr(v); ok {
		return sv
	}
	b, err := json.Marshal(v)
	if err != nil {
		log.Printf("[custom-tool] encode param value: %v", err)
	}
	return string(b)
}

// scalarStr returns (string, true) for scalar values, ("", false) for arrays/objects.
func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return fmt.Sprintf("%t", x), true
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x)), true
		}
		return fmt.Sprintf("%g", x), true
	case nil:
		return "", true
	default:
		return "", false
	}
}
