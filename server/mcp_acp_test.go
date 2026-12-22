package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/authz"
	"github.com/infrashift/lantern/mcphttp"
	"github.com/infrashift/lantern/report"
)

const acpTestJWT = "header.claims.signature"

// fakeACP accepts acpTestJWT for alice and the Agent scanner-1. keto-cue
// permits only the tools in allow; with fault set, each check fails.
type fakeACP struct {
	allow map[string]bool
	fault bool
	asked []string
}

func (f *fakeACP) Authenticate(_ context.Context, bearer string, _ time.Time) (authz.Principal, error) {
	if bearer != acpTestJWT {
		return authz.Principal{}, authz.ErrUnauthorized
	}
	return authz.Principal{Delegator: "alice@example.com", Actor: "scanner-1", Env: "dev", Mode: authz.ModeACP}, nil
}

func (f *fakeACP) CanInvoke(_ context.Context, p authz.Principal, tool string) (bool, error) {
	f.asked = append(f.asked, p.Actor+"/"+tool)
	if f.fault {
		return false, errors.New("keto-cue is down")
	}
	return f.allow[tool], nil
}

func acpTestServer(t *testing.T, allow ...string) (*Server, *mcpMemoryStore, *fakeACP) {
	t.Helper()
	s, store := mcpTestServer(t)
	acp := &fakeACP{allow: map[string]bool{}}
	for _, tool := range allow {
		acp.allow[tool] = true
	}
	s.mcpACP = acp
	return s, store, acp
}

func TestMCPACPRefusesOtherTokens(t *testing.T) {
	s, _, _ := acpTestServer(t, "list_tasks")
	for name, token := range map[string]string{"Lantern token": mcpTestFullToken, "bad JWT": "a.b.c", "none": ""} {
		w := mcpPost(s, token, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: status=%d body=%s", name, w.Code, w.Body.String())
		}
	}
	w := mcpPost(s, mcpTestFullToken, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if !strings.Contains(w.Body.String(), "do not work in ACP mode") {
		t.Fatalf("the refusal does not explain the cause: %s", w.Body.String())
	}
}

func TestMCPACPListsOnlyPermittedTools(t *testing.T) {
	s, _, acp := acpTestServer(t, "list_tasks", "get_task")
	out := decodeMCP(t, mcpPost(s, acpTestJWT, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	var names []string
	for _, tool := range out.Result.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if out.Error != nil || !slices.Equal(names, []string{"get_task", "list_tasks"}) {
		t.Fatalf("tools=%v error=%+v", names, out.Error)
	}
	if len(acp.asked) != len(s.mcpTools()) || !slices.Contains(acp.asked, "scanner-1/spawn_task") {
		t.Fatalf("keto-cue was not asked for each tool: %v", acp.asked)
	}
}

func TestMCPACPRefusesAToolThatKetoRefuses(t *testing.T) {
	s, store, _ := acpTestServer(t, "list_tasks")
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"spawn_task","arguments":{"goal":"https://example.com"}}}`
	out := decodeMCP(t, mcpPost(s, acpTestJWT, call))
	if out.Error == nil || out.Error.Code != rpcForbidden || !strings.Contains(out.Error.Message, "spawn_task") {
		t.Fatalf("expected a forbidden error, got %+v", out.Error)
	}
	if len(store.audit) != 1 {
		t.Fatalf("audit rows=%d", len(store.audit))
	}
	a := store.audit[0]
	if a.OK || a.Tool != "spawn_task" || a.TokenID != 0 || a.Delegator != "alice@example.com" || a.Agent != "scanner-1" {
		t.Fatalf("audit=%+v", a)
	}
}

func TestMCPACPFaultRefuses(t *testing.T) {
	s, store, acp := acpTestServer(t, "list_tasks")
	acp.fault = true
	list := decodeMCP(t, mcpPost(s, acpTestJWT, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if list.Error == nil || list.Error.Code != rpcInternalError || len(list.Result.Tools) != 0 {
		t.Fatalf("a fault must refuse tools/list: %+v", list)
	}
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`
	out := decodeMCP(t, mcpPost(s, acpTestJWT, call))
	if out.Error == nil || out.Error.Code != rpcInternalError {
		t.Fatalf("a fault must refuse tools/call: %+v", out)
	}
	if len(store.audit) != 1 || store.audit[0].OK {
		t.Fatalf("audit=%+v", store.audit)
	}
}

func TestMCPACPPermittedCallReachesTheTool(t *testing.T) {
	s, store, _ := acpTestServer(t, "get_task")
	// The contract refuses the arguments, so the call needs no database. The
	// answer shows that the permission check let the call through.
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_task","arguments":{"unknown":1}}}`
	out := decodeMCP(t, mcpPost(s, acpTestJWT, call))
	if out.Error != nil || !out.Result.IsError || !strings.Contains(out.Result.Content[0].Text, "invalid arguments") {
		t.Fatalf("result=%+v error=%+v", out.Result, out.Error)
	}
	if len(store.audit) != 1 || store.audit[0].Agent != "scanner-1" || len(store.touched) != 0 {
		t.Fatalf("audit=%+v touched=%v", store.audit, store.touched)
	}
}

func TestAPIDoesNotAcceptACPTokens(t *testing.T) {
	s, _, _ := acpTestServer(t, "list_tasks")
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, path := range []string{"/api/tasks", "/api/exploration/findings/export"} {
		req := newTestRequest(t, http.MethodGet, path, http.NoBody)
		req.Header.Set("Authorization", "Bearer "+acpTestJWT)
		req.Header.Set("X-Lantern-Target", "example.com")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: status=%d", path, w.Code)
		}
	}
}

func TestACPModeConfiguration(t *testing.T) {
	for _, key := range []string{envACPJWKSURL, envACPIssuer, envACPAudience, envACPKetoReadURL, envACPAPIName} {
		t.Setenv(key, "")
	}
	t.Setenv(envAuthMode, "acp")
	s := &Server{}
	if err := s.initHardeningFromEnv(); err == nil {
		t.Fatal("ACP mode started without its settings")
	}
	t.Setenv(envACPJWKSURL, "https://oathkeeper.test/.well-known/jwks.json")
	t.Setenv(envACPIssuer, "https://oathkeeper.test")
	t.Setenv(envACPAudience, "lantern")
	t.Setenv(envACPKetoReadURL, "https://keto.test")
	if err := s.initHardeningFromEnv(); err != nil || s.mcpACP == nil {
		t.Fatalf("ACP mode: %v", err)
	}
	if want := (taskLimits{maxActive: defaultACPAgentActive, maxPerHour: defaultACPAgentPerHour}); s.acpAgentLimits != want {
		t.Fatalf("default Agent limits %+v", s.acpAgentLimits)
	}
	t.Setenv(envACPAgentMaxActive, "0")
	t.Setenv(envACPAgentPerHour, "3")
	if err := s.initHardeningFromEnv(); err != nil || s.acpAgentLimits != (taskLimits{maxPerHour: 3}) {
		t.Fatalf("Agent limits %+v %v", s.acpAgentLimits, err)
	}
	for _, bad := range []string{"-1", "many", "10001"} {
		t.Setenv(envACPAgentPerHour, bad)
		if err := s.initHardeningFromEnv(); err == nil {
			t.Fatalf("accepted the Agent limit %q", bad)
		}
	}
	t.Setenv(envACPAgentPerHour, "")
	t.Setenv(envACPAPIName, "lantern/x")
	if err := s.initHardeningFromEnv(); err == nil {
		t.Fatal("accepted an API name with a separator")
	}
	t.Setenv(envAuthMode, "")
	if err := s.initHardeningFromEnv(); err != nil || s.mcpACP != nil {
		t.Fatalf("standalone mode: %v %v", err, s.mcpACP)
	}
}

// TestMCPACPRecordsTheAgentOnATask needs PostgreSQL. A task that an ACP Agent
// starts keeps the Delegator and the Agent, and the report names them.
func TestMCPACPRecordsTheAgentOnATask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	// A cleanup, not a defer: the settings cleanups run first and need the database.
	t.Cleanup(func() {
		if cerr := m.Close(); cerr != nil {
			t.Errorf("close manager: %v", cerr)
		}
	})
	defer restoreConcurrencySetting(t, m)()
	if concErr := m.SetConcurrency(false, defaultConcurrencyLimit); concErr != nil {
		t.Fatal(concErr)
	}
	restoreMCPSettings(t, m)
	s := newAdmissionTestServer(m, nil)
	m.SetTaskControlMutex(&s.concMu)
	if loadErr := s.basicAuth.load(m.pg); loadErr != nil {
		t.Fatal(loadErr)
	}
	s.mcpACP = &fakeACP{allow: map[string]bool{"spawn_task": true, "export_task_envelope": true}}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	root := "acp-" + suffix + ".com"
	company, err := m.pg.Companies().CreateCompanyWithScope("acp-"+suffix, "", []db.ScopeInput{{Value: root}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	c, err := mcphttp.New(context.Background(), "lantern", srv.URL+mcpEndpointPath, map[string]string{"Authorization": "Bearer " + acpTestJWT}, false)
	if err != nil {
		t.Fatal(err)
	}
	var spawned struct {
		TaskID string `json:"task_id"`
	}
	args := map[string]any{"description": "acp " + suffix, "goal": "test https://app." + root, "company_ids": []int64{company.ID}}
	if _, callErr := mcpCallTool(t, c, "spawn_task", args, &spawned); callErr != nil {
		t.Fatal(callErr)
	}
	defer func() {
		if _, derr := m.DeleteTask(context.Background(), spawned.TaskID, DeleteTaskOptions{}); derr != nil {
			t.Errorf("delete task: %v", derr)
		}
	}()
	id, err := strconv.ParseInt(spawned.TaskID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := m.pg.GetTask(id)
	if err != nil || stored.Delegator != "alice@example.com" || stored.Agent != "scanner-1" {
		t.Fatalf("stored task=%+v err=%v", stored, err)
	}
	if !strings.Contains(stored.Remark, "ACP Agent scanner-1") {
		t.Fatalf("remark=%q", stored.Remark)
	}
	// The Agent has one unfinished task, so a limit of one refuses the next.
	s.acpAgentLimits = taskLimits{maxActive: 1}
	args["description"] = "acp second " + suffix
	if _, err := mcpCallTool(t, c, "spawn_task", args, nil); err == nil || !strings.Contains(err.Error(), "this ACP Agent already has 1 unfinished tasks") {
		t.Fatalf("second task: %v", err)
	}
	s.acpAgentLimits = taskLimits{}
	var envelope struct {
		Attribution *report.ActorAttribution `json:"attribution"`
	}
	if _, err := mcpCallTool(t, c, "export_task_envelope", map[string]any{"task_id": spawned.TaskID}, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Attribution == nil || envelope.Attribution.Delegator != "alice@example.com" || envelope.Attribution.Actor != "scanner-1" {
		t.Fatalf("attribution=%+v", envelope.Attribution)
	}
	if _, err := mcpCallTool(t, c, "list_tasks", map[string]any{}, nil); err == nil {
		t.Fatal("a tool that keto-cue refuses ran")
	}
	assertACPAudit(t, m.pg)
}

func assertACPAudit(t *testing.T, pg *db.DB) {
	t.Helper()
	rows, err := pg.ListMCPAudit(0, 20)
	if err != nil {
		t.Fatal(err)
	}
	var tools []string
	for _, e := range rows {
		if e.Agent == "scanner-1" && e.Delegator == "alice@example.com" && e.TokenID == 0 {
			tools = append(tools, e.Tool)
		}
	}
	for _, want := range []string{"spawn_task", "export_task_envelope", "list_tasks"} {
		if !slices.Contains(tools, want) {
			t.Errorf("no ACP audit row for %s in %v", want, tools)
		}
	}
	if _, err := pg.ExecContext(t.Context(), `DELETE FROM mcp_audit_log WHERE agent='scanner-1'`); err != nil {
		t.Error(err)
	}
}

// restoreMCPSettings turns on /mcp with no source allowlist and no Basic Auth
// gate, and puts the old settings back after the test.
func restoreMCPSettings(t *testing.T, m *Manager) {
	t.Helper()
	for _, key := range []string{db.SettingMCPServerEnabled, db.SettingMCPServerAccess, basicAuthKey} {
		old, exists, err := m.pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			var rerr error
			if exists {
				rerr = m.pg.SetSetting(key, old)
			} else {
				_, rerr = m.pg.ExecContext(context.Background(), "DELETE FROM settings WHERE key=$1", key)
			}
			if rerr != nil {
				t.Errorf("restore %s: %v", key, rerr)
			}
		})
	}
	for key, value := range map[string]string{basicAuthKey: `{"enabled":false}`, db.SettingMCPServerAccess: `{}`, db.SettingMCPServerEnabled: "true"} {
		if err := m.pg.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}
}
