package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

type scopeFixture struct {
	t *testing.T
	m *Manager
	s *Server
	h http.Handler
	k string
}

func newScopeFixture(t *testing.T, dir string) *scopeFixture {
	t.Helper()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); closeManagerForTest(t, m) })
	s := New(ctx, m, dir, dir, dir, BuildInfo{})
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &scopeFixture{t: t, m: m, s: s, h: s.Handler(), k: token}
}

func (f *scopeFixture) call(method, path, body string) (code int, out map[string]any) {
	f.t.Helper()
	req := newTestRequest(f.t, method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.k)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		f.t.Fatalf("%s %s: status=%d body=%q", method, path, rec.Code, rec.Body.String())
	}
	return rec.Code, out
}

func (f *scopeFixture) create(scope string) *Task {
	f.t.Helper()
	code, out := f.call(http.MethodPost, "/api/tasks", `{"description":"scope test","goal":"test","scope":`+scope+`}`)
	if code != http.StatusCreated {
		f.t.Fatalf("create: status=%d body=%v", code, out)
	}
	id, isString := out["id"].(string)
	if !isString {
		f.t.Fatalf("create: id is %T, want string: %v", out["id"], out)
	}
	// The fixture closes the manager in an earlier cleanup, so this delete runs
	// first. A task that stays would add its scope to the next run.
	f.t.Cleanup(func() { deleteTaskForTest(f.t, f.m, id) })
	task, ok := f.m.Task(id)
	if !ok {
		f.t.Fatalf("task %q not found", id)
	}
	return task
}

func bashBlocked(t *testing.T, task *Task, command string) bool {
	t.Helper()
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: id})
	blocked, _, _ := task.Guard.Hooks().PreToolUse(ctx, "Bash", input)
	return blocked
}

func TestTaskCreationNeedsScope(t *testing.T) {
	t.Setenv("LANTERN_SCOPE_POLICY", "")
	f := newScopeFixture(t, t.TempDir())
	for name, body := range map[string]string{
		"no scope":      `{"description":"x","goal":"y"}`,
		"empty scope":   `{"description":"x","goal":"y","scope":{}}`,
		"only a denial": `{"description":"x","goal":"y","scope":{"denied_hosts":["a.example.com"]}}`,
		"URL as host":   `{"description":"x","goal":"y","scope":{"allowed_hosts":["https://a.example.com/"]}}`,
		"bad CIDR":      `{"description":"x","goal":"y","scope":{"allowed_cidrs":["10.0.0.0/99"]}}`,
		"unknown field": `{"description":"x","goal":"y","scope":{"allowed_host":["a.example.com"]}}`,
	} {
		if code, out := f.call(http.MethodPost, "/api/tasks", body); code != http.StatusBadRequest {
			t.Errorf("%s: status=%d body=%v", name, code, out)
		}
	}
}

func TestTaskScopeLimitsToolsAndProxies(t *testing.T) {
	t.Setenv("LANTERN_SCOPE_POLICY", "")
	f := newScopeFixture(t, t.TempDir())
	task := f.create(`{"allowed_hosts":["app.example.com"],"allowed_cidrs":["192.0.2.0/24"]}`)
	for command, want := range map[string]bool{
		"ls -la":                             false,
		"curl https://app.example.com/login": false,
		"nmap 192.0.2.7":                     false,
		"nmap 198.51.100.7":                  true,
		"curl https://other.example.com/":    true,
	} {
		if got := bashBlocked(t, task, command); got != want {
			t.Errorf("blocked(%q) = %t, want %t", command, got, want)
		}
	}
	if reason := f.m.CheckProxyTarget("app.example.com", 443); reason != "" {
		t.Errorf("proxy refused an allowed host: %s", reason)
	}
	if f.m.CheckProxyTarget("other.example.com", 443) == "" {
		t.Error("proxy allowed a host outside the scope")
	}

	task.updateLifecycle(func(state *taskLifecycleState) { state.Status = "done" })
	if reason := f.m.CheckProxyTarget("app.example.com", 443); reason != "" {
		t.Errorf("proxy refused a completed task with a recent tool call: %s", reason)
	}
	task.scopeUsedAt.Store(time.Now().Add(-2 * scopeActiveWindow).Unix())
	if f.m.CheckProxyTarget("app.example.com", 443) == "" {
		t.Error("proxy allowed the scope of a completed task without a recent tool call")
	}
	target := &url.URL{Scheme: "https", Host: "app.example.com"}
	if err := f.s.repeaterCheckScope(target); err != nil {
		t.Errorf("the operator cannot replay a completed task: %v", err)
	}

	code, out := f.call(http.MethodPut, "/api/tasks/"+task.ID+"/scope-policy", `{"allowed_hosts":["other.example.com"]}`)
	if code != http.StatusOK {
		t.Fatalf("change scope: status=%d body=%v", code, out)
	}
	if bashBlocked(t, task, "curl https://other.example.com/") || !bashBlocked(t, task, "curl https://app.example.com/") {
		t.Error("the guard did not use the new scope")
	}
	if code, _ := f.call(http.MethodPut, "/api/tasks/"+task.ID+"/scope-policy", `{}`); code != http.StatusBadRequest {
		t.Errorf("empty scope: status=%d, want 400", code)
	}
}

func TestTaskScopeAndPolicyFileUseTheStricterRule(t *testing.T) {
	policy := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(policy, []byte(`{"allowed_hosts":["*.example.com"],"denied_hosts":["pay.example.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LANTERN_SCOPE_POLICY", policy)
	f := newScopeFixture(t, t.TempDir())
	task := f.create(`{"allowed_hosts":["app.example.com","pay.example.com","app.example.org"]}`)
	for command, want := range map[string]bool{
		"curl https://app.example.com/": false,
		"curl https://pay.example.com/": true,
		"curl https://app.example.org/": true,
		"curl https://web.example.com/": true,
	} {
		if got := bashBlocked(t, task, command); got != want {
			t.Errorf("blocked(%q) = %t, want %t", command, got, want)
		}
	}
}

func TestRestartKeepsScopeAndPausesTaskWithoutOne(t *testing.T) {
	policy := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(policy, []byte(`{"allowed_hosts":["*.example.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LANTERN_SCOPE_POLICY", policy)
	dir := t.TempDir()
	first := newScopeFixture(t, dir)
	scoped := first.create(`{"allowed_hosts":["app.example.com"]}`)
	fileOnly := first.create(`{}`)

	t.Setenv("LANTERN_SCOPE_POLICY", "")
	second := newScopeFixture(t, dir)
	restored, ok := second.m.Task(scoped.ID)
	if !ok || bashBlocked(t, restored, "curl https://app.example.com/") || !bashBlocked(t, restored, "curl https://web.example.com/") {
		t.Fatal("the restart did not keep the task scope")
	}
	paused, ok := second.m.Task(fileOnly.ID)
	if !ok {
		t.Fatal("task not restored")
	}
	if state := paused.lifecycleSnapshot(); !state.Paused || state.PauseReason != "paused_by_scope" {
		t.Fatalf("paused=%t reason=%q", state.Paused, state.PauseReason)
	}
	if code, out := second.call(http.MethodPost, "/api/tasks/"+paused.ID+"/resume", `{}`); code < 400 {
		t.Fatalf("resume without a scope: status=%d body=%v", code, out)
	}
	if code, out := second.call(http.MethodPut, "/api/tasks/"+paused.ID+"/scope-policy", `{"allowed_hosts":["app.example.com"]}`); code != http.StatusOK {
		t.Fatalf("set scope: status=%d body=%v", code, out)
	}
	if code, out := second.call(http.MethodPost, "/api/tasks/"+paused.ID+"/resume", `{}`); code != http.StatusOK {
		t.Fatalf("resume with a scope: status=%d body=%v", code, out)
	}
}

func TestAgentTaskInheritsScope(t *testing.T) {
	t.Setenv("LANTERN_SCOPE_POLICY", "")
	f := newScopeFixture(t, t.TempDir())
	parent := f.create(`{"allowed_hosts":["app.example.com"]}`)
	id, err := strconv.ParseInt(parent.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.s.inheritedScope("", []int64{id}); !strings.Contains(got, "app.example.com") {
		t.Errorf("source task scope = %q", got)
	}
	if got := f.s.inheritedScope("", nil); got != "" {
		t.Errorf("scope without a parent = %q", got)
	}
}

func TestMCPScopeOwner(t *testing.T) {
	f := newScopeFixture(t, t.TempDir())
	add := func(name string, scope ...string) int64 {
		created, err := f.m.pg.Companies().CreateCompanyWithScope(name, "", nil, "")
		if err != nil {
			t.Fatal(err)
		}
		// The fixture closes the manager in an earlier cleanup, so this delete
		// runs first. The fixed names need an empty table on the next run.
		t.Cleanup(func() { checkCleanup(t, "delete company "+name, f.m.pg.Companies().DeleteCompany(created.ID)) })
		if added, _, invalid, errs := f.m.pg.Companies().AddScope(created.ID, scope, "test"); added != len(scope) || invalid != 0 {
			t.Fatalf("added=%d errors=%v", added, errs)
		}
		return created.ID
	}
	mine := add("scope-owner-a", "owner-a.example", "10.77.0.0/16")
	add("scope-owner-b", "owner-b.example", "10.77.9.0/24")
	token := &db.APIToken{CompanyIDs: []int64{mine}}
	for raw, allowed := range map[string]bool{
		`{"allowed_hosts":["app.owner-a.example"]}`: true,
		`{"allowed_hosts":["*.owner-a.example"]}`:   true,
		`{"allowed_cidrs":["10.77.1.0/24"]}`:        true,
		`{"allowed_hosts":["10.77.1.5"]}`:           true,
		``:                                          false,
		`{"allowed_hosts":["owner-a.example","app.owner-b.example"]}`: false,
		`{"allowed_cidrs":["10.77.9.0/24"]}`:                          false,
		`{"allowed_cidrs":["10.77.0.0/16"]}`:                          false,
		`{"allowed_cidrs":["10.0.0.0/8"]}`:                            false,
	} {
		msg := f.s.mcpCheckScopeOwner(t.Context(), token, json.RawMessage(raw))
		if (msg == "") != allowed {
			t.Errorf("scope %s: allowed=%t message=%q", raw, allowed, msg)
		}
	}
	if msg := f.s.mcpCheckScopeOwner(t.Context(), &db.APIToken{}, nil); msg != "" {
		t.Errorf("a token without a company limit: %s", msg)
	}
}
