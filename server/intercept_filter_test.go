package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
)

func TestInterceptSearchFilterParams(t *testing.T) {
	filter, err := interceptFilterParams(url.Values{"q": []string{"  https://example.test/a?x=1  "}})
	if err != nil || filter.Search != "https://example.test/a?x=1" {
		t.Fatalf("search=%q err=%v", filter.Search, err)
	}
	if _, interceptErr := interceptFilterParams(url.Values{"q": []string{"#0"}}); interceptErr == nil {
		t.Fatal("zero approval id accepted")
	}
	if _, interceptErr := interceptFilterParams(url.Values{"q": []string{"#abc"}}); interceptErr == nil {
		t.Fatal("non-numeric approval id accepted")
	}
	if _, interceptErr := interceptFilterParams(url.Values{"q": []string{strings.Repeat("x", 201)}}); interceptErr == nil {
		t.Fatal("overlong search accepted")
	}
	filter, err = interceptFilterParams(url.Values{"from": []string{"2026-10-01"}, "to": []string{"2026-10-12"}})
	if err != nil || filter.CreatedFrom != "2026-10-01" || filter.CreatedTo != "2026-10-12" {
		t.Fatalf("date filter=%+v err=%v", filter, err)
	}
	if filter, err := interceptFilterParams(url.Values{"decision_source": []string{"manual"}}); err != nil || filter.DecisionSource != "manual" {
		t.Fatalf("manual decision source rejected: %+v %v", filter, err)
	}
	for _, values := range []url.Values{
		{"from": []string{"2026-10-1"}},
		{"to": []string{"not-a-date"}},
		{"from": []string{"2026-10-13"}, "to": []string{"2026-10-12"}},
	} {
		if _, err := interceptFilterParams(values); err == nil {
			t.Fatalf("invalid date filter accepted: %v", values)
		}
	}
}

// interceptGet sends a GET request to the test server, with or without the
// admin token.
type interceptGet = func(path string, auth bool) *httptest.ResponseRecorder

func TestInterceptFilterHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "close database", d.Close()) })
	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m, jwtKey: []byte("approval-filter-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	scope := "approval-http-filter"
	t.Cleanup(func() {
		g1CleanupExec(t, d, `DELETE FROM intercept_pending WHERE task_id IN ($1,$2)`, scope, scope+"-other")
	})
	basePage, err := d.ListAllInterceptsPage(1, 20, db.InterceptApprovalFilter{Status: "denied", DecisionSource: "model"})
	if err != nil {
		t.Fatal(err)
	}
	baseline := basePage.Total
	for _, state := range []string{"pending", "allowed", "denied", "timeout"} {
		if _, err := d.CreateDecidedIntercept(0, 0, scope, "test", "Bash", []byte(`{}`), state, "[Model] fixture"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.CreateDecidedIntercept(0, 0, scope+"-other", "test", "Bash", []byte(`{}`), "denied", "[Model] fixture"); err != nil {
		t.Fatal(err)
	}
	do := func(path string, auth bool) *httptest.ResponseRecorder {
		req := newTestRequest(t, http.MethodGet, path, http.NoBody)
		if auth {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, base := range []string{"/api/intercept/history", "/api/intercept/task/" + scope} {
		checkInterceptListFilters(t, do, base, baseline)
	}
	checkInterceptTaskPages(t, do, scope)
	checkInterceptPendingSummary(t, do, scope)
	checkInterceptTaskHistoryCap(t, d, do, scope)
}

// checkInterceptListFilters checks the auth, the invalid filters and a valid
// filter of one approval list.
func checkInterceptListFilters(t *testing.T, do interceptGet, base string, baseline int) {
	t.Helper()
	if rec := do(base+"?status=denied&decision_source=model", false); rec.Code != 401 {
		t.Fatalf("unprotected list: %d", rec.Code)
	}
	for _, query := range []string{
		"?status=invalid",
		"?decision_source=invalid",
		"?page=1&status=denied%27+OR+1%3D1--",
		"?size=20&decision_source=MODEL",
		"?q=%23abc",
		"?from=2026-10-13&to=2026-10-12",
	} {
		if rec := do(base+query, true); rec.Code != 400 {
			t.Fatalf("invalid filter %s: %d %s", query, rec.Code, rec.Body.String())
		}
	}
	// A filter request without explicit page parameters must still apply the filters.
	rec := do(base+"?status=denied&decision_source=model", true)
	var body struct {
		Items []db.InterceptApprovalRow `json:"items"`
		Total int                       `json:"total"`
		Page  int                       `json:"page"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	want := baseline + 2
	if base != "/api/intercept/history" {
		want = 1
	}
	if body.Total != want || body.Page != 1 {
		t.Fatalf("filter total=%d want=%d page=%d", body.Total, want, body.Page)
	}
	for _, r := range body.Items {
		if r.Status != "denied" || r.DecisionSource != "model" {
			t.Fatalf("nonmatching item: %+v", r)
		}
	}
}

// checkInterceptTaskPages checks the pages of the approval list of a task.
func checkInterceptTaskPages(t *testing.T, do interceptGet, scope string) {
	t.Helper()
	for _, tc := range []struct {
		query             string
		total, rows, page int
	}{
		{"", 4, 4, 0},
		{"?page=2&size=2&decision_source=model", 4, 2, 2},
		{"?page=2&size=1&status=denied&decision_source=model", 1, 0, 2},
		{"?status=denied&decision_source=unknown", 0, 0, 1},
		{"?page=0&size=0&status=pending", 1, 1, 1},
	} {
		rec := do("/api/intercept/task/"+scope+tc.query, true)
		var body struct {
			Items []db.InterceptApprovalRow `json:"items"`
			Total int                       `json:"total"`
			Page  int                       `json:"page"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Total != tc.total || len(body.Items) != tc.rows || body.Page != tc.page {
			t.Fatalf("%s: %d %s", tc.query, rec.Code, rec.Body.String())
		}
	}
}

// checkInterceptPendingSummary checks the pending summary and the pending
// list of a task.
func checkInterceptPendingSummary(t *testing.T, do interceptGet, scope string) {
	t.Helper()
	// Pending summary endpoints must require auth and return lightweight counts
	// without historical rows.
	if rec := do("/api/intercept/pending/summary", false); rec.Code != 401 {
		t.Fatalf("unprotected summary: %d", rec.Code)
	}
	rec := do("/api/intercept/pending/summary", true)
	var globalSummary struct {
		Count int `json:"count"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &globalSummary) != nil || globalSummary.Count < 1 {
		t.Fatalf("global summary: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("/api/intercept/pending/summary?task_id="+scope, true)
	var taskSummary struct {
		Count      int      `json:"count"`
		AgentNames []string `json:"agent_names"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &taskSummary) != nil || taskSummary.Count != 1 || len(taskSummary.AgentNames) != 1 || taskSummary.AgentNames[0] != "test" {
		t.Fatalf("task summary: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("/api/intercept/pending?task_id="+scope, true)
	var taskPending struct {
		Pending []db.InterceptPending `json:"pending"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &taskPending) != nil || len(taskPending.Pending) != 1 {
		t.Fatalf("task pending: %d %s", rec.Code, rec.Body.String())
	}
}

// checkInterceptTaskHistoryCap checks that a task history with no page
// parameters stops at 200 rows.
func checkInterceptTaskHistoryCap(t *testing.T, d *db.DB, do interceptGet, scope string) {
	t.Helper()
	// Unpaginated task history must stay bounded so large tasks never dump full history.
	bigScope := scope + "-cap"
	t.Cleanup(func() { g1CleanupExec(t, d, `DELETE FROM intercept_pending WHERE task_id=$1`, bigScope) })
	if _, err := d.ExecContext(t.Context(), `
		INSERT INTO intercept_pending (task_id, agent_name, tool_name, tool_input, status, reason, decision_source)
		SELECT $1, 'worker', 'Bash', '{}'::jsonb, 'allowed', 'ok', 'rule'
		FROM generate_series(1, 205)`, bigScope); err != nil {
		t.Fatal(err)
	}
	rec := do("/api/intercept/task/"+bigScope, true)
	var cappedTask struct {
		Items []db.InterceptApprovalRow `json:"items"`
		Total int                       `json:"total"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &cappedTask) != nil || len(cappedTask.Items) != 200 || cappedTask.Total != 200 {
		t.Fatalf("unpaginated task cap: %d len=%d total=%d", rec.Code, len(cappedTask.Items), cappedTask.Total)
	}
}
