package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

func TestFindingGroupsNoResultStopReason(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManagerForTest(t, m) })
	marker := fmt.Sprintf("__no_result_groups_%d__", time.Now().UnixNano())
	task, err := m.CreateTask("stopped finding group", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		if _, err := m.pg.ExecContext(context.Background(), `DELETE FROM findings WHERE vulnclass=$1`, marker); err != nil {
			t.Error(err)
		}
		if err := m.pg.DeleteTask(id); err != nil {
			t.Error(err)
		}
	})
	for _, taskID := range []int64{id, 0} {
		if _, err := m.pg.AddFinding(taskID, 0, marker, "", db.SeverityHigh, "", "", "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	engine := NewEngine(m)
	engine.SetAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return &agent.Planner{}, &agent.Worker{} })
	engine.started.Store(task.ID, true)
	for _, tc := range []g2StopReasonCase{
		{name: "persisted no result", dbStatus: "timeout", dbReason: db.StopReasonNoResult, wantStatus: "timeout", wantReason: db.StopReasonNoResult},
		{name: "persisted timeout", dbStatus: "timeout", wantStatus: "timeout"},
		{name: "live no result overrides database", dbStatus: "running", live: true, liveStatus: "timeout", liveReason: db.StopReasonNoResult, wantStatus: "timeout", wantReason: db.StopReasonNoResult},
		{name: "live timeout clears stale reason", dbStatus: "timeout", dbReason: db.StopReasonNoResult, live: true, liveStatus: "timeout", wantStatus: "timeout"},
		{name: "revival clears stale reason", dbStatus: "timeout", dbReason: db.StopReasonNoResult, live: true, liveStatus: "running", wantStatus: "running"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := m.pg.ExecContext(t.Context(), `UPDATE tasks SET status=$2, stop_reason=$3 WHERE id=$1`, id, tc.dbStatus, tc.dbReason); err != nil {
				t.Fatal(err)
			}
			task.updateLifecycle(func(s *taskLifecycleState) { s.Status = tc.liveStatus; s.StopReason = tc.liveReason })
			s := &Server{m: m}
			if tc.live {
				s.engine = engine
			}
			g2CheckStopReasonGroups(t, s, marker, tc)
		})
	}
}

// g2StopReasonCase is a case of TestFindingGroupsNoResultStopReason.
type g2StopReasonCase struct {
	name, dbStatus, dbReason, liveStatus, liveReason, wantStatus, wantReason string
	live                                                                     bool
}

// g2CheckStopReasonGroups reads the finding groups for marker and checks the
// task status and stop reason of each group.
func g2CheckStopReasonGroups(t *testing.T, s *Server, marker string, tc g2StopReasonCase) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.findingGroups(rec, newTestRequest(t, http.MethodGet, "/api/exploration/findings/groups?vulnclass="+marker, http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("groups=%s", rec.Body.String())
	}
	for _, group := range page.Items {
		wantStatus, wantReason := tc.wantStatus, tc.wantReason
		if group["task_id"] == nil {
			wantStatus, wantReason = "", ""
		}
		if group["task_status"] != wantStatus || group["task_stop_reason"] != wantReason {
			t.Fatalf("group=%+v want status=%q reason=%q", group, wantStatus, wantReason)
		}
	}
}

func TestFindingPaginationParam(t *testing.T) {
	for _, test := range []struct {
		raw, name             string
		fallback, upper, want int
	}{
		{name: "missing", raw: "", fallback: 10, upper: 100, want: 10},
		{name: "invalid", raw: "not-a-number", fallback: 10, upper: 100, want: 10},
		{name: "zero", raw: "0", fallback: 10, upper: 100, want: 10},
		{name: "negative", raw: "-2", fallback: 1, upper: 0, want: 1},
		{name: "bounded", raw: "500", fallback: 10, upper: 100, want: 100},
		{name: "valid", raw: "25", fallback: 10, upper: 100, want: 25},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := findingPaginationParam(test.raw, test.fallback, test.upper); got != test.want {
				t.Fatalf("findingPaginationParam(%q,%d,%d)=%d, want %d",
					test.raw, test.fallback, test.upper, got, test.want)
			}
		})
	}
}

func TestFindingGroupsReturnsTaskBucketsAndNormalizesPagination(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeManagerForTest(t, m)
	marker := fmt.Sprintf("__server_finding_groups_%d__", time.Now().UnixNano())
	createdTaskIDs := []int64{}
	defer func() {
		g2CleanupExec(t, m.pg, `DELETE FROM findings WHERE vulnclass=$1`, marker)
		for _, taskID := range createdTaskIDs {
			g2CleanupDBTask(t, m.pg, taskID)
		}
	}()

	taskA, err := m.CreateTask("finding group A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	createdTaskIDs = append(createdTaskIDs, mustTaskID(t, taskA.ID))
	taskB, err := m.CreateTask("finding group B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	createdTaskIDs = append(createdTaskIDs, mustTaskID(t, taskB.ID))

	for i, seed := range []struct {
		taskID   string
		severity string
	}{
		{taskA.ID, db.SeverityCritical},
		{taskA.ID, db.SeverityHigh},
		{taskB.ID, db.SeverityLow},
	} {
		if _, err := m.pg.AddFinding(mustTaskID(t, seed.taskID), 0, marker, "", seed.severity,
			fmt.Sprintf("finding %d", i), "", "test", nil); err != nil {
			t.Fatalf("AddFinding[%d]: %v", i, err)
		}
	}

	s := &Server{m: m}
	page := g2FindingGroupsPage(t, s, "groups", "vulnclass="+marker+"&sort=severity&page=1&limit=1")
	if len(page.Items) != 1 || page.Total != 2 || page.FindingTotal != 3 || page.Page != 1 || page.PageSize != 1 {
		t.Fatalf("unexpected grouped page: %+v", page)
	}
	if page.Items[0].TaskID == nil || *page.Items[0].TaskID != mustTaskID(t, taskA.ID) ||
		page.Items[0].Count != 2 || page.Items[0].Critical != 1 || page.Items[0].High != 1 {
		t.Fatalf("unexpected first group: %+v", page.Items[0])
	}

	page = g2FindingGroupsPage(t, s, "searched groups", "vulnclass="+marker+"&q=finding+2&page=1&limit=10")
	if len(page.Items) != 1 || page.Total != 1 || page.FindingTotal != 1 || page.Items[0].TaskID == nil ||
		*page.Items[0].TaskID != mustTaskID(t, taskB.ID) {
		t.Fatalf("unexpected searched group page: %+v", page)
	}

	page = g2FindingGroupsPage(t, s, "normalized groups", "vulnclass="+marker+"&page=-4&limit=0")
	if page.Page != 1 || page.PageSize != 10 || len(page.Items) != 2 {
		t.Fatalf("pagination was not normalized: %+v", page)
	}
}

// g2FindingGroupPage is the JSON page of the finding groups endpoint.
type g2FindingGroupPage struct {
	Items        []db.FindingGroup `json:"items"`
	Total        int               `json:"total"`
	FindingTotal int               `json:"finding_total"`
	Page         int               `json:"page"`
	PageSize     int               `json:"page_size"`
}

// g2FindingGroupsPage reads one page of finding groups for query. The label
// names the request in a failure message.
func g2FindingGroupsPage(t *testing.T, s *Server, label, query string) g2FindingGroupPage {
	t.Helper()
	request := newTestRequest(t, http.MethodGet, "/api/exploration/findings/groups?"+query, http.NoBody)
	recorder := httptest.NewRecorder()
	s.findingGroups(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("%s status=%d body=%s", label, recorder.Code, recorder.Body.String())
	}
	var page g2FindingGroupPage
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	return page
}

func TestDeepenFindingCreatesAuditedIntentAndRevivesTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeManagerForTest(t, m)

	task, err := m.CreateTask("deepen finding", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := task.Store
	findingNodeID, err := store.AddNode(db.KindFinding, map[string]any{"summary": "source"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustParseID(t, task.ID)
	defer g2CleanupDBTask(t, m.pg, taskID)
	findingID, err := m.pg.AddFinding(taskID, findingNodeID, "test", "source", db.SeverityHigh, "source", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, delErr := m.pg.DeleteFinding(findingID)
		checkCleanup(t, "delete finding", delErr)
	}()
	if statusErr := m.SetTaskStatus(task.ID, "done"); statusErr != nil {
		t.Fatal(statusErr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the test exercises the admit gate but starts no background planner/worker work
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx}
	sub := s.engine.Broadcaster().Subscribe(task.ID)
	defer sub.Close()
	live := sub.Events
	body := bytes.NewBufferString(`{"description":"verify the full exploit chain and keep reproducible evidence"}`)
	req := newTestRequest(t, http.MethodPost, "/api/exploration/findings/1/deepen", body)
	req.SetPathValue("id", strconv.FormatInt(findingID, 10))
	rec := httptest.NewRecorder()
	s.deepenFinding(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("deepen status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		TaskID   string `json:"task_id"`
		IntentID string `json:"intent_id"`
		State    string `json:"state"`
		Queued   bool   `json:"queued"`
	}
	if decodeErr := json.Unmarshal(rec.Body.Bytes(), &response); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	intentID, err := strconv.ParseInt(response.IntentID, 10, 64)
	if err != nil || intentID <= 0 || response.TaskID != task.ID || response.State != "open" || response.Queued {
		t.Fatalf("unexpected response: %+v", response)
	}
	intent, err := store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("intent=%+v err=%v", intent, err)
	}
	if intent.Priority != 10 || intent.Origin != "human" || intent.State != "open" {
		t.Fatalf("intent metadata: %+v", intent)
	}
	if task.Status != "running" || task.Paused || task.Queued {
		t.Fatalf("task was not revived through admission: %+v", task)
	}
	g2CheckDeepenAudit(t, store, intentID, live)

	// After the test deletes its task and node, nobody can deepen the retained finding.
	// The request must get a conflict. It must not silently create orphan work.
	if delErr := m.pg.DeleteTask(taskID); delErr != nil {
		t.Fatal(delErr)
	}
	req = newTestRequest(t, http.MethodPost, "/api/exploration/findings/1/deepen", bytes.NewBufferString(`{"description":"retry"}`))
	req.SetPathValue("id", strconv.FormatInt(findingID, 10))
	rec = httptest.NewRecorder()
	s.deepenFinding(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("deleted origin status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// g2CheckDeepenAudit checks that the store has one system audit for intentID
// and that live sent that same audit one time.
func g2CheckDeepenAudit(t *testing.T, store *db.ExplorationStore, intentID int64, live <-chan db.Activity) {
	t.Helper()
	activity, _, err := store.ActivityList(&intentID, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	var persistedAudit db.Activity
	auditCount := 0
	for _, item := range activity {
		if item.Worker == "system" && strings.Contains(item.Summary, "Manually submitted intent to deepen finding exploitation") {
			persistedAudit = item
			auditCount++
		}
	}
	if auditCount != 1 || persistedAudit.ID <= 0 {
		t.Fatalf("atomic system audit count=%d activity=%+v", auditCount, activity)
	}
	select {
	case broadcast := <-live:
		if broadcast.ID != persistedAudit.ID || broadcast.NodeID == nil || *broadcast.NodeID != intentID ||
			broadcast.CreatedAt.IsZero() {
			t.Fatalf("broadcast must reuse committed activity: broadcast=%+v persisted=%+v", broadcast, persistedAudit)
		}
	default:
		t.Fatal("committed follow-up audit was not broadcast")
	}
	select {
	case duplicate := <-live:
		t.Fatalf("follow-up audit was broadcast more than once: %+v", duplicate)
	default:
	}
}

func TestDeepenFindingValidatesDescription(t *testing.T) {
	s := &Server{}
	tooLong := mustMarshal(t, map[string]string{"description": strings.Repeat("x", maxFindingFollowUpRunes+1)})
	for _, body := range []string{`{}`, `{"description":"   "}`, string(tooLong)} {
		req := newTestRequest(t, http.MethodPost, "/api/exploration/findings/1/deepen", bytes.NewBufferString(body))
		req.SetPathValue("id", "1")
		rec := httptest.NewRecorder()
		s.deepenFinding(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body=%s status=%d response=%s", body, rec.Code, rec.Body.String())
		}
	}
	oversized := `{"description":"` + strings.Repeat("x", (32<<10)+1) + `"}`
	req := newTestRequest(t, http.MethodPost, "/api/exploration/findings/1/deepen", strings.NewReader(oversized))
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	s.deepenFinding(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status=%d response=%s", rec.Code, rec.Body.String())
	}
}

func TestDeepenAdmissionFailureDiscardsFollowUpIntent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	task, err := m.CreateTask("deepen rollback", "leave no orphan intent", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustParseID(t, task.ID)
	defer func() {
		g2CleanupExec(t, m.pg, `UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		deleteTaskForTest(t, m, task.ID)
	}()
	findingNodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "source"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(taskID, findingNodeID, "test", "source", db.SeverityHigh, "source", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := task.Store.ListByKind(db.KindIntent, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var activitiesBefore int
	if countErr := m.pg.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, task.Store.ID()).Scan(&activitiesBefore); countErr != nil {
		t.Fatal(countErr)
	}
	if statusErr := m.SetTaskStatus(task.ID, "done"); statusErr != nil {
		t.Fatal(statusErr)
	}
	// Keep the in-memory handle and graph available, and force the atomic
	// admit UPDATE to reject this soft-deleted row.
	if _, execErr := m.pg.ExecContext(t.Context(), `UPDATE tasks SET deleted_at=now() WHERE id=$1`, taskID); execErr != nil {
		t.Fatal(execErr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx}
	req := newTestRequest(t, http.MethodPost, "/api/exploration/findings/1/deepen",
		bytes.NewBufferString(`{"description":"this intent must be rolled back"}`))
	req.SetPathValue("id", strconv.FormatInt(findingID, 10))
	rec := httptest.NewRecorder()
	s.deepenFinding(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	after, err := task.Store.ListByKind(db.KindIntent, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("failed admission left an orphan follow-up: before=%d after=%d nodes=%+v", len(before), len(after), after)
	}
	var activitiesAfter int
	if err := m.pg.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, task.Store.ID()).Scan(&activitiesAfter); err != nil {
		t.Fatal(err)
	}
	if activitiesAfter != activitiesBefore {
		t.Fatalf("failed admission left an orphan audit: before=%d after=%d", activitiesBefore, activitiesAfter)
	}
}

func TestDeleteFindingsValidation(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		name string
		url  string
		body string
	}{
		{name: "missing scope", url: "/api/exploration/findings", body: `{}`},
		{name: "empty body and query", url: "/api/exploration/findings", body: ""},
		{name: "bad scope", url: "/api/exploration/findings", body: `{"scope":"unknown"}`},
		{name: "selected without ids", url: "/api/exploration/findings", body: `{"scope":"selected","ids":[]}`},
		{name: "selected bad string id", url: "/api/exploration/findings", body: `{"scope":"selected","ids":["abc"]}`},
		{name: "selected zero id", url: "/api/exploration/findings", body: `{"scope":"selected","ids":[0]}`},
		{name: "selected negative id", url: "/api/exploration/findings", body: `{"scope":"selected","ids":["-5"]}`},
		{name: "selected query bad id", url: "/api/exploration/findings?scope=selected&ids=1,bad", body: ""},
		{name: "invalid json", url: "/api/exploration/findings", body: `{`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			var body *strings.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			var req *http.Request
			if body != nil {
				req = newTestRequest(t, http.MethodDelete, tc.url, body)
			} else {
				req = newTestRequest(t, http.MethodDelete, tc.url, http.NoBody)
			}
			s.deleteFindings(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestDeleteFindingsEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManagerForTest(t, m) })

	marker := fmt.Sprintf("__cleanup_endpoint_%d__", time.Now().UnixNano())
	task, err := m.CreateTask("cleanup endpoint test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		g2CleanupExec(t, m.pg, `DELETE FROM findings WHERE vulnclass=$1`, marker)
		g2CleanupExec(t, m.pg, `UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		g2CleanupDBTask(t, m.pg, taskID)
	})

	f1, err := m.pg.AddFinding(taskID, 0, marker, "first", db.SeverityHigh, "s1", "p1", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := m.pg.AddFinding(taskID, 0, marker, "second", db.SeverityLow, "s2", "p2", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	f3, err := m.pg.AddFinding(0, 0, marker, "orphan", db.SeverityMedium, "s3", "p3", "test", nil)
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}

	// Validation errors.
	g2DeleteFindingsRejectsBadRequests(t, s)

	// Selected delete via JSON body (string id).
	rec := httptest.NewRecorder()
	req := newTestRequest(t, http.MethodDelete, "/api/exploration/findings",
		strings.NewReader(fmt.Sprintf(`{"scope":"selected","ids":["%d"]}`, f1)))
	s.deleteFindings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("selected delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	g2CheckDeletedOne(t, rec, "selected delete")

	// Filtered delete via JSON body filters (unassigned only).
	rec = httptest.NewRecorder()
	req = newTestRequest(t, http.MethodDelete, "/api/exploration/findings",
		strings.NewReader(fmt.Sprintf(`{"scope":"filtered","filters":{"vulnclass":%q,"task_id":%q}}`, marker, db.FindingUnassignedTask)))
	s.deleteFindings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	g2CheckDeletedOne(t, rec, "filtered delete")
	if got, getErr := m.pg.GetFinding(f3); getErr != nil || got != nil {
		t.Fatalf("f3 should have been deleted: err=%v", getErr)
	}

	// Archive-state conflict returns 409.
	if _, err := m.pg.ExecContext(t.Context(), `UPDATE tasks SET deleted_at=now() WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	req = newTestRequest(t, http.MethodDelete, "/api/exploration/findings",
		strings.NewReader(fmt.Sprintf(`{"scope":"selected","ids":[%d]}`, f2)))
	s.deleteFindings(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("archive conflict status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := m.pg.ExecContext(t.Context(), `UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}

	// Query-string fallback for filtered cleanup.
	rec = httptest.NewRecorder()
	req = newTestRequest(t, http.MethodDelete, "/api/exploration/findings?scope=filtered&vulnclass="+marker, http.NoBody)
	s.deleteFindings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("query filtered delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	g2CheckDeletedOne(t, rec, "query filtered delete")
	if got, getErr := m.pg.GetFinding(f2); getErr != nil || got != nil {
		t.Fatalf("f2 should have been deleted: err=%v", getErr)
	}
}

// g2CheckDeletedOne checks that the delete answer in rec reports one deleted finding.
func g2CheckDeletedOne(t *testing.T, rec *httptest.ResponseRecorder, label string) {
	t.Helper()
	var resp struct {
		Deleted int64 `json:"deleted"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Deleted != 1 {
		t.Fatalf("%s resp=%s err=%v", label, rec.Body.String(), err)
	}
}

// g2DeleteFindingsRejectsBadRequests checks that the delete endpoint answers
// 400 for each request that is not valid.
func g2DeleteFindingsRejectsBadRequests(t *testing.T, s *Server) {
	t.Helper()
	for _, tc := range []struct {
		name string
		url  string
		body string
	}{
		{name: "missing scope", url: "/api/exploration/findings", body: `{}`},
		{name: "bad scope", url: "/api/exploration/findings", body: `{"scope":"unknown"}`},
		{name: "selected without ids", url: "/api/exploration/findings", body: `{"scope":"selected","ids":[]}`},
		{name: "selected bad id", url: "/api/exploration/findings", body: `{"scope":"selected","ids":["abc"]}`},
		{name: "invalid json", url: "/api/exploration/findings", body: `{`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := newTestRequest(t, http.MethodDelete, tc.url, strings.NewReader(tc.body))
			s.deleteFindings(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}
