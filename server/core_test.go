package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
)

// coreTestClient sends authorized requests to the HTTP mux of a core test.
type coreTestClient struct {
	t   *testing.T
	h   http.Handler
	tok string
}

// do sends one request and decodes the JSON body. A body that is not JSON
// gives a nil map. The caller checks the status code.
func (c coreTestClient) do(method, path string, body any) (code int, out map[string]any) {
	c.t.Helper()
	var r *http.Request
	if body != nil {
		r = newTestRequest(c.t, method, path, bytes.NewReader(mustMarshal(c.t, body)))
	} else {
		r = newTestRequest(c.t, method, path, http.NoBody)
	}
	r.Header.Set("Authorization", "Bearer "+c.tok)
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, r)
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		c.t.Logf("%s %s: body is not JSON: %v", method, path, err)
	}
	return rec.Code, out
}

// doRetry retries on 5xx (transient DB conflicts from parallel test packages).
func (c coreTestClient) doRetry(method, path string, body any) (code int, out map[string]any) {
	c.t.Helper()
	for i := 0; i < 5; i++ {
		code, out = c.do(method, path, body)
		if code < 500 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	return code, out
}

// TestCoreTaskLifecyclePG exercises the migrated core (tasks/exploration on PG)
// through the real HTTP mux: create → goal nodes seeded → list → delete cascade.
func TestCoreTaskLifecyclePG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeManagerForTest(t, m)
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td, BuildInfo{})
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	c := coreTestClient{t: t, h: s.Handler(), tok: tok}

	// create a task → 201, returns PG task (string id + exploration_id)
	code, out := c.doRetry("POST", "/api/tasks", map[string]string{"description": "smoke", "goal": "test SQLi/XSS"})
	if code != 201 {
		t.Fatalf("create task: %d (%v)", code, out)
	}
	id, ok := out["id"].(string)
	expID := int64(g3As[float64](t, out["exploration_id"], "exploration_id"))
	if !ok || id == "" || expID == 0 {
		t.Fatalf("bad task payload: %v", out)
	}

	waitCoreGoalNodes(t, m, expID)

	// it shows in the task list
	code, out = c.doRetry("GET", "/api/tasks", nil)
	if code != 200 {
		t.Fatalf("list tasks: %d (%v)", code, out)
	}

	// The task detail header consumes the top-level engine mode while some clients
	// read the active-task snapshot. Keep both representations in sync.
	code, out = c.doRetry("GET", "/api/stats?task="+id, nil)
	if code != 200 {
		t.Fatalf("task stats: %d (%v)", code, out)
	}
	activeTask, ok := out["active_task"].(map[string]any)
	if !ok || activeTask["engine_mode"] != out["engine_mode"] {
		t.Fatalf("engine mode mismatch: top=%v active_task=%v", out["engine_mode"], activeTask)
	}

	// delete → cascade removes the exploration subgraph and selected related data
	seeded := seedCoreTaskDeleteData(t, m, id, expID)
	// A non-canonical path still resolves to the one canonical task key for the
	// barrier, workspace, in-memory registry and DB delete.
	code, out = c.doRetry("DELETE", "/api/tasks/000"+id, map[string]bool{
		"delete_files":       true,
		"delete_findings":    true,
		"delete_llm_records": true,
	})
	if code != 200 {
		t.Fatalf("delete task: %d", code)
	}
	checkCoreTaskDeleteResponse(t, out)
	checkCoreTaskDeleted(t, m, id, expID, seeded)
}

// waitCoreGoalNodes waits until the exploration expID owns a goal node.
// The server adds the goal nodes in the background, so the wait polls briefly.
func waitCoreGoalNodes(t *testing.T, m *Manager, expID int64) {
	t.Helper()
	var goals []*db.Node
	var err error
	for i := 0; i < 30; i++ {
		goals, err = m.pg.Exploration(expID).ListByKind("goal", 10)
		if err != nil || len(goals) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) < 1 {
		t.Fatalf("expected goal nodes seeded, got %d", len(goals))
	}
}

// coreTaskDeleteData is the data that a task delete must remove.
type coreTaskDeleteData struct {
	taskDir, transcriptPath, sidechainPath string
	findingID                              int64
}

// seedCoreTaskDeleteData writes files, a finding and an LLM record for task id.
func seedCoreTaskDeleteData(t *testing.T, m *Manager, id string, expID int64) coreTaskDeleteData {
	t.Helper()
	d := coreTaskDeleteData{taskDir: filepath.Join(m.dir, "tasks", id)}
	if err := os.MkdirAll(d.taskDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.taskDir, "artifact.txt"), []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	transcriptBase := "exp" + strconv.FormatInt(expID, 10) + "-main"
	d.transcriptPath = filepath.Join(m.dir, "transcripts", transcriptBase+".jsonl")
	d.sidechainPath = filepath.Join(m.dir, "transcripts", transcriptBase)
	if err := os.MkdirAll(filepath.Join(d.sidechainPath, "subagents"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.transcriptPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.sidechainPath, "subagents", "child.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(mustParseID(t, id), 0, "__core_task_delete__", "", db.SeverityHigh, "summary", "evidence", "tester", nil)
	if err != nil {
		t.Fatal(err)
	}
	d.findingID = findingID
	if err := m.pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.InsertLLMRecord(&db.LLMRecord{TaskID: id, SessionID: "delete-test", Status: "ok", RequestBody: "secret"}); err != nil {
		t.Fatal(err)
	}
	return d
}

// checkCoreTaskDeleteResponse checks the counts in the delete response.
func checkCoreTaskDeleteResponse(t *testing.T, out map[string]any) {
	t.Helper()
	if deleted, ok := out["files_deleted"].(bool); !ok || !deleted {
		t.Fatalf("expected files_deleted response, got %v", out)
	}
	if deleted, ok := out["findings_deleted"].(float64); !ok || deleted != 1 {
		t.Fatalf("expected one deleted finding, got %v", out)
	}
	if deleted, ok := out["llm_records_deleted"].(float64); !ok || deleted != 1 {
		t.Fatalf("expected one deleted LLM record, got %v", out)
	}
}

// checkCoreTaskDeleted checks that the delete removed all data of task id.
func checkCoreTaskDeleted(t *testing.T, m *Manager, id string, expID int64, d coreTaskDeleteData) {
	t.Helper()
	if _, err := os.Stat(d.taskDir); !os.IsNotExist(err) {
		t.Fatalf("task directory should be deleted, stat err=%v", err)
	}
	for _, path := range []string{d.transcriptPath, d.sidechainPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("task transcript should be deleted (%s), stat err=%v", path, err)
		}
	}
	if got, err := m.pg.GetTask(mustParseID(t, id)); err != nil || got != nil {
		t.Fatalf("task should be deleted from PG: got=%+v err=%v", got, err)
	}
	if finding, err := m.pg.GetFinding(d.findingID); err != nil || finding != nil {
		t.Fatalf("finding should be deleted, got finding=%+v err=%v", finding, err)
	}
	var llmRecords int
	if err := m.pg.QueryRowContext(t.Context(), `SELECT count(*) FROM llm_records WHERE task_id=$1`, id).Scan(&llmRecords); err != nil || llmRecords != 0 {
		t.Fatalf("task LLM records should be deleted, count=%d err=%v", llmRecords, err)
	}
	var n int
	if err := m.pg.QueryRowContext(t.Context(), `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, expID).Scan(&n); err != nil {
		t.Fatalf("count exploration nodes: %v", err)
	}
	if n != 0 {
		t.Fatalf("exploration nodes should be cascade-deleted, got %d", n)
	}
}
