package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

func newAdmissionTestServer(m *Manager, available func(*Task) bool) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := NewEngine(m)
	planner, worker := new(agent.Planner), new(agent.Worker)
	e.SetAuthoritativeAgentResolver(func(task *Task) (*agent.Planner, *agent.Worker) {
		if available == nil || available(task) {
			return planner, worker
		}
		return nil, nil
	})
	return &Server{m: m, engine: e, ctx: ctx, chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
}

func restoreConcurrencySetting(t *testing.T, m *Manager) func() {
	t.Helper()
	enabled, limit := m.ConcurrencyLimit()
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	return func() {
		if err := m.SetConcurrency(enabled, limit); err != nil {
			t.Errorf("restore concurrency setting: %v", err)
		}
	}
}

func TestAdmitAlreadyRunningTaskDoesNotQueueAfterLimitDecrease(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)

	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(true, 1); setErr != nil {
		t.Fatal(setErr)
	}

	running, err := m.CreateTask("already admitted", "accept follow-up", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := m.CreateTask("other admitted task", "occupy lowered limit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, running.ID)
		deleteTaskForTest(t, m, holder.ID)
	}()

	s := newAdmissionTestServer(m, nil)
	// Simulate a task whose long-lived loops started before the operator lowered the
	// limit. The other live task makes the current count exceed the new limit.
	s.engine.started.Store(running.ID, true)
	queued, err := s.admitTask(context.Background(), running, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if queued || running.Queued {
		t.Fatalf("already-running task was re-queued: queued=%v task=%+v", queued, running)
	}
}

func TestAdmissionDoesNotOverwriteConcurrentTerminalStatus(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(false, defaultConcurrencyLimit); setErr != nil {
		t.Fatal(setErr)
	}

	task, err := m.CreateTask("stale admission", "preserve terminal writer", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskForTest(t, m, task.ID)

	// Model an Engine terminal commit that occurs after the admit code captured its
	// in-memory snapshot, but before the scheduler UPDATE. The test writes to the DB
	// directly, so the live handle keeps its old status. This gives a fixed order of events.
	taskID := mustParseID(t, task.ID)
	if setErr := m.pg.SetStatus(taskID, "done"); setErr != nil {
		t.Fatal(setErr)
	}
	s := newAdmissionTestServer(m, nil)
	if _, admitErr := s.admitTask(context.Background(), task, "resume"); admitErr == nil {
		t.Fatal("stale admission overwrote a concurrent terminal transition")
	}
	stored, err := m.pg.GetTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.Status != "done" || stored.Queued || stored.Paused {
		t.Fatalf("terminal state changed by stale admission: %+v", stored)
	}
}

func TestAdmitKeepsQueuedBootstrapMode(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)

	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(true, 1); setErr != nil {
		t.Fatal(setErr)
	}

	holder, err := m.CreateTask("queue holder", "occupy slot", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	queuedTask, err := m.CreateTask("queued bootstrap", "must decompose goals", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, holder.ID)
		deleteTaskForTest(t, m, queuedTask.ID)
	}()
	if enqueueErr := m.EnqueueTask(context.Background(), queuedTask.ID, "bootstrap"); enqueueErr != nil {
		t.Fatal(enqueueErr)
	}
	firstQueuedAt := queuedTask.QueuedAt

	s := newAdmissionTestServer(m, nil)
	queued, err := s.admitTask(context.Background(), queuedTask, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if !queued || queuedTask.QueueMode != "bootstrap" || queuedTask.QueuedAt != firstQueuedAt {
		t.Fatalf("re-admission changed bootstrap FIFO state: queued=%v task=%+v", queued, queuedTask)
	}
}

func TestTerminalTaskQueuedByAdmissionKeepsExecutionBarrier(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(true, 1); setErr != nil {
		t.Fatal(setErr)
	}

	holder, err := m.CreateTask("slot holder", "hold", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("terminal follow-up", "must wait", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, holder.ID)
		deleteTaskForTest(t, m, task.ID)
	}()
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "follow-up"}, 10, nil, "human")
	if err != nil {
		t.Fatal(err)
	}
	if setErr := m.SetTaskStatus(task.ID, "done"); setErr != nil {
		t.Fatal(setErr)
	}

	s := newAdmissionTestServer(m, nil)
	queued, err := s.admitTask(context.Background(), task, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if !queued || !task.Queued || task.Status != "running" || !s.engine.IsPaused(task.ID) {
		t.Fatalf("queued terminal admission lost gate: queued=%v task=%+v enginePaused=%v", queued, task, s.engine.IsPaused(task.ID))
	}
	if execCtx := s.engine.execContextFor(context.Background(), task.ID); execCtx.Err() == nil {
		t.Fatal("queued terminal task received a live execution context")
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("queued intent changed before admission: node=%+v err=%v", node, err)
	}
}

func TestTimedOutTaskRevivalResetsClockAndSettlingAcrossFIFO(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(true, 1); setErr != nil {
		t.Fatal(setErr)
	}

	holder, err := m.CreateTask("timeout revival holder", "occupy slot", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("timed out follow-up", "run with a fresh clock", nil, 120, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, holder.ID)
		deleteTaskForTest(t, m, task.ID)
	}()
	if _, stampErr := m.StampTaskFirstRun(task.ID); stampErr != nil {
		t.Fatal(stampErr)
	}
	oldClock := task.lifecycleSnapshot()
	if oldClock.FirstRunAt == 0 || oldClock.DeadlineAt == 0 {
		t.Fatalf("test setup did not stamp the original clock: %+v", oldClock)
	}
	if setErr := m.SetTaskStatus(task.ID, "timeout"); setErr != nil {
		t.Fatal(setErr)
	}

	s := newAdmissionTestServer(m, nil)
	s.engine.settling.Store(task.ID, true)
	s.engine.deadline.Store(task.ID, oldClock.DeadlineAt)
	s.engine.stamped.Store(task.ID, true)
	s.engine.coordStarted.Store(task.ID, true)

	queued, err := s.admitTask(context.Background(), task, "resume")
	if err != nil {
		t.Fatal(err)
	}
	checkTimedOutTaskQueuedFresh(t, s, task, queued)

	// Release the only slot and promote the revived task. The test server uses a
	// cancelled root context so no real Agent call races these state assertions.
	s.engine.Pause(holder.ID, agent.AbortPausedByUser)
	if err := m.ApplyTaskPause(holder.ID); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency(context.Background())
	runningState := task.lifecycleSnapshot()
	if runningState.Queued || runningState.Paused || s.engine.IsPaused(task.ID) || s.engine.isSettling(task.ID) {
		t.Fatalf("revived task did not leave FIFO ready to execute: state=%+v enginePaused=%v settling=%v",
			runningState, s.engine.IsPaused(task.ID), s.engine.isSettling(task.ID))
	}
	if execCtx := s.engine.execContextFor(context.Background(), task.ID); execCtx.Err() != nil {
		t.Fatalf("revived task did not receive a live execution context: %v", context.Cause(execCtx))
	}
	if _, ok := s.engine.coordStarted.Load(task.ID); !ok {
		t.Fatal("revived timeout task did not start a fresh deadline coordinator")
	}
}

// checkTimedOutTaskQueuedFresh checks that a revived timed-out task waits in
// the FIFO without its old clock, its old settle gate or its first-run stamp.
func checkTimedOutTaskQueuedFresh(t *testing.T, s *Server, task *Task, queued bool) {
	t.Helper()
	queuedState := task.lifecycleSnapshot()
	if !queued || !queuedState.Queued || queuedState.Status != "running" ||
		queuedState.FirstRunAt != 0 || queuedState.DeadlineAt != 0 {
		t.Fatalf("timed-out task was not reset before FIFO wait: queued=%v state=%+v", queued, queuedState)
	}
	if s.engine.isSettling(task.ID) {
		t.Fatal("timed-out task retained the old settling gate while queued")
	}
	if _, ok := s.engine.deadline.Load(task.ID); ok {
		t.Fatal("timed-out task retained the old in-memory deadline")
	}
	if _, ok := s.engine.stamped.Load(task.ID); ok {
		t.Fatal("timed-out task retained the old first-run stamp")
	}
	stored, err := s.m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.TimeoutSeconds != 120 || stored.FirstRunAt != nil || stored.DeadlineAt != nil {
		t.Fatalf("persisted timeout revival clock/config mismatch: %+v", stored)
	}
}

func TestQueuedTaskCanPauseAndResumeAtFIFOTail(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(true, 1); setErr != nil {
		t.Fatal(setErr)
	}

	holder, err := m.CreateTask("slot holder", "hold", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("pause queued", "resume later", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, holder.ID)
		deleteTaskForTest(t, m, task.ID)
	}()
	s := newAdmissionTestServer(m, nil)
	if setErr := m.SetTaskPaused(task.ID, true); setErr != nil {
		t.Fatal(setErr)
	}
	s.engine.Pause(task.ID, agent.AbortPausedByUser)

	first, err := s.applyTaskControl(context.Background(), task, "resume")
	if err != nil || !first.Queued || task.QueuedAt == 0 {
		t.Fatalf("first resume: result=%+v task=%+v err=%v", first, task, err)
	}
	firstQueuedAt := task.QueuedAt
	if _, applyErr := s.applyTaskControl(context.Background(), task, "pause"); applyErr != nil {
		t.Fatal(applyErr)
	}
	if !task.Paused || task.Queued || task.QueuedAt != 0 {
		t.Fatalf("pause did not leave queue: %+v", task)
	}
	time.Sleep(2 * time.Millisecond)
	second, err := s.applyTaskControl(context.Background(), task, "resume")
	if err != nil || !second.Queued {
		t.Fatalf("second resume: result=%+v task=%+v err=%v", second, task, err)
	}
	if task.QueuedAt <= firstQueuedAt {
		t.Fatalf("resumed task did not move to FIFO tail: first=%d second=%d", firstQueuedAt, task.QueuedAt)
	}
}

func TestReadyFIFOIsAdmittedBeforeNewTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(true, 2); setErr != nil {
		t.Fatal(setErr)
	}

	holder, err := m.CreateTask("slot holder", "hold", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	older, err := m.CreateTask("older queued", "first", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := m.CreateTask("new admission", "second", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, holder.ID)
		deleteTaskForTest(t, m, older.ID)
		deleteTaskForTest(t, m, incoming.ID)
	}()
	s := newAdmissionTestServer(m, nil)
	if enqueueErr := m.EnqueueTask(context.Background(), older.ID, "resume"); enqueueErr != nil {
		t.Fatal(enqueueErr)
	}
	s.engine.Pause(older.ID, agent.AbortPausedByOrchestrator)

	queued, err := s.admitTask(context.Background(), incoming, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if !queued || !incoming.Queued || incoming.QueuedAt <= older.QueuedAt {
		t.Fatalf("new task bypassed ready FIFO: queued=%v older=%+v incoming=%+v", queued, older, incoming)
	}
	s.reconcileConcurrency(context.Background())
	if older.Queued || !incoming.Queued {
		t.Fatalf("FIFO promotion order wrong: older=%+v incoming=%+v", older, incoming)
	}
}

func TestUnavailableTaskReleasesSlotForReadyQueue(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(true, 1); setErr != nil {
		t.Fatal(setErr)
	}

	unavailable, err := m.CreateTask("unavailable llm", "park", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ready, err := m.CreateTask("ready queued", "run", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, unavailable.ID)
		deleteTaskForTest(t, m, ready.ID)
	}()
	s := newAdmissionTestServer(m, func(task *Task) bool { return task.ID != unavailable.ID })
	s.engine.started.Store(unavailable.ID, true)
	if err := m.EnqueueTask(context.Background(), ready.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	s.engine.Pause(ready.ID, agent.AbortPausedByOrchestrator)

	s.reconcileConcurrency(context.Background())
	if !unavailable.Queued || !s.engine.IsPaused(unavailable.ID) {
		t.Fatalf("unavailable task still occupies slot: %+v", unavailable)
	}
	if ready.Queued || s.engine.IsPaused(ready.ID) {
		t.Fatalf("ready task was not promoted: %+v", ready)
	}
}

func TestUnavailableTaskWaitsForActiveLLMCallBeforeParking(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	defer restoreConcurrencySetting(t, m)()
	if setErr := m.SetConcurrency(true, 1); setErr != nil {
		t.Fatal(setErr)
	}

	active, err := m.CreateTask("active profile edit", "finish current call", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := m.CreateTask("waiting task", "respect active call", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, active.ID)
		deleteTaskForTest(t, m, waiting.ID)
	}()

	available := map[string]bool{active.ID: true, waiting.ID: true}
	s := newAdmissionTestServer(m, func(task *Task) bool { return available[task.ID] })
	s.engine.started.Store(active.ID, true)
	if err := m.EnqueueTask(context.Background(), waiting.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	s.engine.Pause(waiting.ID, agent.AbortPausedByOrchestrator)

	// Model a manual chain edit that makes the task's next-call resolution
	// unavailable while its old provider is still serving the current call.
	s.engine.BeginLLMCall(active.ID)
	available[active.ID] = false
	s.reconcileConcurrency(context.Background())
	if active.Queued || s.engine.IsPaused(active.ID) {
		t.Fatalf("active LLM call was cancelled/parked after profile edit: %+v", active)
	}
	if !waiting.Queued {
		t.Fatalf("waiting task bypassed active provider call: %+v", waiting)
	}

	s.engine.EndLLMCall(active.ID)
	s.reconcileConcurrency(context.Background())
	if !active.Queued || !s.engine.IsPaused(active.ID) {
		t.Fatalf("unavailable task was not parked after its call ended: %+v", active)
	}
	if waiting.Queued || s.engine.IsPaused(waiting.ID) {
		t.Fatalf("ready FIFO task was not admitted after active call ended: %+v", waiting)
	}
}

func TestRerunAdmissionFailureRestoresIntentState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	task, err := m.CreateTask("failed rerun admission", "restore intent", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustParseID(t, task.ID)
	defer func() {
		g1CleanupExec(t, m.pg, `UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		deleteTaskForTest(t, m, task.ID)
	}()
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "retry"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if setErr := task.Store.SetIntentBlockedReason(intentID, "network_unavailable"); setErr != nil {
		t.Fatal(setErr)
	}
	if setErr := m.SetTaskStatus(task.ID, "done"); setErr != nil {
		t.Fatal(setErr)
	}
	if _, execErr := m.pg.ExecContext(t.Context(), `UPDATE tasks SET deleted_at=now() WHERE id=$1`, taskID); execErr != nil {
		t.Fatal(execErr)
	}

	s := newAdmissionTestServer(m, nil)
	req := newTestRequest(t, http.MethodPost, "/api/tasks/1/intents/1/rerun", http.NoBody)
	req.SetPathValue("id", task.ID)
	req.SetPathValue("iid", fmt.Sprintf("%d", intentID))
	rec := httptest.NewRecorder()
	s.rerunIntent(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "blocked" || node.BlockedReason != "network_unavailable" {
		t.Fatalf("rerun rollback: node=%+v err=%v", node, err)
	}
}

func TestTaskLLMResolutionRejectsInvalidExplicitProfile(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)

	profileID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:   fmt.Sprintf("invalid-resolution-%d", time.Now().UnixNano()),
		Format: "openai",
		Model:  "invalid-model",
		APIKey: "test-key",
		Proxy:  "invalid-proxy-without-scheme",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("invalid resolution", "report unavailable", db.TaskCreateOptions{
		LLMProfileIDs: []int64{profileID},
	})
	if err != nil {
		checkCleanup(t, "delete profile", m.pg.DeleteProfile(profileID))
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, task.ID)
		checkCleanup(t, "delete profile", m.pg.DeleteProfile(profileID))
	}()

	s := &Server{m: m, provByProfile: map[int64]*provEntry{}}
	got, err := s.resolveTaskRoleLLM(task, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if got.Available || got.Source != "task_chain" || got.ProfileID == nil || *got.ProfileID != profileID {
		t.Fatalf("resolution=%+v, want unavailable explicit task profile", got)
	}
}

// An Agent binding outranks the task's LLM chain. Roles without a binding continue to use
// the chain, so a binding for one role does not move the others off it.
func TestTaskLLMResolutionPrefersAgentBindingOverTaskChain(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)

	stamp := time.Now().UnixNano()
	boundID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("bound-resolution-%d", stamp), Format: "openai",
		Model: "bound-model", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	chainID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("chain-resolution-%d", stamp), Format: "openai",
		Model: "chain-model", APIKey: "test-key",
	})
	if err != nil {
		checkCleanup(t, "delete profile", m.pg.DeleteProfile(boundID))
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("binding precedence", "prefer the bound profile", db.TaskCreateOptions{
		LLMProfileIDs: []int64{chainID},
	})
	if err != nil {
		checkCleanup(t, "delete profile", m.pg.DeleteProfile(boundID))
		checkCleanup(t, "delete profile", m.pg.DeleteProfile(chainID))
		t.Fatal(err)
	}
	defer func() {
		deleteTaskForTest(t, m, task.ID)
		checkCleanup(t, "unbind worker profile", m.pg.SetAgentLLMProfile("worker", nil))
		checkCleanup(t, "delete profile", m.pg.DeleteProfile(boundID))
		checkCleanup(t, "delete profile", m.pg.DeleteProfile(chainID))
	}()

	s := &Server{m: m, provByProfile: map[int64]*provEntry{}}
	got, err := s.resolveTaskRoleLLM(task, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "task_chain" || got.Model != "chain-model" {
		t.Fatalf("resolution=%+v, want the task chain while no binding exists", got)
	}

	if setErr := m.pg.SetAgentLLMProfile("worker", &boundID); setErr != nil {
		t.Fatal(setErr)
	}
	got, err = s.resolveTaskRoleLLM(task, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Available || got.Source != "agent_binding" || got.Model != "bound-model" {
		t.Fatalf("resolution=%+v, want the agent binding to outrank the task chain", got)
	}

	got, err = s.resolveTaskRoleLLM(task, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "task_chain" || got.Model != "chain-model" {
		t.Fatalf("resolution=%+v, want an unbound role to keep using the task chain", got)
	}
}

func TestTaskLLMResolutionReportsDatabaseFailure(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	task, err := m.CreateTask("resolution storage failure", "return server error", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	req := newTestRequest(t, http.MethodGet, "/api/tasks/1/llm/resolution", http.NoBody)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskLLMResolutionHandler(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTokenStatsWithoutTaskReturnsStableShape(t *testing.T) {
	s := &Server{m: &Manager{tasks: map[string]*Task{}}}
	req := newTestRequest(t, http.MethodGet, "/api/exploration/tokens?task=missing", http.NoBody)
	rec := httptest.NewRecorder()
	s.tokenStats(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Workers  []db.TokenUsage        `json:"workers"`
		Sessions []db.SessionTokenUsage `json:"sessions"`
		Total    TokenTotalDTO          `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Workers == nil || payload.Sessions == nil {
		t.Fatalf("empty collections must serialize as arrays: %s", rec.Body.String())
	}
}

func TestBatchControlLimitCountsDeduplicatedIDs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	s := newAdmissionTestServer(m, nil)

	request := func(handler http.HandlerFunc, path string, pathValues map[string]string, payload any) *httptest.ResponseRecorder {
		body, marshalErr := json.Marshal(payload)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		req := newTestRequest(t, http.MethodPost, path, bytes.NewReader(body))
		for key, value := range pathValues {
			req.SetPathValue(key, value)
		}
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}
	rec := request(s.controlTasksBatch, "/api/tasks/control/batch", nil, map[string]any{
		"task_ids": []string{" 0009223372036854775807 ", "9223372036854775807", " bad-id ", "bad-id"},
		"action":   "pause",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("normalized task ids status=%d body=%s", rec.Code, rec.Body.String())
	}
	var normalizedPayload struct {
		Items []batchControlItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &normalizedPayload); err != nil {
		t.Fatal(err)
	}
	if len(normalizedPayload.Items) != 2 || normalizedPayload.Items[0].ID != "9223372036854775807" ||
		normalizedPayload.Items[1].ID != "bad-id" || normalizedPayload.Items[1].Error != "bad task id" {
		t.Fatalf("normalized task response=%+v", normalizedPayload.Items)
	}

	repeatedTasks := make([]string, maxBatchControlIDs+1)
	for i := range repeatedTasks {
		repeatedTasks[i] = "missing"
	}
	rec = request(s.controlTasksBatch, "/api/tasks/control/batch", nil, map[string]any{
		"task_ids": repeatedTasks,
		"action":   "pause",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("deduplicated task ids status=%d body=%s", rec.Code, rec.Body.String())
	}
	var taskPayload struct {
		Items []batchControlItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &taskPayload); err != nil {
		t.Fatal(err)
	}
	if len(taskPayload.Items) != 1 || taskPayload.Items[0].ID != "missing" {
		t.Fatalf("deduplicated task response=%+v", taskPayload.Items)
	}

	uniqueTasks := make([]string, maxBatchControlIDs+1)
	for i := range uniqueTasks {
		uniqueTasks[i] = fmt.Sprintf("missing-%d", i)
	}
	rec = request(s.controlTasksBatch, "/api/tasks/control/batch", nil, map[string]any{
		"task_ids": uniqueTasks,
		"action":   "pause",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unique task ids status=%d body=%s", rec.Code, rec.Body.String())
	}

}

func TestPauseTaskToolPersistsAndDequeuesTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	task, err := m.CreateTask("orchestrated pause", "persist queued pause", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskForTest(t, m, task.ID)
	if enqueueErr := m.EnqueueTask(context.Background(), task.ID, "bootstrap"); enqueueErr != nil {
		t.Fatal(enqueueErr)
	}

	s := newAdmissionTestServer(m, nil)
	s.engine.Pause(task.ID, agent.Causef("queued_for_admission", "queued", "test queue barrier"))
	input, err := json.Marshal(map[string]string{"task_id": task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, toolErr := s.toolPauseTask().Call(context.Background(), input, nil); toolErr != nil {
		t.Fatal(toolErr)
	}
	if !task.Paused || task.Queued || task.QueueMode != "bootstrap" || !s.engine.IsPaused(task.ID) {
		t.Fatalf("tool pause did not persist/dequeue task: %+v enginePaused=%v", task, s.engine.IsPaused(task.ID))
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || !stored.Paused || stored.Queued {
		t.Fatalf("stored task=%+v, want paused and dequeued", stored)
	}
}

func TestPauseTaskToolUsesOrchestratorCancellationCause(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeManagerForTest(t, m)
	task, err := m.CreateTask("orchestrated pause cause", "keep audit reason", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskForTest(t, m, task.ID)

	s := newAdmissionTestServer(m, nil)
	execCtx := s.engine.execContextFor(context.Background(), task.ID)
	input, err := json.Marshal(map[string]string{"task_id": task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.toolPauseTask().Call(context.Background(), input, nil); err != nil {
		t.Fatal(err)
	}
	if code, _, _, ok := agent.AbortReason(execCtx); !ok || code != "paused_by_orchestrator" {
		t.Fatalf("pause_task cancellation code=%q ok=%v, want paused_by_orchestrator", code, ok)
	}
}
