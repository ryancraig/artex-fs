package server

import (
	"context"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

type resizingCall struct {
	ctx     context.Context
	release chan struct{}
}

type resizingProvider struct{ calls chan resizingCall }

func (p *resizingProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	call := resizingCall{ctx: ctx, release: make(chan struct{})}
	select {
	case p.calls <- call:
	case <-ctx.Done():
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	select {
	case <-call.release:
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("fixture completed")}}, "end_turn", llm.Usage{}, nil
	case <-ctx.Done():
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
}

func (*resizingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	panic("resizing fixture uses non-streaming calls")
}

func waitWorkerCondition(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for worker state")
}

// resizingProviders holds the fixture provider of each worker slot.
type resizingProviders struct {
	mu     sync.Mutex
	byName map[string]*resizingProvider
}

// forSlot returns the provider of the slot name and makes it on first use.
func (r *resizingProviders) forSlot(name string) *resizingProvider {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.byName[name]
	if p == nil {
		p = &resizingProvider{calls: make(chan resizingCall, 4)}
		r.byName[name] = p
	}
	return p
}

// waitCall waits until the slot name executes an intent and returns its call.
func (r *resizingProviders) waitCall(t *testing.T, name string) resizingCall {
	t.Helper()
	var p *resizingProvider
	waitWorkerCondition(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		p = r.byName[name]
		return p != nil
	})
	select {
	case call := <-p.calls:
		return call
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not execute an intent", name)
		return resizingCall{}
	}
}

// Exercises the real worker claim/Execute/settle path. Both slots stay
// blocked in provider calls while the pool shrinks. Only the retained slot can claim
// another intent. When the pool grows again, it must reuse a name, and two loops
// must not run at the same time.
func TestWorkerHotResizeDrainsBeforeReusingSlot(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer closeManagerForTest(t, m)
	task, err := m.CreateTask("resize workers", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskForTest(t, m, task.ID)
	count := 2
	if _, updateErr := m.UpdateTaskMetadata(task.ID, db.TaskPatch{WorkerCount: &count}); updateErr != nil {
		t.Fatal(updateErr)
	}
	for range 2 {
		if _, addErr := task.Store.AddIntent(map[string]any{"text": "fixture"}, 0, nil, "test"); addErr != nil {
			t.Fatal(addErr)
		}
	}
	e := NewEngine(m)
	defer e.StopTask(task.ID)
	providers := &resizingProviders{byName: make(map[string]*resizingProvider)}
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	// Use a pinned pool so that the test can release the blocked call of each slot independently.
	profileID, err := m.pg.SaveProfile(&db.LLMProfile{Name: "resize-fixture", Format: "openai", Model: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { checkCleanup(t, "delete profile", m.pg.DeleteProfile(profileID)) }()
	defer g3RestoreSettings(t, m.pg, settingWorkerPools, settingWorkers)()
	count = 0
	if _, updateErr := m.UpdateTaskMetadata(task.ID, db.TaskPatch{WorkerCount: &count}); updateErr != nil {
		t.Fatal(updateErr)
	}
	workDir := t.TempDir()
	e.SetWorkerResolver(func(_ *Task, slot WorkerSlot) (*agent.Worker, error) {
		w := agent.NewWorker(providers.forSlot(slot.Name), "fixture", workDir, nil, 0, 0)
		w.SetNonStreaming(agent.StaticBool(true))
		return w, nil
	})
	if poolErr := m.SetWorkerPools([]WorkerPool{{ProfileID: profileID, Workers: 2}}); poolErr != nil {
		t.Fatal(poolErr)
	}
	e.Run(t.Context(), task)
	first, second := providers.waitCall(t, "work#1"), providers.waitCall(t, "work#2")
	thirdID, err := task.Store.AddIntent(map[string]any{"text": "next"}, 0, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	checkWorkerResizeShrinkDrains(t, m, e, task, profileID, first, second, thirdID)
	thirdCall := checkWorkerResizeGrowClaims(t, m, e, task, profileID, providers, thirdID)
	close(thirdCall.release)
	close(first.release)
	waitWorkerCondition(t, func() bool {
		node, nodeErr := task.Store.GetNode(thirdID)
		return nodeErr == nil && node != nil && node.State != "running" && e.inflightCount(task.ID) == 0
	})
}

// checkWorkerResizeShrinkDrains shrinks the pool to one slot. It checks that
// both running intents go on and that the retired slot claims no new intent.
func checkWorkerResizeShrinkDrains(t *testing.T, m *Manager, e *Engine, task *Task, profileID int64, first, second resizingCall, thirdID int64) {
	t.Helper()
	if err := m.SetWorkerPools([]WorkerPool{{ProfileID: profileID, Workers: 1}}); err != nil {
		t.Fatal(err)
	}
	if actual, target := e.WorkerCounts(task); actual != 2 || target != 1 {
		t.Fatalf("draining counts=%d/%d, want 2/1", actual, target)
	}
	if second.ctx.Err() != nil || first.ctx.Err() != nil {
		t.Fatal("resize cancelled an executing intent")
	}
	close(second.release)
	waitWorkerCondition(t, func() bool { actual, target := e.WorkerCounts(task); return actual == 1 && target == 1 })
	third, err := task.Store.GetNode(thirdID)
	if err != nil || third.State != "open" {
		t.Fatalf("retired slot claimed queued intent: node=%+v err=%v", third, err)
	}
}

// checkWorkerResizeGrowClaims grows the pool to two slots again. It checks
// that work#2 claims the queued intent and that a rapid shrink and grow does
// not start a second work#2. It returns the call of the queued intent.
func checkWorkerResizeGrowClaims(t *testing.T, m *Manager, e *Engine, task *Task, profileID int64, providers *resizingProviders, thirdID int64) resizingCall {
	t.Helper()
	if err := m.SetWorkerPools([]WorkerPool{{ProfileID: profileID, Workers: 2}}); err != nil {
		t.Fatal(err)
	}
	thirdCall := providers.waitCall(t, "work#2")
	third, err := task.Store.GetNode(thirdID)
	if err != nil || third.State != "running" || third.Owner != "work#2" {
		t.Fatalf("expanded slot did not claim queued intent: node=%+v err=%v", third, err)
	}
	// A rapid shrink/grow must not start a duplicate work#2 while it drains.
	if err := m.SetWorkerPools([]WorkerPool{{ProfileID: profileID, Workers: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetWorkerPools([]WorkerPool{{ProfileID: profileID, Workers: 2}}); err != nil {
		t.Fatal(err)
	}
	if actual, target := e.WorkerCounts(task); actual != 2 || target != 2 || thirdCall.ctx.Err() != nil {
		t.Fatalf("rapid resize interrupted work or duplicated slot: %d/%d err=%v", actual, target, thirdCall.ctx.Err())
	}
	return thirdCall
}

func TestWorkerHotResizeTaskOverrideAndGlobalDefault(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer closeManagerForTest(t, m)
	defer g3RestoreSettings(t, m.pg, settingWorkerPools, settingWorkers)()
	if poolErr := m.SetWorkerPools(nil, 2); poolErr != nil {
		t.Fatal(poolErr)
	}
	e := NewEngine(m)
	global, err := m.CreateTask("global resize fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskForTest(t, m, global.ID)
	defer e.StopTask(global.ID)
	override, err := m.CreateTask("explicit resize fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskForTest(t, m, override.ID)
	defer e.StopTask(override.ID)
	count := 3
	if _, updateErr := m.UpdateTaskMetadata(override.ID, db.TaskPatch{WorkerCount: &count}); updateErr != nil {
		t.Fatal(updateErr)
	}
	e.Run(t.Context(), global)
	e.Run(t.Context(), override)
	checkWorkerResizeGlobalDefault(t, m, e, global, override)
	// Exercise the live PATCH path, then use PATCH to make the task inherit the global value again.
	s := &Server{m: m, engine: e, ctx: t.Context()}
	patch := func(count int) {
		t.Helper()
		req := newTestRequest(t, http.MethodPatch, "/api/tasks/"+override.ID, strings.NewReader(fmt.Sprintf(`{"worker_count":%d}`, count)))
		req.SetPathValue("id", override.ID)
		rec := httptest.NewRecorder()
		s.updateTaskMetadata(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("live patch=%d: %s", rec.Code, rec.Body.String())
		}
	}
	patch(5)
	if actual, target := e.WorkerCounts(override); actual != 5 || target != 5 {
		t.Fatalf("task PATCH did not expand: %d/%d", actual, target)
	}
	patch(0)
	waitWorkerCondition(t, func() bool { actual, target := e.WorkerCounts(override); return actual == 1 && target == 1 })
	persisted, err := m.pg.GetTask(taskIDInt(t, override.ID))
	if err != nil || persisted.WorkerCount != 0 {
		t.Fatalf("inheritance not persisted: task=%+v err=%v", persisted, err)
	}
	// A task rebuilt after restart must use the persisted override policy.
	restored := taskFromPG(persisted, override.Store, m.interceptor)
	if slots, slotErr := workerSlotsForTask(restored, m.WorkerPools(), m.Workers()); slotErr != nil || len(slots) != 1 {
		t.Fatalf("restored task lost concurrency policy: slots=%v err=%v", slots, slotErr)
	}
}

// checkWorkerResizeGlobalDefault changes the global worker count. It checks
// that the task global follows it and that the task override keeps its count.
func checkWorkerResizeGlobalDefault(t *testing.T, m *Manager, e *Engine, global, override *Task) {
	t.Helper()
	if err := m.SetWorkers(4); err != nil {
		t.Fatal(err)
	}
	if actual, target := e.WorkerCounts(global); actual != 4 || target != 4 {
		t.Fatalf("global default did not expand: %d/%d", actual, target)
	}
	if actual, target := e.WorkerCounts(override); actual != 3 || target != 3 {
		t.Fatalf("global setting changed explicit override: %d/%d", actual, target)
	}
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	waitWorkerCondition(t, func() bool { actual, target := e.WorkerCounts(global); return actual == 1 && target == 1 })
	if actual, target := e.WorkerCounts(override); actual != 3 || target != 3 {
		t.Fatalf("global shrink changed explicit override: %d/%d", actual, target)
	}
}
