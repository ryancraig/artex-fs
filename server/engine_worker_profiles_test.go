package server

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

// Issue #141: if the operator saves a different pool profile, the server must replace
// the pinned worker of a running task. This applies also when the slot name and pool size do not change.
func TestWorkerPoolProfileHotReload(t *testing.T) {
	for _, unavailable := range []bool{true, false} {
		t.Run(fmt.Sprintf("old_profile_unavailable=%t", unavailable), func(t *testing.T) {
			g2WorkerProfileHotReloadCase(t, unavailable)
		})
	}
}

// g2WorkerProfileHotReloadCase switches the worker pool from an old profile to
// a new one while a task runs. When unavailable is true, the old profile has
// no provider.
func g2WorkerProfileHotReloadCase(t *testing.T, unavailable bool) {
	m, oldID, newID := g2WorkerProfileFixture(t)
	task, err := m.CreateTask("worker profile switch", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskForTest(t, m, task.ID)
	intentID, err := task.Store.AddIntent(map[string]any{"text": "first intent"}, 0, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	defer e.StopTask(task.ID)
	oldProvider := &resizingProvider{calls: make(chan resizingCall, 4)}
	newProvider := &resizingProvider{calls: make(chan resizingCall, 4)}
	s := &Server{
		m: m, engine: e,
		provByProfile: map[int64]*provEntry{
			newID: {prov: newProvider, cfg: agent.Config{Model: "new-model", Retry: agent.RetryConfig{StreamAttempts: -1}}},
		},
		taskAgents: map[string]*taskAgentBundle{task.ID: {pinnedWorkers: map[int64]*agent.Worker{}}},
	}
	// The unavailable fixture has no usable credentials and no cached
	// provider. workerForTaskSlot must reject it and must not claim work.
	if !unavailable {
		s.provByProfile[oldID] = &provEntry{prov: oldProvider, cfg: agent.Config{Model: "old-model"}}
	}
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	oldResolved := make(chan struct{})
	var once sync.Once
	e.SetWorkerResolver(func(task *Task, slot WorkerSlot) (*agent.Worker, error) {
		worker, resolveErr := s.workerForTaskSlot(task, slot)
		if slot.ProfileID == oldID {
			once.Do(func() { close(oldResolved) })
		}
		return worker, resolveErr
	})
	e.Run(t.Context(), task)
	select {
	case <-oldResolved:
	case <-time.After(5 * time.Second):
		t.Fatal("old slot was never resolved")
	}
	oldCall, intentID := g2BeforeProfileSwitch(t, task, oldProvider, unavailable, intentID)
	// Same count, different profile. Repeated saves must be harmless.
	for range 2 {
		if poolErr := m.SetWorkerPools([]WorkerPool{{ProfileID: newID, Workers: 1}}); poolErr != nil {
			t.Fatal(poolErr)
		}
	}
	if !unavailable {
		g2ReleaseOldSlot(t, oldCall, newProvider)
	}
	g2CheckReplacementWorker(t, e, task, intentID, oldProvider, newProvider)
}

// g2WorkerProfileFixture makes a manager with two worker profiles and a pool
// on the old profile. The test cleanup restores the pool settings.
func g2WorkerProfileFixture(t *testing.T) (m *Manager, oldID, newID int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { closeManagerForTest(t, m) })
	oldPools, poolsSet, err := m.pg.GetSetting(settingWorkerPools)
	if err != nil {
		t.Fatal(err)
	}
	oldWorkers, workersSet, err := m.pg.GetSetting(settingWorkers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for key, value := range map[string]struct {
			text string
			set  bool
		}{settingWorkerPools: {oldPools, poolsSet}, settingWorkers: {oldWorkers, workersSet}} {
			if value.set {
				checkCleanup(t, "restore setting "+key, m.pg.SetSetting(key, value.text))
			} else {
				g2CleanupExec(t, m.pg, "DELETE FROM settings WHERE key=$1", key)
			}
		}
	})
	oldID, err = m.pg.SaveProfile(&db.LLMProfile{Name: "old-worker", Format: "openai", Model: "old-model"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "delete old profile", m.pg.DeleteProfile(oldID)) })
	newID, err = m.pg.SaveProfile(&db.LLMProfile{Name: "new-worker", Format: "openai", Model: "new-model"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "delete new profile", m.pg.DeleteProfile(newID)) })
	if err = m.SetWorkerPools([]WorkerPool{{ProfileID: oldID, Workers: 1}}); err != nil {
		t.Fatal(err)
	}
	return m, oldID, newID
}

// g2NextProviderCall returns the next call of provider, or stops the test
// after five seconds.
func g2NextProviderCall(t *testing.T, provider *resizingProvider) resizingCall {
	t.Helper()
	select {
	case call := <-provider.calls:
		return call
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not call the expected provider")
		return resizingCall{}
	}
}

// g2BeforeProfileSwitch checks the old slot before the switch. With an
// available old profile, it takes the old call and adds a next intent. Else
// it checks that the first intent is still open. It returns the old call and
// the intent that the new slot must claim.
func g2BeforeProfileSwitch(t *testing.T, task *Task, oldProvider *resizingProvider, unavailable bool, intentID int64) (oldCall resizingCall, claimID int64) {
	t.Helper()
	if unavailable {
		node, err := task.Store.GetNode(intentID)
		if err != nil || node == nil || node.State != "open" {
			t.Fatalf("unavailable profile claimed intent: node=%+v err=%v", node, err)
		}
		return resizingCall{}, intentID
	}
	oldCall = g2NextProviderCall(t, oldProvider)
	claimID, err := task.Store.AddIntent(map[string]any{"text": "next intent"}, 0, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	return oldCall, claimID
}

// g2ReleaseOldSlot checks that the switch kept the in-flight call of the old
// slot and did not start the new slot early. Then it releases the old call.
func g2ReleaseOldSlot(t *testing.T, oldCall resizingCall, newProvider *resizingProvider) {
	t.Helper()
	if oldCall.ctx.Err() != nil {
		t.Fatal("profile switch cancelled the in-flight intent")
	}
	select {
	case <-newProvider.calls:
		t.Fatal("replacement started before the old slot settled")
	default:
	}
	close(oldCall.release)
}

// g2CheckReplacementWorker checks that the new slot claims and finishes the
// intent, that the old provider gets no new call, and that StopTask stops it.
func g2CheckReplacementWorker(t *testing.T, e *Engine, task *Task, intentID int64, oldProvider, newProvider *resizingProvider) {
	t.Helper()
	newCall := g2NextProviderCall(t, newProvider)
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "running" || node.Owner != "work#1" {
		t.Fatalf("replacement did not claim intent: node=%+v err=%v", node, err)
	}
	close(newCall.release)
	waitWorkerCondition(t, func() bool {
		node, nodeErr := task.Store.GetNode(intentID)
		if nodeErr != nil {
			return false
		}
		return node != nil && node.State == "done" && e.inflightCount(task.ID) == 0
	})
	select {
	case <-oldProvider.calls:
		t.Fatal("retired slot called the old provider again")
	default:
	}
	if actual, target := e.WorkerCounts(task); actual != 1 || target != 1 {
		t.Fatalf("replacement loop counts=%d/%d, want 1/1", actual, target)
	}
	// StopTask must include the dynamically replaced slot in its wait.
	e.StopTask(task.ID)
	if e.Started(task.ID) {
		t.Fatal("replacement survived StopTask")
	}
}
