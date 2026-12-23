package server

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

// TestIdleSearchStopsTheTask checks stop_after_idle_intents. Intents that end
// before the newest finding do not count. At the limit, the task wraps up and
// ends as done with StopReasonNoNewFindings.
func TestIdleSearchStopsTheTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	// Cleanups run last in, first out: the task delete runs before this close.
	t.Cleanup(func() { closeManagerForTest(t, m) })
	path := filepath.Join(t.TempDir(), "budget.json")
	if err = os.WriteFile(path, []byte(`{"stop_after_idle_intents":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LANTERN_RUN_BUDGET", path)

	task, err := m.CreateTask("idle search", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	g2DeleteTaskAtCleanup(t, m, task.ID)
	id := mustParseID(t, task.ID)
	if err = m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	endIntents(t, task, 2)
	if _, err = m.pg.AddFinding(id, 0, "test", "test", "low", "", "", "test", nil); err != nil {
		t.Fatal(err)
	}
	endIntents(t, task, 2)
	if limit, ended := e.idleSearchLimit(task); limit != 3 || ended != 2 {
		t.Fatalf("limit %d, ended %d: the intents before the finding count", limit, ended)
	}
	if e.stopIdleSearch(t.Context(), task) {
		t.Fatal("the task stopped under its limit")
	}

	endIntents(t, task, 1)
	provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	if !e.stopIdleSearch(t.Context(), task) {
		t.Fatal("the task did not stop at its limit")
	}
	state := task.lifecycleSnapshot()
	if state.Status != "done" || state.StopReason != db.StopReasonNoNewFindings {
		t.Fatalf("settled: %+v", state)
	}
	stored, err := m.pg.GetTask(id)
	if err != nil || stored.Status != "done" || stored.StopReason != db.StopReasonNoNewFindings {
		t.Fatalf("stored: %+v, %v", stored, err)
	}

	// 0 turns the rule off.
	if err = os.WriteFile(path, []byte(`{"stop_after_idle_intents":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if limit, _ := NewEngine(m).idleSearchLimit(task); limit != 0 {
		t.Fatalf("the rule is off, but the limit is %d", limit)
	}
}

// endIntents adds n intents to the task and ends them.
func endIntents(t *testing.T, task *Task, n int) {
	t.Helper()
	for range n {
		intent, err := task.Store.AddIntent(map[string]any{"summary": "probe"}, 0, nil, "test")
		if err != nil {
			t.Fatal(err)
		}
		if err = task.Store.SetIntentState(intent, "done"); err != nil {
			t.Fatal(err)
		}
	}
}
