package server

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

// TestStalledPlannerRoundsStopTheTask checks the planner rounds that end with
// an open goal, no new intent and no intent to run. The first such round wakes
// the planner again at once. A round that adds an intent starts the count
// again. At stalledPlannerRounds, the task wraps up with
// StopReasonNoNewFindings.
func TestStalledPlannerRoundsStopTheTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManagerForTest(t, m) })
	path := filepath.Join(t.TempDir(), "budget.json")
	if err = os.WriteFile(path, []byte(`{"stop_after_idle_intents":10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LANTERN_RUN_BUDGET", path)
	task := stallTestTask(t, m)
	e := NewEngine(m)

	e.noteStalledRound(task, e.intentCount(task))
	if n := e.stalledCount(task.ID); n != 1 || !drainWake(task) {
		t.Fatalf("first stalled round: count %d, or no wake-up", n)
	}
	if e.stopStalledSearch(t.Context(), task) {
		t.Fatal("the task stopped after one stalled round")
	}

	// A round that adds an intent does not stall, even when the intent ended
	// before the check.
	before := e.intentCount(task)
	endIntents(t, task, 1)
	e.noteStalledRound(task, before)
	if n := e.stalledCount(task.ID); n != 0 {
		t.Fatalf("a round that added an intent counted as stalled: %d", n)
	}
	// A round that leaves an open intent does not stall.
	if _, err = task.Store.AddIntent(map[string]any{"summary": "open"}, 0, nil, "test"); err != nil {
		t.Fatal(err)
	}
	e.noteStalledRound(task, e.intentCount(task))
	if n := e.stalledCount(task.ID); n != 0 {
		t.Fatalf("a round with an open intent counted as stalled: %d", n)
	}
	stallEndOpenIntents(t, task)

	e.noteStalledRound(task, e.intentCount(task))
	e.noteStalledRound(task, e.intentCount(task))
	if n := e.stalledCount(task.ID); n != stalledPlannerRounds || !drainWake(task) {
		t.Fatalf("two stalled rounds: count %d, or no wake-up", n)
	}
	provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	if !e.stopStalledSearch(t.Context(), task) {
		t.Fatal("the task did not stop after two stalled rounds")
	}
	state := task.lifecycleSnapshot()
	if state.Status != "done" || state.StopReason != db.StopReasonNoNewFindings {
		t.Fatalf("settled: %+v", state)
	}
}

// TestStalledPlannerRoundsWithTheIdleRuleOff checks that with
// stop_after_idle_intents 0 a stalled task does not stop, and that only the
// first stalled round wakes the planner at once. Later rounds wait for the
// heartbeat, so a planner that adds nothing does not run in a loop.
func TestStalledPlannerRoundsWithTheIdleRuleOff(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManagerForTest(t, m) })
	path := filepath.Join(t.TempDir(), "budget.json")
	if err = os.WriteFile(path, []byte(`{"stop_after_idle_intents":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LANTERN_RUN_BUDGET", path)
	task := stallTestTask(t, m)
	e := NewEngine(m)

	e.noteStalledRound(task, e.intentCount(task))
	if !drainWake(task) {
		t.Fatal("the first stalled round did not wake the planner")
	}
	e.noteStalledRound(task, e.intentCount(task))
	if drainWake(task) {
		t.Fatal("the second stalled round woke the planner with the rule off")
	}
	if e.stopStalledSearch(t.Context(), task) {
		t.Fatal("the task stopped with the rule off")
	}
	if status := task.lifecycleSnapshot().Status; status != "running" {
		t.Fatalf("status %q, want running", status)
	}
}

// stallTestTask returns a running task with one open goal.
func stallTestTask(t *testing.T, m *Manager) *Task {
	t.Helper()
	task, err := m.CreateTask("stalled planner", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	g2DeleteTaskAtCleanup(t, m, task.ID)
	if err = m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err = task.Store.AddGoal(map[string]any{"text": "find issues"}, "system"); err != nil {
		t.Fatal(err)
	}
	if open, err := task.Store.HasOpenGoal(); err != nil || !open {
		t.Fatalf("open goal: %v, %v", open, err)
	}
	return task
}

// stallEndOpenIntents ends each open intent of the task.
func stallEndOpenIntents(t *testing.T, task *Task) {
	t.Helper()
	open, err := task.Store.Frontier(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range open {
		if err = task.Store.SetIntentState(n.ID, "done"); err != nil {
			t.Fatal(err)
		}
	}
}

// drainWake reports whether the task has a planner wake-up, and takes it.
func drainWake(task *Task) bool {
	select {
	case <-task.notify:
		return true
	default:
		return false
	}
}
