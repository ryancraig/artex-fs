package server

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/db"
)

func TestBudgetHooksStopTheTarget(t *testing.T) {
	reason := ""
	h := steerHooks{
		budget:      func() string { return reason },
		budgetCalls: &atomic.Int64{},
		nudges:      &atomic.Int64{},
		limit:       2,
		label:       "worker-1 · #7",
	}
	if blocked, _, _ := h.PreToolUse(t.Context(), "Bash", []byte(`{"command":"curl http://127.0.0.1"}`)); blocked {
		t.Fatal("a tool call under the budget was blocked")
	}
	reason = "the intent used 120 tokens of its limit of 100 (max_tokens_per_intent)"
	blocked, msg, _ := h.PreToolUse(t.Context(), "Bash", []byte(`{"command":"curl http://127.0.0.1"}`))
	if !blocked || !strings.Contains(msg, "max_tokens_per_intent") {
		t.Fatalf("a network tool after the budget: blocked=%v %q", blocked, msg)
	}
	for i := 2; i <= budgetWrapupCalls; i++ {
		if blocked, _, _ := h.PreToolUse(t.Context(), "record_finding", []byte(`{}`)); blocked {
			t.Fatalf("wrap-up call %d was blocked", i)
		}
	}
	if blocked, _, _ := h.PreToolUse(t.Context(), "record_finding", []byte(`{}`)); !blocked {
		t.Fatal("a call after the wrap-up calls was not blocked")
	}
	thinkingOnly := []llm.Message{{Role: llm.RoleAssistant}}
	if _, blocking, _ := h.Stop(t.Context(), thinkingOnly); len(blocking) > 0 {
		t.Fatal("a worker over its budget got an empty-turn nudge")
	}
}

func TestATaskPausesAtItsBudget(t *testing.T) {
	m := proxyTestManager(t)
	task, err := m.CreateTask("budget task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g1CleanupDeleteTask(t, m, task.ID) })
	s := newAdmissionTestServer(m, nil)
	m.SetTaskControlMutex(&s.concMu)
	s.engine.SetBudgetPauseHandler(s.pauseTaskForBudget)

	path := filepath.Join(t.TempDir(), "budget.json")
	writeBudget := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		// The file can change two times in the same second of its mtime.
		future := time.Now().Add(time.Duration(len(body)) * time.Second)
		if err := os.Chtimes(path, future, future); err != nil {
			t.Fatal(err)
		}
	}
	writeBudget(`{"max_tokens_per_intent":500,"max_task_tokens":2000}`)
	t.Setenv("LANTERN_RUN_BUDGET", path)

	// Cache reads do not count as tokens. InputTokens is the total input, so
	// the first call has 400 uncached input tokens.
	for _, u := range []db.LLMUsage{
		{TaskID: task.ID, IntentID: 7, InputTokens: 90400, OutputTokens: 200, CacheRead: 90000, Status: "ok"},
		{TaskID: task.ID, InputTokens: 900, OutputTokens: 100, Status: "ok"},
	} {
		if err := m.pg.InsertLLMUsage(&u); err != nil {
			t.Fatal(err)
		}
	}
	if reason, taskWide := s.engine.budgetReason(task.ID, 7); reason == "" || taskWide {
		t.Fatalf("the intent limit: %q %v", reason, taskWide)
	}
	if s.engine.isBudgetHeld(task.ID) || s.engine.taskOverBudget(task.ID) {
		t.Fatal("the task is under its limit of 2000 tokens")
	}

	if err := m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, InputTokens: 500, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	s.engine.forgetBudget(task.ID, 0)
	if !s.engine.taskOverBudget(task.ID) {
		t.Fatal("the task used 2100 tokens of 2000")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !task.lifecycleSnapshot().Paused && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if got := task.lifecycleSnapshot(); !got.Paused || got.PauseReason != pauseReasonBudget || !s.engine.IsPaused(task.ID) {
		t.Fatalf("the task did not pause for its budget: %+v", got)
	}

	writeBudget(`{"max_tokens_per_intent":500,"max_task_tokens":250000}`)
	if s.engine.taskOverBudget(task.ID) {
		t.Fatal("the raised limit was not read")
	}
}
