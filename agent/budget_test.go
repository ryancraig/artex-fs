package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRunBudgetDefaultsAndTracking(t *testing.T) {
	b, err := ParseRunBudget(nil)
	if err != nil {
		t.Fatalf("ParseRunBudget defaults failed: %v", err)
	}
	if b.MaxTurnsPerIntent != 30 || b.ToolOutputChars != defaultToolOutChars {
		t.Fatalf("unexpected defaults: %+v", b)
	}

	custom, err := ParseRunBudget([]byte(`{"max_task_tokens":1000,"max_cost_usd":0.50}`))
	if err != nil {
		t.Fatalf("ParseRunBudget custom failed: %v", err)
	}
	tracker := NewBudgetTracker(custom)
	if exceeded, _ := tracker.Record(600, 0.20); exceeded {
		t.Fatalf("expected under budget")
	}
	if exceeded, reason := tracker.Record(500, 0.10); !exceeded || reason == "" {
		t.Fatalf("expected token budget exceeded, got exceeded=%v reason=%q", exceeded, reason)
	}
}

func TestWorkerScopedOverviewAndBudgetTurns(t *testing.T) {
	t.Setenv("LANTERN_WORKER_SCOPED_OVERVIEW", "1")
	data := map[string]any{
		"coverage":  map[string]any{"x": 1},
		"history":   []any{"old1", "old2"},
		"dead_ends": []any{"d1"},
		"findings":  []any{"f1"},
		"assets":    make([]any, 20),
	}
	rendered := renderWorkerGraphOverview(data)
	if strings.Contains(rendered, `"history"`) || strings.Contains(rendered, `"dead_ends"`) {
		t.Fatalf("expected bloated keys pruned in scoped overview: %s", rendered)
	}
	if !strings.Contains(rendered, `"findings"`) {
		t.Fatalf("expected findings retained in scoped overview: %s", rendered)
	}

	budgetPath := filepath.Join(t.TempDir(), "budget.json")
	if err := os.WriteFile(budgetPath, []byte(`{"max_turns_per_intent":18}`), 0o600); err != nil {
		t.Fatalf("write budget: %v", err)
	}
	t.Setenv(envRunBudgetPath, budgetPath)
	if got := effectiveWorkerMaxTurns(0); got != 18 {
		t.Fatalf("expected 18 turns from LANTERN_RUN_BUDGET, got %d", got)
	}
	if got := effectiveWorkerMaxTurns(12); got != 12 {
		t.Fatalf("expected explicit turns 12 preserved, got %d", got)
	}

	t.Setenv(envRunBudgetPath, filepath.Join("..", "policy", "sshadowforge-budget.json"))
	repoBudget, err := LoadRunBudgetFromEnv()
	if err != nil {
		t.Fatalf("LoadRunBudgetFromEnv on repo policy failed: %v", err)
	}
	if repoBudget.MaxTurnsPerIntent <= 0 || repoBudget.MaxCostUSD <= 0 {
		t.Fatalf("unexpected repo budget: %+v", repoBudget)
	}
}
