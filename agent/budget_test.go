package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
)

func TestParseRunBudgetDefaultsAndTracking(t *testing.T) {
	b, err := ParseRunBudget(nil)
	if err != nil {
		t.Fatalf("ParseRunBudget defaults failed: %v", err)
	}
	if b.MaxTurnsPerIntent != 0 || b.ToolOutputChars != defaultToolOutChars || b.StopAfterIdleIntents != 10 {
		t.Fatalf("unexpected defaults: %+v", b)
	}
	if off, offErr := ParseRunBudget([]byte(`{"stop_after_idle_intents":0}`)); offErr != nil || off.StopAfterIdleIntents != 0 {
		t.Fatalf("the idle rule turned off: %+v %v", off, offErr)
	}
	for _, bad := range []string{`{"stop_after_idle_intents":-1}`, `{"stop_after_idle_intents":1001}`} {
		if _, badErr := ParseRunBudget([]byte(bad)); badErr == nil {
			t.Errorf("ParseRunBudget accepted %s", bad)
		}
	}

	custom, err := ParseRunBudget([]byte(`{"max_task_tokens":1000,"max_cost_usd":0.50}`))
	if err != nil {
		t.Fatalf("ParseRunBudget custom failed: %v", err)
	}
	if !custom.Limited() {
		t.Fatal("a budget with a token limit is not limited")
	}
	if reason, _ := custom.Exceeded(Usage{Tokens: 600, CostUSD: 0.2}, Usage{}); reason != "" {
		t.Fatalf("under the limit, got %q", reason)
	}
	if reason, taskWide := custom.Exceeded(Usage{Tokens: 1100}, Usage{}); reason == "" || !taskWide {
		t.Fatalf("the task token limit: %q %v", reason, taskWide)
	}
}

func TestWorkerScopedOverviewAndBudgetTurns(t *testing.T) {
	t.Setenv("LANTERN_WORKER_SCOPED_OVERVIEW", "1")
	intent := &db.Node{ID: 7, Payload: []byte(`{"summary":"test /search","asset_ids":[100]}`)}
	rendered := renderWorkerGraphOverview(sampleOverview(), intent)
	for _, want := range []string{`"goals"`, `"finding_list"`, `"open_intents_omitted":30`, `"cold_digests_omitted":2`, "related to intent 7"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("the scoped overview has no %s: %s", want, rendered)
		}
	}
	if strings.Contains(rendered, `"coverage"`) || strings.Contains(rendered, `"related_tasks":`) {
		t.Fatalf("the scoped overview kept a block that it replaces with a count: %s", rendered)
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
	// A budget file that does not set max_turns_per_intent keeps the limit
	// of the worker agent: no limit when the agent sets none.
	if err := os.WriteFile(budgetPath, []byte(`{"tool_output_chars":10000}`), 0o600); err != nil {
		t.Fatalf("write budget: %v", err)
	}
	if got := effectiveWorkerMaxTurns(0); got != 0 {
		t.Fatalf("a budget file with no turn limit gave %d turns, want 0 (no limit)", got)
	}
	if got := workerToolOutputChars(); got != 10000 {
		t.Fatalf("the tool output limit is %d, want 10000", got)
	}
	if err := os.WriteFile(budgetPath, []byte(`{"max_turns_per_intent":18}`), 0o600); err != nil {
		t.Fatalf("write budget: %v", err)
	}
	if got := workerToolOutputChars(); got != defaultToolOutChars {
		t.Fatalf("the tool output limit is %d, want the default %d", got, defaultToolOutChars)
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

func TestBudgetSourceReloadsAChangedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "budget.json")
	if err := os.WriteFile(path, []byte(`{"max_task_tokens":1000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envRunBudgetPath, path)
	var src BudgetSource
	b, err := src.Load()
	if err != nil || b.MaxTaskTokens != 1000 {
		t.Fatalf("first load: %+v %v", b, err)
	}
	if err = os.WriteFile(path, []byte(`{"max_task_tokens":250000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err = src.Load(); err != nil || b.MaxTaskTokens != 250000 {
		t.Fatalf("the raised limit was not read: %+v %v", b, err)
	}
	t.Setenv(envRunBudgetPath, "")
	if b, err = src.Load(); err != nil || b.Limited() {
		t.Fatalf("with no file the budget sets no limit: %+v %v", b, err)
	}
}

func TestBudgetExceededOrder(t *testing.T) {
	b := RunBudget{MaxTokensPerIntent: 100, MaxTaskTokens: 1000, MaxCostUSD: 2}
	if r, wide := b.Exceeded(Usage{Tokens: 10}, Usage{Tokens: 100}); r == "" || wide {
		t.Errorf("the intent limit: %q %v", r, wide)
	}
	if r, wide := b.Exceeded(Usage{Tokens: 10, CostUSD: 2.5}, Usage{Tokens: 100}); r == "" || !wide {
		t.Errorf("the task limit comes first: %q %v", r, wide)
	}
	if r, _ := (RunBudget{}).Exceeded(Usage{Tokens: 1 << 40, CostUSD: 1e6}, Usage{Tokens: 1 << 40}); r != "" {
		t.Errorf("a budget with no limit reported %q", r)
	}
}
