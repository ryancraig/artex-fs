package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

const (
	envRunBudgetPath    = "LANTERN_RUN_BUDGET"
	maxBudgetFileBytes  = 64 << 10
	defaultToolOutChars = 8000
)

// RunBudget mirrors CUE #RunBudget to cap turns, tokens, cost, and tool output size.
type RunBudget struct {
	MaxTurnsPerIntent  int     `json:"max_turns_per_intent"`
	MaxTokensPerIntent int     `json:"max_tokens_per_intent"`
	MaxTaskTokens      int     `json:"max_task_tokens"`
	MaxCostUSD         float64 `json:"max_cost_usd"`
	ToolOutputChars    int     `json:"tool_output_chars"`
}

// ParseRunBudget verifies raw JSON against CUE #RunBudget and fills schema defaults.
func ParseRunBudget(raw []byte) (RunBudget, error) {
	if strings.TrimSpace(string(raw)) == "" {
		raw = []byte("{}")
	}
	v, err := cueschema.Shared()
	if err != nil {
		return RunBudget{}, err
	}
	var b RunBudget
	if err := v.Verify("#RunBudget", raw, &b); err != nil {
		return RunBudget{}, err
	}
	assert.That(b.MaxTurnsPerIntent >= 0, "parsed turn budget must be non-negative")
	assert.That(b.MaxTaskTokens >= 0, "parsed task token budget must be non-negative")
	return b, nil
}

// LoadRunBudgetFromEnv reads LANTERN_RUN_BUDGET when configured, or returns schema defaults.
func LoadRunBudgetFromEnv() (budget RunBudget, err error) {
	path := strings.TrimSpace(os.Getenv(envRunBudgetPath))
	if path == "" {
		return ParseRunBudget(nil)
	}
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return RunBudget{}, fmt.Errorf("open run budget dir: %w", err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	base := filepath.Base(clean)
	info, err := root.Stat(base)
	if err != nil {
		return RunBudget{}, fmt.Errorf("stat run budget: %w", err)
	}
	if info.Size() > maxBudgetFileBytes {
		return RunBudget{}, fmt.Errorf("run budget exceeds %d bytes", maxBudgetFileBytes)
	}
	raw, err := root.ReadFile(base)
	if err != nil {
		return RunBudget{}, fmt.Errorf("read run budget: %w", err)
	}
	assert.That(len(raw) <= maxBudgetFileBytes, "budget file bytes must stay bounded")
	assert.That(base != "", "budget filename must not be empty")
	return ParseRunBudget(raw)
}

// BudgetTracker tracks cumulative token and cost usage against a RunBudget.
type BudgetTracker struct {
	mu          sync.Mutex
	budget      RunBudget
	taskTokens  int
	taskCostUSD float64
}

// NewBudgetTracker creates a BudgetTracker for b.
func NewBudgetTracker(b RunBudget) *BudgetTracker {
	tracker := &BudgetTracker{budget: b}
	assert.That(tracker != nil, "budget tracker must not be nil")
	assert.That(tracker.taskTokens == 0, "new budget tracker must start at zero tokens")
	return tracker
}

// Record adds tokens and cost and returns a non-empty reason when usage hits a cap.
func (t *BudgetTracker) Record(tokens int, costUSD float64) (exceeded bool, reason string) {
	if t == nil {
		return false, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if tokens > 0 {
		t.taskTokens += tokens
	}
	if costUSD > 0 {
		t.taskCostUSD += costUSD
	}
	assert.That(t.taskTokens >= 0, "tracked task tokens must be non-negative")
	assert.That(t.taskCostUSD >= 0, "tracked task cost must be non-negative")
	if t.budget.MaxTaskTokens > 0 && t.taskTokens >= t.budget.MaxTaskTokens {
		return true, fmt.Sprintf("task token budget exhausted (%d/%d)", t.taskTokens, t.budget.MaxTaskTokens)
	}
	if t.budget.MaxCostUSD > 0 && t.taskCostUSD >= t.budget.MaxCostUSD {
		return true, fmt.Sprintf("task cost budget exhausted ($%.4f/$%.4f)", t.taskCostUSD, t.budget.MaxCostUSD)
	}
	return false, ""
}
