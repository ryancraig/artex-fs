package agent

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

const (
	envRunBudgetPath    = "LANTERN_RUN_BUDGET"
	defaultToolOutChars = 30000
)

// RunBudget mirrors CUE #RunBudget to cap turns, tokens, cost, and tool output size.
type RunBudget struct {
	MaxTurnsPerIntent  int     `json:"max_turns_per_intent"`
	MaxTokensPerIntent int     `json:"max_tokens_per_intent"`
	MaxTaskTokens      int     `json:"max_task_tokens"`
	MaxCostUSD         float64 `json:"max_cost_usd"`
	ToolOutputChars    int     `json:"tool_output_chars"`
	// StopAfterIdleIntents is the number of intents that can end in a row
	// with no new finding before the task wraps up. 0 turns the rule off.
	StopAfterIdleIntents int `json:"stop_after_idle_intents"`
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
func LoadRunBudgetFromEnv() (RunBudget, error) {
	path := strings.TrimSpace(os.Getenv(envRunBudgetPath))
	if path == "" {
		return ParseRunBudget(nil)
	}
	raw, _, err := readPolicyFile(path)
	if err != nil {
		return RunBudget{}, fmt.Errorf("run budget: %w", err)
	}
	return ParseRunBudget(raw)
}

// Usage is the recorded model use of a task or of one intent.
type Usage = db.UsageTotal

// Limited reports whether b sets a token or cost limit.
func (b RunBudget) Limited() bool {
	return b.MaxTokensPerIntent > 0 || b.MaxTaskTokens > 0 || b.MaxCostUSD > 0
}

// Exceeded returns the first limit that task or intent use reached, and
// whether that limit is for the whole task. It returns "" when use is under every limit.
func (b RunBudget) Exceeded(task, intent Usage) (reason string, taskWide bool) {
	assert.That(task.Tokens >= 0 && intent.Tokens >= 0, "recorded tokens are not negative")
	if b.MaxTaskTokens > 0 && task.Tokens >= int64(b.MaxTaskTokens) {
		return fmt.Sprintf("the task used %d tokens of its limit of %d (max_task_tokens)", task.Tokens, b.MaxTaskTokens), true
	}
	if b.MaxCostUSD > 0 && task.CostUSD >= b.MaxCostUSD {
		return fmt.Sprintf("the task cost $%.2f of its limit of $%.2f (max_cost_usd)", task.CostUSD, b.MaxCostUSD), true
	}
	if b.MaxTokensPerIntent > 0 && intent.Tokens >= int64(b.MaxTokensPerIntent) {
		return fmt.Sprintf("the intent used %d tokens of its limit of %d (max_tokens_per_intent)", intent.Tokens, b.MaxTokensPerIntent), false
	}
	return "", false
}

// BudgetSource reads the LANTERN_RUN_BUDGET file again when the file changes,
// so a raised limit applies without a restart. The zero value is ready to use.
type BudgetSource struct {
	file   policyFile
	mu     sync.Mutex
	parsed bool
	budget RunBudget
	err    error
}

// Load returns the current run budget.
func (s *BudgetSource) Load() (RunBudget, error) {
	assert.That(s != nil, "budget source must not be nil")
	raw, changed, err := s.file.read(envRunBudgetPath)
	if err != nil {
		return RunBudget{}, fmt.Errorf("run budget: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if changed || !s.parsed {
		s.budget, s.err = ParseRunBudget(raw)
		s.parsed = true
	}
	assert.That(s.parsed, "the source holds a parsed budget")
	return s.budget, s.err
}
