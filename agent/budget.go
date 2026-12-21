package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

const (
	envRunBudgetPath    = "LANTERN_RUN_BUDGET"
	maxBudgetFileBytes  = 64 << 10
	defaultToolOutChars = 30000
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

// statBudgetFile reads the size and time of the run budget file inside its folder.
func statBudgetFile(path string) (info os.FileInfo, err error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("open run budget dir: %w", err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	info, err = root.Stat(filepath.Base(clean))
	if err != nil {
		return nil, fmt.Errorf("stat run budget: %w", err)
	}
	assert.That(info != nil, "a file that exists has information")
	return info, nil
}

// BudgetSource reads the LANTERN_RUN_BUDGET file again when the file changes,
// so a raised limit applies without a restart. The zero value is ready to use.
type BudgetSource struct {
	mu     sync.Mutex
	path   string
	mod    time.Time
	size   int64
	loaded bool
	budget RunBudget
	err    error
}

// Load returns the current run budget.
func (s *BudgetSource) Load() (RunBudget, error) {
	assert.That(s != nil, "budget source must not be nil")
	path := strings.TrimSpace(os.Getenv(envRunBudgetPath))
	var mod time.Time
	var size int64
	if path != "" {
		info, err := statBudgetFile(path)
		if err != nil {
			return RunBudget{}, err
		}
		mod, size = info.ModTime(), info.Size()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded && s.path == path && s.mod.Equal(mod) && s.size == size {
		return s.budget, s.err
	}
	s.budget, s.err = LoadRunBudgetFromEnv()
	s.path, s.mod, s.size, s.loaded = path, mod, size, true
	assert.That(s.loaded, "the source holds a loaded budget")
	return s.budget, s.err
}
