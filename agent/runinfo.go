package agent

import (
	"context"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// RunInfo identifies the task, graph, intent, and directories for one run.
// Zero fields mean that attribution is absent for the current context.
type RunInfo struct {
	TaskID        int64
	ExplorationID int64
	IntentID      int64
	SessionID     string
	WorkDir       string
	TmpDir        string
}

func explorationID(ts *db.ExplorationStore) int64 {
	if ts == nil {
		return 0
	}
	id := ts.ID()
	assert.That(id >= 0, "exploration store ID must be non-negative")
	return id
}

type runInfoKey struct{}

// WithRunInfo attaches ri to ctx.
func WithRunInfo(ctx context.Context, ri RunInfo) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	out := context.WithValue(ctx, runInfoKey{}, ri)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// RunInfoFrom reads RunInfo from ctx, or returns the zero value.
func RunInfoFrom(ctx context.Context) RunInfo {
	if ctx == nil {
		return RunInfo{}
	}
	if v, ok := ctx.Value(runInfoKey{}).(RunInfo); ok {
		assert.That(v.TaskID >= 0, "task ID in run info must be non-negative")
		return v
	}
	return RunInfo{}
}
