package agent

import (
	"context"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// TaskClock carries a task deadline into a worker or planner run.
// A zero DeadlineUnix value disables task-level timeout clamp logic.
type TaskClock struct {
	DeadlineUnix int64
	Final        bool
	// Reason is the stop reason of a final round, such as
	// db.StopReasonNoNewFindings. It is empty for a timeout.
	Reason string
}

type taskClockKey struct{}

// WithTaskClock attaches tc to ctx.
func WithTaskClock(ctx context.Context, tc TaskClock) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	out := context.WithValue(ctx, taskClockKey{}, tc)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

func taskClockFrom(ctx context.Context) TaskClock {
	if ctx == nil {
		return TaskClock{}
	}
	if v, ok := ctx.Value(taskClockKey{}).(TaskClock); ok {
		assert.That(v.DeadlineUnix >= 0, "deadline unix seconds must be non-negative")
		return v
	}
	return TaskClock{}
}

// clampMaxDuration folds a task deadline into a run wall-clock budget.
// It floors positive clamped durations at one second because zero means unlimited.
func clampMaxDuration(deadlineUnix int64, ownBudget time.Duration) (eff time.Duration, clamped bool) {
	if deadlineUnix <= 0 {
		return ownBudget, false
	}
	remaining := time.Until(time.Unix(deadlineUnix, 0))
	if remaining < time.Second {
		remaining = time.Second
	}
	clamped = ownBudget <= 0 || remaining <= ownBudget
	eff = remaining
	if ownBudget > 0 && ownBudget < remaining {
		eff = ownBudget
	}
	assert.That(eff >= time.Second, "clamped duration must be at least one second")
	assert.That(ownBudget <= 0 || eff <= ownBudget, "effective duration cannot exceed own budget")
	return eff, clamped
}
