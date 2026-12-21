package agent

import (
	"github.com/infrashift/lantern/db"
)

// BoolResolver returns a boolean runtime toggle.
type BoolResolver interface {
	Enabled() bool
}

// IntResolver returns an integer runtime setting.
type IntResolver interface {
	Value() int
}

// StringResolver returns a string runtime value.
type StringResolver interface {
	Value() string
}

// ActivityEmitter receives one activity record from an agent run.
type ActivityEmitter interface {
	Emit(db.Activity)
}

// WorkKiller terminates one active worker by intent ID.
type WorkKiller interface {
	KillWork(intentID int64) error
}

// WorkSteerer sends a mid-run instruction to one active worker.
type WorkSteerer interface {
	SteerWork(intentID int64, msg string) error
}

// TaskNotifier wakes the planner after a graph change.
type TaskNotifier interface {
	Notify()
}

// TaskResumer moves a paused or stopped task back to running.
type TaskResumer interface {
	ResumeTask()
}

// FindingNotifier wakes the planner with a finding summary.
type FindingNotifier interface {
	NotifyFinding(intentID int64, summary string)
}

// GoalNotifier wakes the planner with a batch of new goals.
type GoalNotifier interface {
	NotifyGoals(texts []string)
}

// HintNotifier wakes the planner with a batch of new hints.
type HintNotifier interface {
	NotifyHints(texts []string)
}

// ToolCleanup releases resources created during tool assembly.
type ToolCleanup interface {
	Cleanup()
}

// SkillUnlocker unlocks MCP tools that belong to a named skill.
type SkillUnlocker interface {
	UnlockSkill(skillName string)
}

// StaticBool implements BoolResolver with a fixed boolean value.
type StaticBool bool

// Enabled returns the fixed boolean value.
func (b StaticBool) Enabled() bool { return bool(b) }

// StaticInt implements IntResolver with a fixed integer value.
type StaticInt int

// Value returns the fixed integer value.
func (v StaticInt) Value() int { return int(v) }

// StaticString implements StringResolver with a fixed string value.
type StaticString string

// Value returns the fixed string value.
func (s StaticString) Value() string { return string(s) }

// NoopCleanup implements ToolCleanup with no action.
type NoopCleanup struct{}

// Cleanup performs no action.
func (NoopCleanup) Cleanup() {}
