package server

import (
	"strings"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/internal/assert"
)

// Notify signals that the asset/exploration graph changed. A debounced consumer
// wakes the planner. The call does not block.
func (t *Task) Notify() {
	assert.That(t != nil, "task must not be nil")
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyDone wakes the planner like `Notify` and adds a hint: a worker finished
// intentID, and that caused this wake-up. The planner reads the saved triggers in
// the next round, so it can tell which intent finished, with its output. Events
// collect (debounce) until the round drains them with drainTriggers.
func (t *Task) NotifyDone(intentID int64) {
	assert.That(t != nil, "task must not be nil")
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID})
		assert.That(len(t.pendingTriggers) > 0, "trigger list must hold the new event")
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyFinding records that a worker reported a finding on intentID (summary),
// then wakes the planner — so the round spells out which intent found what.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	assert.That(t != nil, "task must not be nil")
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
	assert.That(len(t.pendingTriggers) > 0, "trigger list must hold the new event")
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoal records that the human added one OR MORE goals in a single set_goals call
// through the main agent. Then it wakes the planner.
// The next round says "a human added N goals: ...", so the planner does not have to
// find new open goals in the overview.
// One call makes one trigger event: one set_goals batch is one event, not one event for each goal.
// The event stays when a terminal round returns early, because the drain occurs after the gate.
// So a set_goals call that revives a done task still shows the event when the task runs.
func (t *Task) NotifyGoal(texts []string) {
	assert.That(t != nil, "task must not be nil")
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	assert.That(len(t.pendingTriggers) > 0, "trigger list must hold the new event")
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records that the human (through the main agent) or a cross-task orchestrator
// added one OR MORE hints in a single add_hint call. Then it wakes the planner.
// The next round gets "a human added N strategic hints: ..." and looks at them directly.
// So the planner does not have to find the new hint in the graph overview.
// One call makes one trigger event: a batched add_hint is one event, not one event for each hint.
func (t *Task) NotifyHint(texts []string) {
	assert.That(t != nil, "task must not be nil")
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts})
	assert.That(len(t.pendingTriggers) > 0, "trigger list must hold the new event")
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalDeleted records that the human deleted a goal in the goal panel of the overview.
// Then it wakes the planner, so the next round tells which goal the human removed. The event
// stays when a terminal round returns early, because the drain occurs after the gate.
func (t *Task) NotifyGoalDeleted(text string) {
	assert.That(t != nil, "task must not be nil")
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	assert.That(len(t.pendingTriggers) > 0, "trigger list must hold the new event")
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalEdited records that the human edited a goal in the goal panel of the overview.
// Then it wakes the planner, so the next round tells the change from the old text to the new text.
// The event stays when a terminal round returns early, because the drain occurs after the gate.
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	assert.That(t != nil, "task must not be nil")
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	assert.That(len(t.pendingTriggers) > 0, "trigger list must hold the new event")
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records that the human deleted intentID for the given reason.
// Then it wakes the planner, so the next round tells which intent the human removed and why.
// summary is the intent text from before the delete. A hard delete needs it,
// because the node is gone when the planner reads the trigger. This applies to both
// soft (state='deleted') and hard (physical cascade) delete.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	assert.That(t != nil, "task must not be nil")
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		assert.That(len(t.pendingTriggers) > 0, "trigger list must hold the new event")
		t.trigMu.Unlock()
	}
	t.Notify()
}

// drainTriggers returns and clears the trigger events accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	assert.That(t != nil, "task must not be nil")
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	assert.That(len(t.pendingTriggers) == 0, "drained trigger list must be empty")
	return ev
}
