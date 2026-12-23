package server

import (
	"context"
	"fmt"
	"log"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// idleSearchLimit returns the number of intents that can end in a row with no
// new finding (stop_after_idle_intents), and the number that ended. It
// returns a limit of 0 when the rule is off or when Lantern cannot read the
// budget or the count. An error must not stop a task: the budget check
// handles a run budget file that Lantern cannot read.
func (e *Engine) idleSearchLimit(t *Task) (limit, ended int) {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	b, err := e.budget.Load()
	if err != nil || b.StopAfterIdleIntents <= 0 || t.Store == nil {
		return 0, 0
	}
	ended, err = t.Store.IntentsEndedSinceLastFinding()
	if err != nil {
		log.Printf("[idle] task %s: count the intents since the last finding: %v", t.ID, err)
		return 0, 0
	}
	assert.That(ended >= 0, "a count is not negative")
	return b.StopAfterIdleIntents, ended
}

// stopIdleSearch wraps up the task when its last intents found nothing new,
// and reports whether it did. The wrap-up is the same as for a timeout. The
// running work ends. Then the planner judges the goals one last time and adds
// no intent. The task gets the done status with StopReasonNoNewFindings.
func (e *Engine) stopIdleSearch(ctx context.Context, t *Task) bool {
	limit, ended := e.idleSearchLimit(t)
	if limit == 0 || ended < limit {
		return false
	}
	summary := fmt.Sprintf("No new findings: %d intents ended in a row with no new finding "+
		"(stop_after_idle_intents is %d). The running work ends, then the task wraps up.", ended, limit)
	log.Printf("[idle] task %s: %s", t.ID, summary)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	e.settleTask(ctx, t, db.StopReasonNoNewFindings)
	return true
}

// stalledPlannerRounds is a number of planner rounds in a row. Each of them
// ends with an open goal, no new intent and no open or running intent. After
// such a round, no worker event wakes the planner, so the task waits for the
// planner heartbeat. A stalled round starts the next round at once, and its lead
// prompt tells the planner that the search stalled. At this number, the task
// wraps up as for stop_after_idle_intents.
const stalledPlannerRounds = 2

// intentCount returns the number of intents of the task, or -1 when Lantern
// cannot read it.
func (e *Engine) intentCount(t *Task) int {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	if t.Store == nil {
		return -1
	}
	stats, err := t.Store.Stats()
	if err != nil {
		log.Printf("[stall] task %s: count the intents: %v", t.ID, err)
		return -1
	}
	assert.That(stats["intent"] >= 0, "a count is not negative")
	return stats["intent"]
}

// stalledCount returns the number of stalled planner rounds in a row.
func (e *Engine) stalledCount(taskID string) int {
	assert.That(e != nil && taskID != "", "engine and task id must be set")
	v, ok := e.stalled.Load(taskID)
	if !ok {
		return 0
	}
	n, isInt := v.(int)
	assert.That(isInt, "a stalled round count is an int")
	return n
}

// noteStalledRound records whether the planner round stalled the task.
// intentsBefore is the intent count before the round. A stalled round wakes
// the planner again at once, while the count is under stalledPlannerRounds or
// stop_after_idle_intents can wrap up the task. With the rule off, the
// heartbeat wakes the planner, as before.
func (e *Engine) noteStalledRound(t *Task, intentsBefore int) {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	if t.Store == nil || intentsBefore < 0 || e.intentCount(t) != intentsBefore {
		e.stalled.Delete(t.ID)
		return
	}
	open, err := t.Store.HasOpenGoal()
	if err != nil || !open {
		e.stalled.Delete(t.ID)
		return
	}
	active, err := t.Store.HasActiveIntent()
	if err != nil || active {
		e.stalled.Delete(t.ID)
		return
	}
	n := e.stalledCount(t.ID) + 1
	assert.That(n > 0, "a stalled round count is positive")
	e.stalled.Store(t.ID, n)
	log.Printf("[stall] task %s: planner round %d in a row ended with an open goal and no intent to run", t.ID, n)
	if n < stalledPlannerRounds || e.idleRuleOn() {
		t.Wake()
	}
}

// idleRuleOn reports whether stop_after_idle_intents is on.
func (e *Engine) idleRuleOn() bool {
	assert.That(e != nil, "engine must not be nil")
	b, err := e.budget.Load()
	return err == nil && b.StopAfterIdleIntents > 0
}

// stopStalledSearch wraps up the task after stalledPlannerRounds stalled
// planner rounds in a row, and reports whether it did. The planner judged two
// times that it has no direction to add, so the search found nothing more to do.
// The wrap-up is the same as for stop_after_idle_intents, and it is off when
// that rule is off.
func (e *Engine) stopStalledSearch(ctx context.Context, t *Task) bool {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	n := e.stalledCount(t.ID)
	if n < stalledPlannerRounds || !e.idleRuleOn() {
		return false
	}
	e.stalled.Delete(t.ID)
	summary := fmt.Sprintf("No new findings: %d planner rounds in a row added no intent while the goal "+
		"was open and no intent was left to run. The task wraps up.", n)
	log.Printf("[stall] task %s: %s", t.ID, summary)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	e.settleTask(ctx, t, db.StopReasonNoNewFindings)
	return true
}
