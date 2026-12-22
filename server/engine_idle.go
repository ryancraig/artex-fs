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
