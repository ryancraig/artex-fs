package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// Task-level timeout coordinator (see the task-level timeout and wrap-up design doc, §4/§8.5).
// It uses the absolute wall clock: one timer goroutine for each task that has a timeout.
// When the timer fires, it does the wrap-up steps in this order:
//   ① settle → ② workers stop to claim new intents / ③ the planner drops ordinary notices
//   ④ wait until the running workers stop (limited by grace) → ⑤ one final planner round
//   that decides on the goals → ⑥ set the terminal state (guarded)

const (
	settleDrainGrace     = 90 * time.Second // upper bound for running workers to wrap up gracefully; hard cancel beyond it
	deadlinePollInterval = 2 * time.Second  // poll interval while the deadline is not stamped yet / the LLM is not ready
	deadlineMaxSleep     = 30 * time.Second // longest single sleep (so the terminal state is re-checked periodically)

	// maxDeadlineCoordinatorRuns limits how many times one routine runs the
	// coordinator again for a task that an operator revives.
	maxDeadlineCoordinatorRuns = 1 << 20
)

// ---------- settle state ----------

// isSettling reports if the task is in its wrap-up steps.
func (e *Engine) isSettling(taskID string) bool {
	assert.That(e != nil, "engine must not be nil")
	v, ok := e.settling.Load(taskID)
	if !ok {
		return false
	}
	b, isBool := v.(bool)
	return isBool && b
}

// markSettling sets the settle state; it returns true only for the first caller.
func (e *Engine) markSettling(taskID string) bool {
	assert.That(e != nil && taskID != "", "engine and task id must be set")
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

// ---------- in-flight count (worker.Execute + planner.Plan), used for drain ----------

// inflightCounter returns the counter of the running operations of the task.
// Other goroutines can load and change the counter as soon as LoadOrStore
// stores it, so this function compares pointers and does not read its value.
func (e *Engine) inflightCounter(taskID string) *int64 {
	assert.That(e != nil, "engine must not be nil")
	fresh := new(int64)
	v, loaded := e.inflight.LoadOrStore(taskID, fresh)
	counter, ok := v.(*int64)
	assert.That(ok && counter != nil, "inflight counter must be an *int64")
	assert.That(loaded || counter == fresh, "a stored inflight counter must be the new one")
	return counter
}

// beginTaskOperation atomically counts a new operation of the task, unless the
// delete barrier is in place. So the delete handler can wait for inflight==0,
// and no operation that starts after the check can make files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	assert.That(e != nil, "engine must not be nil")
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

// decInflight counts the end of one operation of the task.
func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }

// inflightCount returns the number of running operations of the task.
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). It uses the map of
// this process first (stamped in this session). If the map has no value, it
// uses the value from the database (after a restart) and puts it in the map.
// 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	if v, ok := e.deadline.Load(t.ID); ok {
		dl, isInt := v.(int64)
		assert.That(isInt, "stored deadline must be an int64")
		return dl
	}
	deadlineAt := t.lifecycleSnapshot().DeadlineAt
	if deadlineAt > 0 {
		e.deadline.Store(t.ID, deadlineAt)
		return deadlineAt
	}
	return 0
}

// resetTimeoutRevival clears only the per-run timeout state after PostgreSQL has
// atomically committed timeout -> running and reset first_run_at/deadline_at. The
// configured TimeoutSeconds remains on Task, so the next real Planner/Worker run
// stamps a fresh full budget. coordStarted is reset because the coordinator that
// produced the timeout has already completed (or is in its final return path).
func (e *Engine) resetTimeoutRevival(taskID string) {
	assert.That(e != nil && taskID != "", "engine and task id must be set")
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.stalled.Delete(taskID)
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	if t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s failed to stamp first_run: %v", t.ID, err)
		e.stamped.Delete(t.ID) // allow a retry next time
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s first run, deadline at %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. The final planner round sets its own TaskClock.
func (e *Engine) clockCtx(base context.Context, t *Task) context.Context {
	assert.That(base != nil, "base context must not be nil")
	dl := e.taskDeadline(t)
	if dl <= 0 {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl})
}

// ---------- coordinator ----------

// needsNoResultCoordinator reports if the task waits for its no-result check.
func needsNoResultCoordinator(t *Task) bool {
	assert.That(t != nil, "task must not be nil")
	state := t.lifecycleSnapshot()
	return t.NoResultSeconds > 0 && (state.NoResultCheckedAt == 0 || state.StopReason == db.StopReasonNoResult)
}

// startDeadlineCoordinator starts the deadline timer of the task one time (idempotent).
// Run() and the reload after a restart call it. So a timeout task that is not
// active still settles after its deadline, without live planner or worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	assert.That(e != nil && ctx != nil, "engine and context must not be nil")
	if t == nil || (t.TimeoutSeconds <= 0 && !needsNoResultCoordinator(t)) {
		return
	}
	e.deleteMu.RLock()
	token, claimed := e.claimDeadlineCoordinator(t)
	if !claimed {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) {
		e.runDeadlineCoordinators(loopCtx, t, token)
	})
}

// claimDeadlineCoordinator puts a new coordinator marker for the task. It
// returns false if the task is in delete or has a coordinator. The caller
// holds e.deleteMu for read.
func (e *Engine) claimDeadlineCoordinator(t *Task) (token *int, claimed bool) {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	if e.IsDeleting(t.ID) {
		return nil, false
	}
	token = new(int)
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, token); loaded {
		return nil, false
	}
	return token, true
}

// runDeadlineCoordinators runs the coordinator of the task. An operator can
// revive a terminal task while the coordinator returns. Then this routine
// removes only its own marker, puts a new one, and runs the coordinator again.
func (e *Engine) runDeadlineCoordinators(loopCtx context.Context, t *Task, token *int) {
	assert.That(e != nil && t != nil && token != nil, "engine, task, and token must not be nil")
	for run := 0; run < maxDeadlineCoordinatorRuns; run++ {
		e.deadlineCoordinator(loopCtx, t)
		if !e.coordStarted.CompareAndDelete(t.ID, token) || loopCtx.Err() != nil || e.isSettling(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		if t.TimeoutSeconds <= 0 && !needsNoResultCoordinator(t) {
			return
		}
		e.deleteMu.RLock()
		next, claimed := e.claimDeadlineCoordinator(t)
		e.deleteMu.RUnlock()
		if !claimed {
			return
		}
		token = next
	}
	log.Printf("[deadline] task %s: the coordinator ran %d times and stops", t.ID, maxDeadlineCoordinatorRuns)
}

// deadlineCoordinator watches both the absolute deadline and the one-shot active
// runtime checkpoint. Only the absolute deadline continues to count in a pause.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	assert.That(e != nil && ctx != nil && t != nil, "engine, context, and task must not be nil")
	for ctx.Err() == nil {
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		nap, done := e.deadlineStep(ctx, t)
		if done {
			return
		}
		if t.TimeoutSeconds <= 0 && (t.NoResultSeconds <= 0 || t.lifecycleSnapshot().NoResultCheckedAt > 0) {
			return
		}
		if sleepCtx(ctx, nap) {
			return
		}
	}
}

// deadlineStep does one check of the deadline and of the no-result checkpoint.
// It returns the time to sleep, or true after it settles the task.
func (e *Engine) deadlineStep(ctx context.Context, t *Task) (nap time.Duration, done bool) {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	state := t.lifecycleSnapshot()
	if state.NoResultCheckedAt > 0 && state.StopReason == db.StopReasonNoResult {
		// Recover a committed failed checkpoint that a stop cut in the wrap-up.
		e.settleTask(ctx, t, db.StopReasonNoResult)
		return 0, true
	}
	nap = deadlineMaxSleep
	if dl := e.taskDeadline(t); dl > 0 {
		remaining := time.Until(time.Unix(dl, 0))
		if remaining <= 0 {
			e.settleTask(ctx, t, "")
			return 0, true
		}
		nap = min(nap, remaining)
	} else if t.TimeoutSeconds > 0 {
		nap = deadlinePollInterval
	}
	if t.NoResultSeconds <= 0 || state.NoResultCheckedAt != 0 {
		return nap, false
	}
	return e.noResultStep(ctx, t, state, nap)
}

// noResultStep does the no-result check when it is due. It returns the time to
// sleep, or true after it settles the task.
func (e *Engine) noResultStep(ctx context.Context, t *Task, state taskLifecycleState, nap time.Duration) (time.Duration, bool) {
	assert.That(e != nil && t != nil && t.NoResultSeconds > 0, "engine and a task with a no-result limit must be set")
	remaining := noResultRemaining(t.NoResultSeconds, state, time.Now().Unix())
	if remaining > 0 {
		return min(nap, remaining), false
	}
	stop, err := e.checkNoResultCheckpoint(ctx, t)
	if err != nil {
		log.Printf("[no-result] task %s check failed: %v", t.ID, err)
		return deadlinePollInterval, false // DB errors never count as zero findings.
	}
	if stop {
		e.settleTask(ctx, t, db.StopReasonNoResult)
		return 0, true
	}
	return nap, false
}

// checkNoResultCheckpoint serializes the decision with terminal transitions and
// revival. After the mark, later findings cannot change the decision. The
// database call does not stop when ctx stops, so the decision completes.
func (e *Engine) checkNoResultCheckpoint(ctx context.Context, t *Task) (bool, error) {
	assert.That(e != nil && e.m != nil && ctx != nil && t != nil, "engine, context, and task must not be nil")
	e.m.taskStateMu.Lock()
	defer e.m.taskStateMu.Unlock()
	state := t.lifecycleSnapshot()
	if state.NoResultCheckedAt > 0 || isTerminalStatus(state.Status) || noResultRemaining(t.NoResultSeconds, state, time.Now().Unix()) > 0 {
		return false, nil
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return false, err
	}
	minimum := max(1, t.NoResultMinFindings)
	count, stop, checked, err := e.m.pg.CheckNoResultCheckpoint(context.WithoutCancel(ctx), id, minimum, t.NoResultMinSeverity)
	if err != nil || checked == nil {
		return false, err
	}
	t.updateLifecycle(func(s *taskLifecycleState) {
		s.NoResultCheckedAt = checked.Unix()
		if stop {
			s.StopReason = db.StopReasonNoResult
		}
	})
	severity := t.NoResultMinSeverity
	if severity == "" {
		severity = "any"
	} else {
		severity += " or higher"
	}
	summary := fmt.Sprintf("No-result check passed: %d/%d qualifying findings (severity %s); the task keeps running and will not be checked again", count, minimum, severity)
	if stop {
		runtime := taskRunSeconds(state.ActiveRunSeconds, state.RunSegmentStartedAt, checked.Unix(), state.Status, state.Paused, state.Queued) - state.NoResultBaseSeconds
		summary = fmt.Sprintf("No-result stop: ran for %s with %d/%d qualifying findings (severity %s); the task was stopped automatically", time.Duration(runtime)*time.Second, count, minimum, severity)
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	return stop, nil
}

// settleTask runs the ordered settle sequence one time (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task, reason string) {
	assert.That(e != nil && ctx != nil && t != nil, "engine, context, and task must not be nil")
	if !e.markSettling(t.ID) {
		return
	}
	log.Printf("[deadline] task %s entering the wrap-up sequence, reason=%s", t.ID, reason)

	// ④ Wait until the running workers and the planner stop. A running run
	// starts its own wrap-up, because clockCtx clamps its MaxDuration. If runs still
	// run after the grace time, cancel the exec ctx of the task. The branch that
	// knows the settle state then gives the run the correct class.
	if !e.drainTaskRuns(ctx, t, reason) {
		return // the engine stops
	}

	// ⑤ One final planner round (task-timeout prompt, last decision on the goals, no new intents).
	met := e.runFinalPlannerRound(ctx, t, reason)
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)

	// ⑥ Set the terminal state (guarded): met → done (completed); else timeout. If
	// the regular path already wrote done, the guard (SetTaskStatusGuarded) does
	// not write over it, so the task stays completed.
	status := "timeout"
	if met || reason == db.StopReasonNoNewFindings {
		// A search that stops finding new issues ends as done: it is not a
		// limit of time or of results.
		status = "done"
	}
	won, err := e.m.SetTaskStatusGuardedReason(t.ID, status, reason)
	switch {
	case err != nil:
		log.Printf("[deadline] task %s failed to write the terminal state: %v", t.ID, err)
	case won:
		log.Printf("[deadline] task %s wrap-up finished, terminal state=%s", t.ID, status)
	default:
		log.Printf("[deadline] task %s was already terminal at wrap-up, keeping the existing status", t.ID)
	}
}

// drainTaskRuns waits until the task has no running operation. After the grace
// time, it cancels the runs and gives them a short time to save their state.
// It returns false if ctx stops in the wait.
func (e *Engine) drainTaskRuns(ctx context.Context, t *Task, reason string) bool {
	assert.That(e != nil && ctx != nil && t != nil, "engine, context, and task must not be nil")
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain timed out (%s), hard-cancelling running runs", t.ID, settleDrainGrace)
			cause := agent.AbortSettleDrainTimeout
			if reason == db.StopReasonNoResult {
				cause = agent.AbortNoResultStop
			}
			e.cancelExec(t.ID, cause)
			// Give the worker branch a short time to save and classify its run.
			if sleepCtx(ctx, 3*time.Second) {
				log.Printf("[deadline] task %s: the engine stops in the wait after the cancel", t.ID)
			}
			return true
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return false
		}
	}
	return true
}

// runFinalPlannerRound does exactly ONE terminal planner round with the
// task-timeout planner words (final decision on the goals; no new intents). It
// waits until the LLM is ready (limited by ctx), so the round does not give a
// timeout to a task that can complete.
func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task, reason string) (met bool) {
	assert.That(e != nil && ctx != nil && t != nil, "engine, context, and task must not be nil")
	if e.IsDeleting(t.ID) {
		return false
	}
	planner := e.finalRoundPlanner(t)
	for planner == nil {
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		planner = e.finalRoundPlanner(t)
	}
	// Independent ctx (not tied to execCancel, so pause/hard cancel cannot interrupt this last round); Final injects the task-timeout prompt.
	fctx := agent.WithTaskClock(ctx, agent.TaskClock{DeadlineUnix: e.taskDeadline(t), Final: true, Reason: reason})
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := engineActivityEmitter{e: e, t: t}
	label := "Task timeout wrap-up"
	switch reason {
	case db.StopReasonNoResult:
		label = "No-result stop wrap-up"
	case db.StopReasonNoNewFindings:
		label = "No new findings wrap-up"
	}
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("%s · final judgement (round %d)", label, e.nextPlannerRound(t.ID))})
	tTaskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		log.Printf("[deadline] task %s id is not a number, the final round uses task 0: %v", t.ID, err)
		tTaskID = 0
	}
	e.BeginLLMCall(t.ID)
	met, decision, err := planner.Plan(fctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s final planning round failed: %v", t.ID, err)
	} else if met {
		log.Printf("[deadline] task %s final judgement: goals met: %s", t.ID, decision)
	}
	return met
}

// finalRoundPlanner returns the planner of the task, or nil if the task has
// no LLM now. The final round needs no worker.
func (e *Engine) finalRoundPlanner(t *Task) *agent.Planner {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	planner, worker := e.snapshotFor(t)
	assert.That(e.resolverAuthoritative() || (planner == nil) == (worker == nil), "the task snapshot must give both or none of planner and worker")
	return planner
}
