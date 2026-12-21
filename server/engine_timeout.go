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
)

// Task-level timeout coordinator (see the task-level timeout and wrap-up design doc, §4/§8.5).
// Absolute wall clock: one timer goroutine per task that has a timeout; when it fires it drives
// an ordered wrap-up sequence:
//   ① settling → ② workers stop claiming new intents / ③ planner drops ordinary notifies
//   ④ wait for running workers to drain (bounded by grace) → ⑤ one final planner judgement round → ⑥ set the terminal state (guarded)

const (
	settleDrainGrace     = 90 * time.Second // upper bound for running workers to wrap up gracefully; hard cancel beyond it
	deadlinePollInterval = 2 * time.Second  // poll interval while the deadline is not stamped yet / the LLM is not ready
	deadlineMaxSleep     = 30 * time.Second // longest single sleep (so the terminal state is re-checked periodically)
)

// ---------- settling state ----------

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}

// markSettling flips settling on; returns true only for the first caller.
func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

// ---------- in-flight count (worker.Execute + planner.Plan), used for drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier. The delete handler can therefore wait for
// inflight==0 without a check-then-start race recreating files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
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
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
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
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final})
}

// ---------- coordinator ----------

func needsNoResultCoordinator(t *Task) bool {
	state := t.lifecycleSnapshot()
	return t.NoResultSeconds > 0 && (state.NoResultCheckedAt == 0 || state.StopReason == db.StopReasonNoResult)
}

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || (t.TimeoutSeconds <= 0 && !needsNoResultCoordinator(t)) {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	token := new(int)
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, token); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) {
		defer func() {
			// A terminal task may be revived while this routine is returning. Only
			// remove our own marker, then ensure that revival has a coordinator.
			if e.coordStarted.CompareAndDelete(t.ID, token) && loopCtx.Err() == nil && !e.isSettling(t.ID) && !isTerminalStatus(e.m.TaskStatus(t.ID)) {
				e.startDeadlineCoordinator(ctx, t)
			}
		}()
		e.deadlineCoordinator(loopCtx, t)
	})
}

// deadlineCoordinator watches both the absolute deadline and the one-shot active
// runtime checkpoint. Only the absolute deadline keeps counting through pauses.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		if ctx.Err() != nil || isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		state := t.lifecycleSnapshot()
		if state.NoResultCheckedAt > 0 && state.StopReason == db.StopReasonNoResult {
			// Recover a committed failed checkpoint interrupted during settling.
			e.settleTask(ctx, t, db.StopReasonNoResult)
			return
		}
		nap := deadlineMaxSleep
		if dl := e.taskDeadline(t); dl > 0 {
			remaining := time.Until(time.Unix(dl, 0))
			if remaining <= 0 {
				e.settleTask(ctx, t, "")
				return
			}
			nap = min(nap, remaining)
		} else if t.TimeoutSeconds > 0 {
			nap = deadlinePollInterval
		}
		if t.NoResultSeconds > 0 && state.NoResultCheckedAt == 0 {
			remaining := noResultRemaining(t.NoResultSeconds, state, time.Now().Unix())
			if remaining <= 0 {
				stop, err := e.checkNoResultCheckpoint(t)
				if err != nil {
					log.Printf("[no-result] task %s check failed: %v", t.ID, err)
					nap = deadlinePollInterval // DB errors never count as zero findings.
				} else if stop {
					e.settleTask(ctx, t, db.StopReasonNoResult)
					return
				}
			} else {
				nap = min(nap, remaining)
			}
		}
		if t.TimeoutSeconds <= 0 && (t.NoResultSeconds <= 0 || t.lifecycleSnapshot().NoResultCheckedAt > 0) {
			return
		}
		if sleepCtx(ctx, nap) {
			return
		}
	}
}

// checkNoResultCheckpoint serializes the decision with terminal transitions and
// revival. Once marked, later findings cannot reverse the decision.
func (e *Engine) checkNoResultCheckpoint(t *Task) (bool, error) {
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
	count, stop, checked, err := e.m.pg.CheckNoResultCheckpoint(context.Background(), id, minimum, t.NoResultMinSeverity)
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

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task, reason string) {
	if !e.markSettling(t.ID) {
		return
	}
	log.Printf("[deadline] task %s entering the wrap-up sequence, reason=%s", t.ID, reason)

	// ④ Wait for running workers/planner to drain (running runs enter wrap-up on their own thanks to
	// the clamped MaxDuration); still not empty after grace → hard cancel the task's exec ctx (the
	// settling-aware branch classifies it correctly).
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain timed out (%s), hard-cancelling running runs", t.ID, settleDrainGrace)
			cause := agent.AbortSettleDrainTimeout
			if reason == db.StopReasonNoResult {
				cause = agent.AbortNoResultStop
			}
			e.cancelExec(t.ID, cause)
			_ = sleepCtx(ctx, 3*time.Second) // give the worker branch a moment to persist/classify
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return // the whole engine is shutting down
		}
	}

	// ⑤ One final planner round (task-timeout prompt, last goal judgement, no new intents).
	met := e.runFinalPlannerRound(ctx, t, reason)
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)

	// ⑥ Set the terminal state (guarded): met → done (completed); otherwise timeout. If the regular
	// path already wrote done, the guard (SetTaskStatusGuarded) refuses to overwrite it, preserving
	// the completed semantics.
	status := "timeout"
	if met {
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

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task, reason string) (met bool) {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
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
		planner, _ = e.snapshotFor(t)
	}
	// Independent ctx (not tied to execCancel, so pause/hard cancel cannot interrupt this last round); Final injects the task-timeout prompt.
	fctx := e.clockCtx(ctx, t, true)
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := engineActivityEmitter{e: e, t: t}
	label := "Task timeout wrap-up"
	if reason == db.StopReasonNoResult {
		label = "No-result stop wrap-up"
	}
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("%s · final judgement (round %d)", label, e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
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
