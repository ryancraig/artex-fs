package server

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	pgdb "github.com/infrashift/lantern/db"
)

// SetTaskPaused persists a task's paused state.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	active, started, err := m.pg.SetPausedRuntime(n, paused)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
			state.ActiveRunSeconds = active
			state.RunSegmentStartedAt = unixOrZero(started)
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskAdmission atomically commits the lifecycle fields controlled by the
// concurrency scheduler. Keeping status, paused and queue metadata in one UPDATE
// prevents a failed resume from leaving a task half-revived (for example running
// but still user-paused, or dequeued without an Engine start).
//
// preservePosition applies only when the row is already queued. A repeated
// admission keeps its FIFO timestamp; a task that was explicitly paused and is
// now re-queued receives a fresh tail position.
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) error {
	return m.applyTaskAdmissionWithSchedule(id, expectedStatus, status, queued, mode, preservePosition, nil, false)
}

// Manual task control records its schedule override in the admission commit, so
// failed resumes cannot bypass a calendar and FIFO promotion preserves it.
func (m *Manager) applyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool, manualUntil *time.Time) error {
	return m.applyTaskAdmissionWithSchedule(id, expectedStatus, status, queued, mode, preservePosition, manualUntil, false)
}

func (m *Manager) applyTaskAdmissionWithSchedule(id, expectedStatus, status string, queued bool, mode string, preservePosition bool, manualUntil *time.Time, preserveSchedule bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	var queuedAt, completedAt, firstRunAt, deadlineAt, segmentStartedAt, noResultCheckedAt sql.NullTime
	var noResultBaseSeconds int64
	var stopReason string
	var activeRunSeconds int64
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    paused=false, pause_reason='',
	    schedule_paused=CASE WHEN $8 THEN schedule_paused ELSE false END,
	    schedule_manual_until=CASE WHEN $8 THEN schedule_manual_until ELSE COALESCE($7::timestamptz, schedule_manual_until) END,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    no_result_base_seconds=CASE
	        WHEN $6='timeout' AND stop_reason='no_result' AND $2 NOT IN ('done','failed','timeout') THEN active_run_seconds
	        ELSE no_result_base_seconds
	    END,
	    no_result_checked_at=CASE
	        WHEN $6='timeout' AND stop_reason='no_result' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE no_result_checked_at
	    END,
	    stop_reason=CASE WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN '' ELSE stop_reason END,
	    first_run_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE deadline_at
	    END
	    ,active_run_seconds=active_run_seconds + CASE WHEN ($3 OR $2 IN ('done','failed','timeout')) AND run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END
	    ,run_segment_started_at=CASE WHEN $3 OR $2 IN ('done','failed','timeout') THEN NULL ELSE run_segment_started_at END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at, active_run_seconds, run_segment_started_at, no_result_base_seconds, no_result_checked_at, stop_reason`, n, status, queued, mode, preservePosition, expectedStatus, manualUntil, preserveSchedule).
		Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt, &activeRunSeconds, &segmentStartedAt, &noResultBaseSeconds, &noResultCheckedAt, &stopReason)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.PauseReason = ""
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
			}
			state.NoResultBaseSeconds = noResultBaseSeconds
			state.NoResultCheckedAt = 0
			if noResultCheckedAt.Valid {
				state.NoResultCheckedAt = noResultCheckedAt.Time.Unix()
			}
			state.StopReason = stopReason
			state.ActiveRunSeconds = activeRunSeconds
			state.RunSegmentStartedAt = 0
			if segmentStartedAt.Valid {
				state.RunSegmentStartedAt = segmentStartedAt.Time.Unix()
			}
			state.ReconnectAttempt = 0
			state.ReconnectMax = 0
			state.ReconnectNextAt = 0
			state.ReconnectExhausted = false
			state.ReconnectLastError = ""
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskPause atomically removes a task from the admission queue and records
// the user pause. queue_mode is intentionally retained so resuming a never-run
// bootstrap task still performs goal decomposition, but the next enqueue receives
// a new queued_at timestamp and therefore moves to the FIFO tail.
func (m *Manager) ApplyTaskPause(id string) error { return m.ApplyTaskPauseOrigin(id, false) }

func (m *Manager) ApplyTaskPauseOrigin(id string, scheduled bool) error {
	return m.ApplyTaskPauseOriginReason(id, map[bool]string{true: "paused_by_schedule", false: "paused_by_user"}[scheduled], scheduled)
}

// ApplyTaskPauseOriginReason persists a pause cause and keeps it on the live handle.
// reason is a stable API value such as user, schedule, orchestrator, or proxy.
func (m *Manager) ApplyTaskPauseOriginReason(id, reason string, scheduled bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	var mode string
	var activeRunSeconds int64
	var segmentStartedAt sql.NullTime
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true, pause_reason=$3, queued=false, queued_at=NULL, schedule_paused=$2, schedule_manual_until=NULL,
		    active_run_seconds=active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
		    run_segment_started_at=NULL
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,''), active_run_seconds, run_segment_started_at`, n, scheduled, reason).Scan(&mode, &activeRunSeconds, &segmentStartedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.PauseReason = reason
			state.ReconnectAttempt = 0
			state.ReconnectMax = 0
			state.ReconnectNextAt = 0
			state.ReconnectExhausted = false
			state.ReconnectLastError = ""
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = mode
			state.ActiveRunSeconds = activeRunSeconds
			state.RunSegmentStartedAt = 0
			if segmentStartedAt.Valid {
				state.RunSegmentStartedAt = segmentStartedAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyProxyPause atomically pauses a running task and marks it eligible for
// reconnect auto-resume. Already-paused tasks retain their original reason.
func (m *Manager) ApplyProxyPause(id string) error {
	_, err := m.ApplyProxyPauseWithCallback(id, nil)
	return err
}

// ApplyProxyPauseWithCallback is the locked proxy-pause transition. When the
// task actually changes from running to paused, callback runs while the
// Server's task-control mutex is still held, after the DB and live lifecycle
// state have committed. This lets callers install the Engine barrier before a
// concurrent user/orchestrator pause can observe the new paused state.
func (m *Manager) ApplyProxyPauseWithCallback(id string, callback func()) (transitioned bool, err error) {
	if m.controlMu != nil {
		m.controlMu.Lock()
		defer m.controlMu.Unlock()
	}
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	var mode string
	var active int64
	var started sql.NullTime
	err = m.pg.QueryRow(`UPDATE tasks SET paused=true, pause_reason='paused_by_proxy', queued=false, queued_at=NULL,
 active_run_seconds=active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
 run_segment_started_at=NULL WHERE id=$1 AND deleted_at IS NULL AND paused=false AND status NOT IN ('done','failed','timeout')
 RETURNING COALESCE(queue_mode,''), active_run_seconds, run_segment_started_at`, n).Scan(&mode, &active, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t != nil {
		t.updateLifecycle(func(s *taskLifecycleState) {
			s.Paused = true
			s.PauseReason = "paused_by_proxy"
			s.Queued = false
			s.QueuedAt = 0
			s.QueueMode = mode
			s.ActiveRunSeconds = active
			s.RunSegmentStartedAt = 0
		})
	}
	if callback != nil {
		callback()
	}
	return true, nil
}

// ClearPauseReason removes auto-resume eligibility without changing lifecycle.
func (m *Manager) ClearPauseReason(id string) error {
	if _, err := m.pg.Exec(`UPDATE tasks SET pause_reason='' WHERE id=$1 AND pause_reason='paused_by_proxy'`, id); err != nil {
		return err
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t != nil && t.lifecycleSnapshot().PauseReason == "paused_by_proxy" {
		t.updateLifecycle(func(s *taskLifecycleState) {
			s.PauseReason = ""
			s.ReconnectAttempt, s.ReconnectMax, s.ReconnectNextAt = 0, 0, 0
			s.ReconnectExhausted, s.ReconnectLastError = false, ""
		})
	}
	return nil
}

// ConvertProxyPauseToSchedule records that a calendar window ended while a
// task was waiting for proxy recovery. It preserves the Engine pause barrier
// and removes proxy auto-resume eligibility until the next window.
func (m *Manager) ConvertProxyPauseToSchedule(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	res, err := m.pg.Exec(`UPDATE tasks SET pause_reason='paused_by_schedule', schedule_paused=true WHERE id=$1 AND paused=true AND pause_reason='paused_by_proxy' AND status NOT IN ('done','failed','timeout')`, n)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return nil
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t != nil {
		t.updateLifecycle(func(v *taskLifecycleState) {
			v.PauseReason = "paused_by_schedule"
			v.ReconnectAttempt, v.ReconnectMax, v.ReconnectNextAt = 0, 0, 0
			v.ReconnectExhausted, v.ReconnectLastError = false, ""
		})
	}
	return nil
}

// EnqueueTask persists the concurrency hold and syncs the in-memory handle.
func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var activeRunSeconds int64
	var segmentStartedAt sql.NullTime
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    active_run_seconds=active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
		    run_segment_started_at=NULL,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode, active_run_seconds, run_segment_started_at`, n, mode).Scan(&queuedAt, &committedMode, &activeRunSeconds, &segmentStartedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
			state.ActiveRunSeconds = activeRunSeconds
			state.RunSegmentStartedAt = 0
			if segmentStartedAt.Valid {
				state.RunSegmentStartedAt = segmentStartedAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// StartTaskRunSegment records the start of actual execution, once the engine
// has admitted a task and is about to run planner/worker work.
func (m *Manager) StartTaskRunSegment(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	m.mu.RLock()
	if t := m.tasks[id]; t != nil && t.lifecycleSnapshot().RunSegmentStartedAt > 0 {
		m.mu.RUnlock()
		return nil
	}
	m.mu.RUnlock()
	active, started, err := m.pg.StartTaskRunSegment(n)
	if err != nil {
		return err
	}
	if started != nil {
		m.mirrorTaskRuntime(id, active, started)
	}
	return nil
}

// FinalizeTaskRunSegment is idempotent and is used by pause/terminal paths that
// may race with a late engine cancellation.
func (m *Manager) FinalizeTaskRunSegment(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	active, started, err := m.pg.FinalizeTaskRunSegment(n)
	if err != nil {
		return err
	}
	m.mirrorTaskRuntime(id, active, started)
	return nil
}

func (m *Manager) mirrorTaskRuntime(id string, active int64, started *time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.ActiveRunSeconds = active
			state.RunSegmentStartedAt = unixOrZero(started)
		})
	}
}

func (m *Manager) syncTaskRuntime(id string, n int64) error {
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.NoResultBaseSeconds = pt.NoResultBaseSeconds
			state.NoResultCheckedAt = unixOrZero(pt.NoResultCheckedAt)
			state.StopReason = pt.StopReason
			state.ActiveRunSeconds = pt.ActiveRunSeconds
			state.RunSegmentStartedAt = unixOrZero(pt.RunSegmentStartedAt)
		})
	}
	m.mu.Unlock()
	return nil
}

// DequeueTask removes the concurrency hold. clearMode=false is used when a user
// pauses a queued task so a later resume still knows whether bootstrap is needed.
func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// in DB) and mirrors deadline_at on the live handle. Returns the deadline unix (0 = unlimited).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.
func (m *Manager) SetTaskStatusGuarded(id, status string) (won bool, err error) {
	return m.SetTaskStatusGuardedReason(id, status, "")
}

func (m *Manager) SetTaskStatusGuardedReason(id, status, reason string) (won bool, err error) {
	if status != "timeout" {
		reason = ""
	}

	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	active, started, won, err := m.pg.SetTerminalStatusGuardedReasonRuntime(n, status, reason)
	if err != nil || !won {
		return won, err
	}
	// Mirror the committed terminal transition before any optional hydration.
	// This keeps the in-memory clock stopped even if GetTask later fails.
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.StopReason = reason
			state.ActiveRunSeconds = active
			state.RunSegmentStartedAt = unixOrZero(started)
			if pgdb.IsTerminal(status) {
				state.RunSegmentStartedAt = 0
				state.Paused = false
				state.PauseReason = ""
				state.ReconnectAttempt, state.ReconnectMax, state.ReconnectNextAt = 0, 0, 0
				state.ReconnectExhausted, state.ReconnectLastError = false, ""
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			}
		})
	}
	m.mu.Unlock()
	if err := m.syncTaskRuntime(id, n); err != nil {
		return true, err
	}
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	active, started, err := m.pg.SetStatusRuntime(n, status)
	if err != nil {
		return err
	}
	// Mirror the successful UPDATE immediately. A later GetTask hydration is
	// best-effort and must not reopen a terminal clock in memory.
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if !pgdb.IsTerminal(status) && pgdb.IsTerminal(state.Status) {
				state.StopReason = ""
			}
			state.Status = status
			state.ActiveRunSeconds = active
			state.RunSegmentStartedAt = unixOrZero(started)
			if pgdb.IsTerminal(status) {
				state.RunSegmentStartedAt = 0
				state.Paused = false
				state.PauseReason = ""
				state.ReconnectAttempt, state.ReconnectMax, state.ReconnectNextAt = 0, 0, 0
				state.ReconnectExhausted, state.ReconnectLastError = false, ""
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
	}
	m.mu.Unlock()
	if err := m.syncTaskRuntime(id, n); err != nil {
		return err
	}
	return nil
}
