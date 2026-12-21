package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	// The binary embeds the time zone data, so that LoadLocation also works
	// on a host that has no zoneinfo files.
	_ "time/tzdata"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

type scheduleWindow struct {
	active    bool
	complete  bool
	key       string
	start     time.Time
	nextStart *time.Time
	nextEnd   *time.Time
}

func scheduleLocation(mode string) *time.Location {
	if mode == "system" {
		return time.Local
	}
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		log.Printf("[schedule] load time zone Asia/Shanghai: %v", err)
		return time.UTC
	}
	assert.That(loc != nil, "loaded time zone must not be nil")
	return loc
}

func scheduleClock(day time.Time, clock string, loc *time.Location) time.Time {
	assert.That(loc != nil, "schedule location must not be nil")
	parts := strings.Split(clock, ":")
	h, err := strconv.Atoi(parts[0])
	if err != nil {
		log.Printf("[schedule] hour of clock %q: %v", clock, err)
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil {
		log.Printf("[schedule] minute of clock %q: %v", clock, err)
	}
	return time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
}

// windowBounds returns the window of one day. An end before the start means
// an end on the next day. An equal midnight means a full day. The end can be
// 24:00, which PostgreSQL normalises.
func windowBounds(day time.Time, s *db.TaskSchedule, loc *time.Location) (start time.Time, end *time.Time) {
	assert.That(s != nil && loc != nil, "schedule and location must not be nil")
	start = scheduleClock(day, s.StartTime, loc)
	if s.EndTime == "" {
		return start, nil
	}
	endAt := scheduleClock(day, s.EndTime, loc)
	if !endAt.After(start) {
		endAt = scheduleClock(day.AddDate(0, 0, 1), s.EndTime, loc)
	}
	return start, &endAt
}

func evaluateScheduleWindow(s *db.TaskSchedule, now time.Time) scheduleWindow {
	assert.That(s != nil, "schedule must not be nil")
	loc := scheduleLocation(s.TimezoneMode)
	now = now.In(loc)
	if s.ScheduleType == "once" {
		return evaluateOnceScheduleWindow(s, now, loc)
	}
	return evaluateWeeklyScheduleWindow(s, now, loc)
}

// onceScheduleBounds returns the start and end of a one-time plan. It returns
// false when a date of the plan does not parse.
func onceScheduleBounds(s *db.TaskSchedule, loc *time.Location) (start time.Time, end *time.Time, ok bool) {
	assert.That(s != nil && loc != nil, "schedule and location must not be nil")
	day, err := time.ParseInLocation("2006-01-02", s.RunDate, loc)
	if err != nil {
		return time.Time{}, nil, false
	}
	if s.EndDate == "" {
		start, end = windowBounds(day, s, loc)
		return start, end, true
	}
	endDay, err := time.ParseInLocation("2006-01-02", s.EndDate, loc)
	if err != nil {
		return time.Time{}, nil, false
	}
	start = scheduleClock(day, s.StartTime, loc)
	endClock := s.EndTime
	if endClock == "" {
		endClock = "24:00"
	}
	endValue := scheduleClock(endDay, endClock, loc)
	return start, &endValue, true
}

// evaluateOnceScheduleWindow evaluates a one-time plan at now.
func evaluateOnceScheduleWindow(s *db.TaskSchedule, now time.Time, loc *time.Location) scheduleWindow {
	assert.That(s != nil && loc != nil, "schedule and location must not be nil")
	start, end, ok := onceScheduleBounds(s, loc)
	if !ok {
		return scheduleWindow{}
	}
	active := !now.Before(start) && (end == nil || now.Before(*end))
	complete := end != nil && !now.Before(*end)
	// An open-ended one-time plan stays active after its start until a user
	// pauses it. It has no end, so it cannot become a missed window.
	key := "once:" + s.RunDate
	if s.EndDate != "" {
		key += ":" + s.EndDate
	}
	w := scheduleWindow{active: active, complete: complete, key: key, start: start, nextEnd: end}
	if now.Before(start) {
		w.key = ""
		w.nextStart = &start
	}
	return w
}

// evaluateWeeklyScheduleWindow evaluates a weekly plan at now.
func evaluateWeeklyScheduleWindow(s *db.TaskSchedule, now time.Time, loc *time.Location) scheduleWindow {
	assert.That(s != nil && loc != nil, "schedule and location must not be nil")
	// Once an unbounded weekly plan has started, it remains active.
	if s.EndTime == "" && strings.HasPrefix(s.LastWindowKey, "active:") {
		return scheduleWindow{active: true, key: s.LastWindowKey}
	}
	days := map[int]bool{}
	for _, d := range s.Weekdays {
		days[d] = true
	}
	w := scheduleWindow{}
	for offset := -1; offset <= 7; offset++ {
		day := now.AddDate(0, 0, offset)
		weekday := int(day.Weekday())
		if weekday == 0 {
			weekday = 7
		}
		if !days[weekday] {
			continue
		}
		start, end := windowBounds(day, s, loc)
		if !now.Before(start) && (end == nil || now.Before(*end)) {
			w.active = true
			w.start = start
			w.key = "active:" + start.Format("2006-01-02T15:04")
			w.nextEnd = end
			// Do not pause between adjacent windows (e.g. Saturday + Sunday full days).
			continue
		}
		if start.After(now) && (w.nextStart == nil || start.Before(*w.nextStart)) {
			w.nextStart = &start
			if !w.active {
				w.nextEnd = end
			}
		}
	}
	return w
}

// evaluateRuntimeScheduleWindow applies the startup and manual state to a
// calendar window. The date when a user made a plan does not tell when its next
// window opens.
func evaluateRuntimeScheduleWindow(item *db.TaskSchedule, now, startedAt time.Time) scheduleWindow {
	assert.That(item != nil, "schedule must not be nil")
	w := evaluateScheduleWindow(item, now)
	if !item.Enabled || item.Status == "completed" {
		w.active = false
		return w
	}
	// Only suppress an unrecorded window that was already open at startup.
	// An explicit configuration edit clears LastWindowKey and advances UpdatedAt;
	// allow such edits (as well as newly-created plans) to enter the current window.
	if w.active && item.LastWindowKey == "" && item.CreatedAt.Before(startedAt) &&
		!item.UpdatedAt.After(startedAt) && !w.start.IsZero() && w.start.Before(startedAt) {
		w.active = false
		w.key = "missed:" + w.key
	}
	if strings.HasPrefix(item.LastWindowKey, "missed:") && item.LastWindowKey == "missed:"+w.key {
		w.active = false
		w.key = item.LastWindowKey
	}
	if item.LastWindowKey == "manual" && !w.active {
		w.active = true
		w.key = "manual"
		w.complete = false
	}
	return w
}

// taskManualScheduleEnd lets only the selected task run until the end of the
// next enabled calendar. After that end, the normal union of windows controls
// plans that overlap. Open-ended or disabled plans set no deadline.
func (s *Server) taskManualScheduleEnd(taskID string, now time.Time) (*time.Time, error) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return nil, err
	}
	items, err := s.m.pg.ListTaskSchedules()
	if err != nil {
		return nil, err
	}
	var until *time.Time
	for _, item := range items {
		if scheduleBindsTask(item, id) {
			until = earlierScheduleEnd(item, now, until)
		}
	}
	return until, nil
}

// scheduleBindsTask tells if the plan item controls the task id.
func scheduleBindsTask(item *db.TaskSchedule, id int64) bool {
	assert.That(item != nil, "schedule must not be nil")
	for _, boundID := range item.TaskIDs {
		if boundID == id {
			return true
		}
	}
	return false
}

// earlierScheduleEnd returns the earlier of until and the next window end of an
// enabled plan item. A nil until becomes an unbounded deadline first.
func earlierScheduleEnd(item *db.TaskSchedule, now time.Time, until *time.Time) *time.Time {
	assert.That(item != nil, "schedule must not be nil")
	if until == nil {
		unbounded := time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
		until = &unbounded
	}
	if item.Enabled && item.Status != "completed" {
		w := evaluateScheduleWindow(item, now)
		if w.nextEnd != nil && w.nextEnd.After(now) && w.nextEnd.Before(*until) {
			until = w.nextEnd
		}
	}
	assert.That(until != nil, "schedule end must not be nil")
	return until
}

// scheduleQueryContext returns the context of the schedule queries. These
// queries had no cancel before, so the context keeps the values of the server
// context but not its cancel.
func (s *Server) scheduleQueryContext() context.Context {
	assert.That(s != nil, "server must not be nil")
	if s.ctx == nil {
		return context.Background()
	}
	return context.WithoutCancel(s.ctx)
}

// proxyResumeInsideSchedule reports whether a task attached to any enabled
// calendar can run now. Tasks without a calendar stay eligible. The column
// schedule_manual_until keeps the manual schedule releases.
func (s *Server) proxyResumeInsideSchedule(taskID string, now time.Time) (bool, error) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return false, err
	}
	items, err := s.m.pg.ListTaskSchedules()
	if err != nil {
		return false, err
	}
	attached := false
	open := false
	for _, item := range items {
		for _, boundID := range item.TaskIDs {
			if boundID != id {
				continue
			}
			attached = true
			if item.Enabled && item.Status != "completed" {
				w := evaluateScheduleWindow(item, now)
				open = open || w.active || item.LastWindowKey == "manual"
			}
			break
		}
	}
	if !attached {
		return true, nil
	}
	var manualUntil time.Time
	if err := s.m.pg.QueryRowContext(s.scheduleQueryContext(), `SELECT COALESCE(schedule_manual_until, 'epoch'::timestamptz) FROM tasks WHERE id=$1`, id).Scan(&manualUntil); err == nil && manualUntil.After(now) {
		open = true
	}
	return open, nil
}

func (sc *Scheduler) fireTaskSchedules() {
	assert.That(sc != nil, "scheduler must not be nil")
	sc.fireTaskSchedulesAt(time.Now())
}

func (sc *Scheduler) fireTaskSchedulesAt(now time.Time) {
	assert.That(sc != nil && sc.s != nil && sc.pg != nil, "scheduler, server and database must not be nil")
	sc.s.scheduleMu.Lock()
	defer sc.s.scheduleMu.Unlock()
	items, err := sc.pg.ListTaskSchedules()
	if err != nil {
		return
	}
	open, windows := sc.openScheduleWindows(items, now)
	// Persisted task-level manual starts survive ticks, FIFO moves and
	// restarts. Their deadline is the next calendar end, even if no scheduler
	// tick ran inside that window.
	if err := sc.addManualScheduleTasks(now, open); err != nil {
		return
	}
	// Evaluate the union first, then control each task at most once per tick.
	seen := map[int64]bool{}
	for _, item := range items {
		w := windows[item.ID]
		runErrors := []string{}
		for _, id := range item.TaskIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			if msg := sc.controlScheduledTask(item, id, open[id]); msg != "" {
				runErrors = append(runErrors, msg)
			}
		}
		sc.touchScheduleState(item, w, runErrors)
	}
}

// openScheduleWindows evaluates the window of each plan at now. It returns the
// IDs of the tasks in an active window, and the window of each plan.
func (sc *Scheduler) openScheduleWindows(items []*db.TaskSchedule, now time.Time) (open map[int64]bool, windows map[int64]scheduleWindow) {
	assert.That(sc != nil, "scheduler must not be nil")
	open = map[int64]bool{}
	windows = map[int64]scheduleWindow{}
	for _, item := range items {
		w := evaluateRuntimeScheduleWindow(item, now, sc.startedAt)
		windows[item.ID] = w
		if w.active {
			for _, id := range item.TaskIDs {
				open[id] = true
			}
		}
	}
	assert.That(len(windows) <= len(items), "each plan must have at most one window")
	return open, windows
}

// addManualScheduleTasks marks the tasks with a manual start that lasts past
// now as open.
func (sc *Scheduler) addManualScheduleTasks(now time.Time, open map[int64]bool) (err error) {
	assert.That(sc != nil && sc.pg != nil && open != nil, "scheduler, database and open set must not be nil")
	rows, err := sc.pg.QueryContext(sc.s.scheduleQueryContext(), `SELECT id FROM tasks WHERE schedule_manual_until > $1 AND deleted_at IS NULL`, now)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var id int64
		if scanErr := rows.Scan(&id); scanErr != nil {
			return scanErr
		}
		open[id] = true
	}
	return rows.Err()
}

// controlScheduledTask pauses or resumes one task of a plan for its window. It
// returns an error message for the plan, or an empty string.
func (sc *Scheduler) controlScheduledTask(item *db.TaskSchedule, id int64, open bool) string {
	assert.That(sc != nil && sc.s != nil && item != nil, "scheduler, server and plan must not be nil")
	t, ok := sc.s.m.Task(strconv.FormatInt(id, 10))
	if !ok {
		return ""
	}
	state := t.lifecycleSnapshot()
	if db.IsTerminal(state.Status) {
		return ""
	}
	// A proxy-paused task can remain paused when a calendar window ends
	// during reconnect. Convert it to a schedule pause so a later probe
	// cannot resume work outside the configured window.
	if !open && state.Paused && state.PauseReason == "paused_by_proxy" {
		if err := sc.s.m.ConvertProxyPauseToSchedule(strconv.FormatInt(id, 10)); err != nil {
			return fmt.Sprintf("Task #%d: %s", id, err)
		}
		return ""
	}
	action := ""
	if open && state.Paused {
		action = "resume"
	}
	if !open && !state.Paused {
		action = "pause"
	}
	if action == "" {
		return ""
	}
	// Explicit user pauses are never automatically lifted.
	if action == "resume" && !sc.taskPausedBySchedule(id) {
		return ""
	}
	_, err := sc.s.applyTaskControlWithCause(t, action, agent.AbortPausedBySchedule)
	message := "Scheduled window"
	result := ""
	if err != nil {
		message = err.Error()
		result = fmt.Sprintf("Task #%d: %s", id, message)
	}
	sc.recordScheduleHistory(item.ID, id, action, err == nil, message)
	return result
}

// taskPausedBySchedule tells if the schedule, and not a user, paused the task.
// It returns false when the read fails.
func (sc *Scheduler) taskPausedBySchedule(id int64) bool {
	assert.That(sc != nil && sc.pg != nil, "scheduler and database must not be nil")
	var managed bool
	if err := sc.pg.QueryRowContext(sc.s.scheduleQueryContext(), `SELECT schedule_paused FROM tasks WHERE id=$1`, id).Scan(&managed); err != nil {
		return false
	}
	return managed
}

// recordScheduleHistory adds one history row of a plan, and logs a failure.
func (sc *Scheduler) recordScheduleHistory(scheduleID, taskID int64, action string, ok bool, msg string) {
	assert.That(sc != nil && sc.pg != nil, "scheduler and database must not be nil")
	assert.That(action != "", "schedule history action must not be empty")
	if err := sc.pg.RecordScheduleHistory(scheduleID, taskID, action, ok, msg); err != nil {
		log.Printf("[schedule %d] record history (%s): %v", scheduleID, action, err)
	}
}

// scheduleStatus returns the status of a plan for its window and errors.
func scheduleStatus(item *db.TaskSchedule, w scheduleWindow, runErrors []string) string {
	assert.That(item != nil, "plan must not be nil")
	if len(runErrors) > 0 {
		return "error"
	}
	switch {
	case !item.Enabled:
		return "paused"
	case w.active:
		return "running"
	case w.complete:
		return "completed"
	case item.LastWindowKey == "":
		return "waiting"
	default:
		return "outside"
	}
}

// touchScheduleState stores the new status and window key of a plan when they
// change or when the tick has errors.
func (sc *Scheduler) touchScheduleState(item *db.TaskSchedule, w scheduleWindow, runErrors []string) {
	assert.That(sc != nil && sc.pg != nil && item != nil, "scheduler, database and plan must not be nil")
	status := scheduleStatus(item, w, runErrors)
	key := item.LastWindowKey
	if w.active || strings.HasPrefix(w.key, "missed:") {
		key = w.key
	}
	if item.Status == status && key == item.LastWindowKey && len(runErrors) == 0 {
		return
	}
	if err := sc.pg.TouchTaskSchedule(item.ID, status, key, strings.Join(runErrors, "; ")); err != nil {
		return
	}
	sc.recordScheduleHistory(item.ID, 0, status, len(runErrors) == 0, strings.Join(runErrors, "; "))
}
