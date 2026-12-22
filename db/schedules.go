package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// TaskSchedule holds one stored calendar window and its linked task IDs.
type TaskSchedule struct {
	ID               int64      `json:"id"`
	Name             string     `json:"name"`
	Remark           string     `json:"remark"`
	Enabled          bool       `json:"enabled"`
	TimezoneMode     string     `json:"timezone_mode"`
	ScheduleType     string     `json:"schedule_type"`
	RunDate          string     `json:"run_date,omitempty"`
	EndDate          string     `json:"end_date,omitempty"`
	Weekdays         []int      `json:"weekdays,omitempty"`
	StartTime        string     `json:"start_time"`
	EndTime          string     `json:"end_time,omitempty"`
	StartImmediately bool       `json:"start_immediately"`
	Status           string     `json:"status"`
	LastWindowKey    string     `json:"last_window_key,omitempty"`
	LastTransitionAt *time.Time `json:"last_transition_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	TaskIDs          []int64    `json:"task_ids"`
}

// TaskScheduleInput holds caller-supplied fields to create or update a schedule.
type TaskScheduleInput struct {
	Name             string
	Enabled          bool
	TimezoneMode     string
	ScheduleType     string
	RunDate          string
	EndDate          string
	Weekdays         []int
	StartTime        string
	EndTime          string
	StartImmediately bool
	TaskIDs          []int64
}

const scheduleCols = `id,name,remark,enabled,timezone_mode,schedule_type,
COALESCE(to_char(run_date,'YYYY-MM-DD'),''),weekdays,to_char(start_time,'HH24:MI:SS'),
COALESCE(to_char(end_date,'YYYY-MM-DD'),''),
COALESCE(to_char(end_time,'HH24:MI:SS'),''),start_immediately,status,last_window_key,
last_transition_at,last_error,created_at,updated_at`

func marshalWeekdays(days []int) string {
	if len(days) == 0 {
		return "[]"
	}
	assert.That(len(days) > 0, "days must not be empty")
	b, err := json.Marshal(days)
	if err != nil {
		return "[]"
	}
	assert.That(len(b) > 0, "marshaled JSON must not be empty")
	return string(b)
}

func scanSchedule(sc interface{ Scan(...any) error }) (*TaskSchedule, error) {
	assert.That(sc != nil, "row scanner must not be nil")
	var s TaskSchedule
	var rawDays string
	if err := sc.Scan(&s.ID, &s.Name, &s.Remark, &s.Enabled, &s.TimezoneMode, &s.ScheduleType,
		&s.RunDate, &rawDays, &s.StartTime, &s.EndDate, &s.EndTime, &s.StartImmediately,
		&s.Status, &s.LastWindowKey, &s.LastTransitionAt, &s.LastError,
		&s.CreatedAt, &s.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(rawDays), &s.Weekdays); err != nil {
		log.Printf("[db] parse schedule weekdays id=%d: %v", s.ID, err)
	}
	if s.Weekdays == nil {
		s.Weekdays = []int{}
	}
	return &s, nil
}

func normalizeOnceSchedule(in *TaskScheduleInput) error {
	startDate, err := time.Parse("2006-01-02", in.RunDate)
	if err != nil {
		return fmt.Errorf("invalid start date")
	}
	if in.EndDate != "" {
		endDate, endErr := time.Parse("2006-01-02", in.EndDate)
		if endErr != nil {
			return fmt.Errorf("invalid end date")
		}
		if endDate.Before(startDate) {
			return fmt.Errorf("end date cannot be before start date")
		}
		if endDate.Equal(startDate) && in.EndTime != "" && in.EndTime != "24:00" && in.EndTime <= in.StartTime {
			return fmt.Errorf("end time must be after start time on the same day")
		}
	}
	in.Weekdays = nil
	return nil
}

func normalizeWeeklySchedule(in *TaskScheduleInput) error {
	seen := map[int]bool{}
	for _, day := range in.Weekdays {
		if day < 1 || day > 7 || seen[day] {
			return fmt.Errorf("choose each weekday at most once, from Monday to Sunday")
		}
		seen[day] = true
	}
	if len(in.Weekdays) == 0 {
		return fmt.Errorf("select at least one weekday")
	}
	sort.Ints(in.Weekdays)
	in.RunDate = ""
	in.EndDate = ""
	return nil
}

func validateScheduleTaskIDs(ids []int64) error {
	seenTasks := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seenTasks[id] {
			return fmt.Errorf("linked task IDs are invalid or duplicated")
		}
		seenTasks[id] = true
	}
	if len(ids) > 100 {
		return fmt.Errorf("select up to 100 tasks")
	}
	return nil
}

func normalizeScheduleInput(in TaskScheduleInput) (TaskScheduleInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return in, fmt.Errorf("schedule name is required")
	}
	if in.TimezoneMode == "" {
		in.TimezoneMode = "beijing"
	}
	if in.TimezoneMode != "beijing" && in.TimezoneMode != "system" {
		return in, fmt.Errorf("choose Beijing time or the system time zone")
	}
	if in.ScheduleType != "once" && in.ScheduleType != "weekly" {
		return in, fmt.Errorf("choose a one-time or weekly schedule")
	}
	if _, err := time.Parse("15:04", in.StartTime); err != nil {
		return in, fmt.Errorf("invalid start time; use HH:MM")
	}
	if in.EndTime != "" && in.EndTime != "24:00" {
		if _, err := time.Parse("15:04", in.EndTime); err != nil {
			return in, fmt.Errorf("invalid end time; use HH:MM")
		}
	}
	if in.ScheduleType == "once" {
		if err := normalizeOnceSchedule(&in); err != nil {
			return in, err
		}
	} else if err := normalizeWeeklySchedule(&in); err != nil {
		return in, err
	}
	if err := validateScheduleTaskIDs(in.TaskIDs); err != nil {
		return in, err
	}
	return in, nil
}

// CreateTaskSchedule validates and inserts a new task schedule with its linked task IDs.
func (d *DB) CreateTaskSchedule(in TaskScheduleInput) (*TaskSchedule, error) {
	assert.That(d != nil, "DB must not be nil")
	var err error
	if in, err = normalizeScheduleInput(in); err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	return createTaskScheduleTxCommit(d.reqCtx, tx, in)
}

func createTaskScheduleTxCommit(ctx context.Context, tx *sql.Tx, in TaskScheduleInput) (*TaskSchedule, error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	s, err := insertTaskSchedule(ctx, tx, in)
	if err != nil {
		return nil, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	return s, nil
}

func insertTaskSchedule(ctx context.Context, tx *sql.Tx, in TaskScheduleInput) (*TaskSchedule, error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	row := tx.QueryRowContext(ctx, `INSERT INTO task_schedules(name,enabled,timezone_mode,schedule_type,run_date,end_date,weekdays,start_time,end_time,start_immediately)
VALUES ($1,$2,$3,$4,NULLIF($5,'')::date,NULLIF($6,'')::date,$7,$8::time,NULLIF($9,'')::time,$10) RETURNING `+scheduleCols,
		in.Name, in.Enabled, in.TimezoneMode, in.ScheduleType, in.RunDate, in.EndDate, marshalWeekdays(in.Weekdays), in.StartTime, in.EndTime, in.StartImmediately)
	s, err := scanSchedule(row)
	if err != nil {
		return nil, err
	}
	for _, taskID := range in.TaskIDs {
		if taskID <= 0 {
			return nil, fmt.Errorf("invalid task ID")
		}
		var exists bool
		if scanErr := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID).Scan(&exists); scanErr != nil {
			return nil, scanErr
		}
		if !exists {
			return nil, fmt.Errorf("task #%d does not exist", taskID)
		}
		if _, execErr := tx.ExecContext(ctx, `INSERT INTO task_schedule_tasks(schedule_id,task_id) VALUES($1,$2)`, s.ID, taskID); execErr != nil {
			return nil, execErr
		}
	}
	s.TaskIDs = append([]int64(nil), in.TaskIDs...)
	return s, nil
}

// UpdateTaskSchedule replaces the fields and task links of one schedule.
func (d *DB) UpdateTaskSchedule(id int64, in TaskScheduleInput) (*TaskSchedule, error) {
	assert.That(d != nil, "DB must not be nil")
	var err error
	if in, err = normalizeScheduleInput(in); err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	row := queryRowTx(d.reqCtx, tx, `UPDATE task_schedules SET name=$2,enabled=$3,timezone_mode=$4,schedule_type=$5,run_date=NULLIF($6,'')::date,end_date=NULLIF($7,'')::date,weekdays=$8,start_time=$9::time,end_time=NULLIF($10,'')::time,start_immediately=$11,status=CASE WHEN $3 THEN CASE WHEN status='completed' THEN 'waiting' ELSE status END ELSE 'paused' END,last_error='',last_window_key='' WHERE id=$1 RETURNING `+scheduleCols,
		id, in.Name, in.Enabled, in.TimezoneMode, in.ScheduleType, in.RunDate, in.EndDate, marshalWeekdays(in.Weekdays), in.StartTime, in.EndTime, in.StartImmediately)
	s, err := scanSchedule(row)
	if err != nil {
		return nil, err
	}
	if _, err := execTx(d.reqCtx, tx, `DELETE FROM task_schedule_tasks WHERE schedule_id=$1`, id); err != nil {
		return nil, err
	}
	for _, taskID := range in.TaskIDs {
		if _, err := execTx(d.reqCtx, tx, `INSERT INTO task_schedule_tasks(schedule_id,task_id) VALUES($1,$2)`, id, taskID); err != nil {
			return nil, err
		}
	}
	s.TaskIDs = append([]int64(nil), in.TaskIDs...)
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s, nil
}

// DeleteTaskSchedule deletes one schedule by ID.
func (d *DB) DeleteTaskSchedule(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM task_schedules WHERE id=$1`, id)
	return err
}

// SetTaskScheduleEnabled enables or pauses one schedule.
func (d *DB) SetTaskScheduleEnabled(id int64, enabled bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE task_schedules SET enabled=$2,status=CASE WHEN $2 THEN 'waiting' ELSE 'paused' END,last_error='' WHERE id=$1`, id, enabled)
	return err
}

// GetTaskSchedule returns one schedule and its linked task IDs.
func (d *DB) GetTaskSchedule(id int64) (*TaskSchedule, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	s, err := scanSchedule(d.queryRowBG(`SELECT `+scheduleCols+` FROM task_schedules WHERE id=$1`, id))
	if err != nil {
		return nil, err
	}
	s.TaskIDs, err = d.scheduleTaskIDs(id)
	return s, err
}

func (d *DB) querySchedulesWithTasks(query string) (out []*TaskSchedule, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(query)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []*TaskSchedule{}
	for rows.Next() {
		s, scanErr := scanSchedule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		s.TaskIDs, scanErr = d.scheduleTaskIDs(s.ID)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, s)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// ListTaskSchedules returns all schedules in newest-first order.
func (d *DB) ListTaskSchedules() ([]*TaskSchedule, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.querySchedulesWithTasks(`SELECT ` + scheduleCols + ` FROM task_schedules ORDER BY id DESC`)
}

// ListEnabledTaskSchedules returns all enabled schedules ordered by ID.
func (d *DB) ListEnabledTaskSchedules() ([]*TaskSchedule, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.querySchedulesWithTasks(`SELECT ` + scheduleCols + ` FROM task_schedules WHERE enabled ORDER BY id`)
}

func (d *DB) scheduleTaskIDs(id int64) (ids []int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT task_id FROM task_schedule_tasks WHERE schedule_id=$1 ORDER BY task_id`, id)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	ids, err = scanInt64Column(rows)
	if err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []int64{}
	}
	return ids, nil
}

// TouchTaskSchedule records the latest status, window key, and error on one schedule.
func (d *DB) TouchTaskSchedule(id int64, status, windowKey, lastError string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE task_schedules SET status=$2,last_window_key=$3,last_transition_at=now(),last_error=$4 WHERE id=$1`, id, status, windowKey, lastError)
	return err
}

// MarkTaskScheduleManual marks one schedule as manually started.
func (d *DB) MarkTaskScheduleManual(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE task_schedules SET status='running',last_window_key='manual',last_transition_at=now(),last_error='' WHERE id=$1`, id)
	return err
}

// ScheduleRunStats holds run count and latest start time for one schedule.
type ScheduleRunStats struct {
	RunCount  int        `json:"run_count"`
	LastRunAt *time.Time `json:"last_run_at,omitempty"`
}

// ScheduleRunStats returns run count and latest start time for schedule id.
func (d *DB) ScheduleRunStats(id int64) (ScheduleRunStats, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var stats ScheduleRunStats
	var lastRunAt sql.NullTime
	err := d.queryRowBG(`
		SELECT COUNT(*) FILTER (WHERE task_id IS NULL AND action='running'),
		       MAX(created_at) FILTER (WHERE task_id IS NULL AND action='running')
		FROM task_schedule_history WHERE schedule_id=$1`, id).Scan(&stats.RunCount, &lastRunAt)
	if lastRunAt.Valid {
		stats.LastRunAt = &lastRunAt.Time
	}
	return stats, err
}

// TaskScheduleTasks returns all schedule IDs linked to taskID.
func (d *DB) TaskScheduleTasks(taskID int64) (ids []int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT schedule_id FROM task_schedule_tasks WHERE task_id=$1 ORDER BY schedule_id`, taskID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	ids, err = scanInt64Column(rows)
	if err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []int64{}
	}
	return ids, nil
}

// SetSchedulePaused updates the schedule-paused flag for one schedule-task pair.
func (d *DB) SetSchedulePaused(scheduleID, taskID int64, paused bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE task_schedule_tasks SET paused_by_schedule=$3 WHERE schedule_id=$1 AND task_id=$2`, scheduleID, taskID, paused)
	return err
}

// TaskPausedBySchedule reports if the scheduler paused taskID.
func (d *DB) TaskPausedBySchedule(taskID int64) (bool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var paused bool
	err := d.queryRowBG(`SELECT schedule_paused FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&paused)
	return paused, err
}

// ValidateTaskScheduleInput checks schedule input fields before database writes.
func ValidateTaskScheduleInput(in TaskScheduleInput) error {
	_, err := normalizeScheduleInput(in)
	return err
}

// ScheduleHistory is one recorded scheduler action row.
type ScheduleHistory struct {
	ID        int64     `json:"id"`
	TaskID    *int64    `json:"task_id,omitempty"`
	Action    string    `json:"action"`
	Success   bool      `json:"success"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}

// RecordScheduleHistory inserts one schedule history row.
func (d *DB) RecordScheduleHistory(id, taskID int64, action string, success bool, message string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`INSERT INTO task_schedule_history(schedule_id,task_id,action,success,message) VALUES($1,NULLIF($2,0),$3,$4,$5)`, id, taskID, action, success, message)
	return err
}

// ListScheduleHistory returns up to 100 recent history rows for schedule id.
func (d *DB) ListScheduleHistory(id int64) (items []ScheduleHistory, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT id,task_id,action,success,message,created_at FROM task_schedule_history WHERE schedule_id=$1 ORDER BY id DESC LIMIT 100`, id)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	items = []ScheduleHistory{}
	for rows.Next() {
		var item ScheduleHistory
		if scanErr := rows.Scan(&item.ID, &item.TaskID, &item.Action, &item.Success, &item.Message, &item.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	assert.That(items != nil, "result items must not be nil")
	return items, rows.Err()
}

// TaskSchedulePatch holds optional name and remark updates for a schedule.
type TaskSchedulePatch struct {
	Name   *string
	Remark *string
}

// UpdateTaskScheduleRemark updates the remark of one schedule.
func (d *DB) UpdateTaskScheduleRemark(id int64, remark string) (*TaskSchedule, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.UpdateTaskScheduleMetadata(id, TaskSchedulePatch{Remark: &remark})
}

// UpdateTaskScheduleMetadata updates name and remark fields and keeps schedule windows intact.
func (d *DB) UpdateTaskScheduleMetadata(id int64, patch TaskSchedulePatch) (*TaskSchedule, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	item, err := scanSchedule(d.queryRowBG(`UPDATE task_schedules SET
      name=CASE WHEN $2::boolean THEN $3 ELSE name END,
      remark=CASE WHEN $4::boolean THEN $5 ELSE remark END
      WHERE id=$1 RETURNING `+scheduleCols, id, patch.Name != nil, patch.Name, patch.Remark != nil, patch.Remark))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	item.TaskIDs, err = d.scheduleTaskIDs(id)
	return item, err
}
