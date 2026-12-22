package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// StopReasonNoResult marks tasks stopped when no finding meets the threshold.
const StopReasonNoResult = "no_result"

// StopReasonNoNewFindings marks a task that wrapped up because a number of its
// intents ended in a row with no new finding (stop_after_idle_intents).
const StopReasonNoNewFindings = "no_new_findings"

// TerminalStopReason returns the stop reason to store with a terminal status. A
// timeout keeps each reason. A done task keeps only StopReasonNoNewFindings: it
// ended because its search found nothing new, not because the planner met
// its goals. The other statuses store no reason.
func TerminalStopReason(status, reason string) string {
	switch {
	case status == "timeout":
		return reason
	case status == "done" && reason == StopReasonNoNewFindings:
		return reason
	}
	return ""
}

// NormalizeNoResultOptions clamps and validates no-result checkpoint fields.
func NormalizeNoResultOptions(opts *TaskCreateOptions) error {
	assert.That(opts != nil, "task create options must not be nil")
	if opts.NoResultSeconds < 0 {
		opts.NoResultSeconds = 0
	} else if opts.NoResultSeconds > 0 && opts.NoResultSeconds < 60 {
		opts.NoResultSeconds = 60
	}
	if opts.NoResultMinFindings < 1 {
		opts.NoResultMinFindings = 1
	}
	switch opts.NoResultMinSeverity {
	case "", "low", "medium", "high", "critical":
		return nil
	default:
		return fmt.Errorf("invalid no_result_min_severity: %q", opts.NoResultMinSeverity)
	}
}

const countQualifyingFindingsSQL = `WITH observations AS (
 SELECT CASE WHEN m.case_id IS NULL THEN 'f:'||f.id ELSE 'c:'||m.case_id END entity,
        CASE WHEN m.case_id IS NULL THEN f.severity ELSE c.severity END severity
 FROM findings f
 LEFT JOIN finding_case_members m ON m.finding_id=f.id
 LEFT JOIN finding_cases c ON c.id=m.case_id
 WHERE f.task_id=$1 AND f.status<>'false_positive'
)
SELECT count(DISTINCT entity) FROM observations
WHERE $2='' OR array_position(ARRAY['low','medium','high','critical'],severity)
 >= array_position(ARRAY['low','medium','high','critical'],$2)`

// CountQualifyingFindings counts task-local distinct findings at or above minSeverity.
func (d *DB) CountQualifyingFindings(taskID int64, minSeverity string) (int, error) {
	assert.That(d != nil, "DB must not be nil")
	if err := NormalizeNoResultOptions(&TaskCreateOptions{NoResultMinSeverity: minSeverity}); err != nil {
		return 0, err
	}
	var count int
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err := d.queryRowBG(countQualifyingFindingsSQL, taskID, minSeverity).Scan(&count)
	return count, err
}

// CheckNoResultCheckpoint locks the task row, counts eligible findings, and stamps the checkpoint.
func (d *DB) CheckNoResultCheckpoint(ctx context.Context, taskID int64, minFindings int, minSeverity string) (count int, stop bool, checked *time.Time, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if optErr := NormalizeNoResultOptions(&TaskCreateOptions{NoResultMinSeverity: minSeverity}); optErr != nil {
		return 0, false, nil, optErr
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var status string
	var previous sql.NullTime
	if scanErr := tx.QueryRowContext(ctx, `SELECT status, no_result_checked_at FROM tasks
 WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&status, &previous); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return 0, false, nil, nil
		}
		return 0, false, nil, scanErr
	}
	if previous.Valid || IsTerminal(status) {
		return 0, false, nil, nil
	}
	if scanErr := tx.QueryRowContext(ctx, countQualifyingFindingsSQL, taskID, minSeverity).Scan(&count); scanErr != nil {
		return 0, false, nil, scanErr
	}
	stop = count < max(1, minFindings)
	var at time.Time
	if updErr := tx.QueryRowContext(ctx, `UPDATE tasks SET no_result_checked_at=clock_timestamp(),
 stop_reason=CASE WHEN $2 THEN 'no_result' ELSE '' END WHERE id=$1
 RETURNING no_result_checked_at`, taskID, stop).Scan(&at); updErr != nil {
		return 0, false, nil, updErr
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, false, nil, commitErr
	}
	return count, stop, &at, nil
}
