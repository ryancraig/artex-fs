package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// Archive package format versions and streamed file paths.
const (
	TaskArchiveFormatVersion       = 4
	TaskArchiveLegacyFormatVersion = 1
	TaskArchiveLLMRecordsPath      = "database/llm_records.ndjson"
)

// IsTaskArchiveFormatSupported reports if version is a supported archive format.
func IsTaskArchiveFormatSupported(version int) bool {
	return version >= TaskArchiveLegacyFormatVersion && version <= TaskArchiveFormatVersion
}

// Persistent lifecycle states for task archive jobs.
const (
	ArchiveQueued = "archive_queued"
	Archiving     = "archiving"
	ArchiveFailed = "archive_failed"
	ArchiveReady  = "ready"
	RestoreQueued = "restore_queued"
	Restoring     = "restoring"
	RestoreFailed = "restore_failed"
	DeleteQueued  = "delete_queued"
	Deleting      = "deleting"
	DeleteFailed  = "delete_failed"
)

// Sentinel errors for task archive operations.
const (
	ErrTaskArchiveNotFound       = sentinelError("task archive not found")
	ErrTaskArchiveIneligible     = sentinelError("task must be paused or terminal before archiving")
	ErrTaskArchiveQueued         = sentinelError("queued task must be paused before archiving")
	ErrTaskArchiveDependent      = sentinelError("task is inherited by a live task")
	ErrTaskArchiveState          = sentinelError("task archive state does not allow this operation")
	ErrTaskArchiveDeleteBlocked  = sentinelError("task archive is required by another archive")
	ErrTaskArchiveFormatMismatch = sentinelError("task archive format is not supported")
)

// TaskArchive is the compact PostgreSQL record kept while a task is cold.
type TaskArchive struct {
	ID                      int64           `json:"id"`
	TaskID                  int64           `json:"task_id"`
	State                   string          `json:"state"`
	Phase                   string          `json:"phase"`
	Progress                int             `json:"progress"`
	Error                   string          `json:"error,omitempty"`
	Warnings                json.RawMessage `json:"warnings"`
	FormatVersion           int             `json:"format_version"`
	ArchivePath             string          `json:"-"`
	SHA256                  string          `json:"sha256,omitempty"`
	OriginalSize            int64           `json:"original_size"`
	CompressedSize          int64           `json:"compressed_size"`
	TaskName                string          `json:"task_name"`
	TaskDescription         string          `json:"task_description"`
	TaskGoal                string          `json:"task_goal"`
	OriginalStatus          string          `json:"original_status"`
	CategoryIDSnapshot      *int64          `json:"category_id,omitempty"`
	CategoryNameSnapshot    string          `json:"category_name,omitempty"`
	SourceTaskIDs           []int64         `json:"source_task_ids"`
	RemainingTimeoutSeconds int64           `json:"remaining_timeout_seconds"`
	DataCounts              json.RawMessage `json:"data_counts"`
	AggregateStats          json.RawMessage `json:"aggregate_stats"`
	ArchivedAt              *time.Time      `json:"archived_at,omitempty"`
	RequestedAt             time.Time       `json:"requested_at"`
	CreatedAt               time.Time       `json:"created_at"`
	UpdatedAt               time.Time       `json:"updated_at"`
}

// TaskArchiveBlockers maps each blocked source task ID to one live dependent task ID.
func (d *DB) TaskArchiveBlockers() (blockers map[int64]int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT relation.source_task_id, MIN(child.id)
FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
LEFT JOIN task_archives pending ON pending.task_id=child.id
WHERE pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving')
GROUP BY relation.source_task_id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	blockers = map[int64]int64{}
	for rows.Next() {
		var sourceID, dependentID int64
		if scanErr := rows.Scan(&sourceID, &dependentID); scanErr != nil {
			return nil, scanErr
		}
		blockers[sourceID] = dependentID
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return blockers, nil
}

// TaskArchivePage holds one page of task archive metadata rows.
type TaskArchivePage struct {
	Items []TaskArchive `json:"items"`
	Total int           `json:"total"`
	Page  int           `json:"page"`
	Size  int           `json:"size"`
}

// TaskArchiveSnapshot is the manifest payload written into an archive package.
type TaskArchiveSnapshot struct {
	FormatVersion     int                        `json:"format_version"`
	CreatedAt         time.Time                  `json:"created_at"`
	TaskID            int64                      `json:"task_id"`
	ExplorationID     int64                      `json:"exploration_id"`
	SourceTaskIDs     []int64                    `json:"source_task_ids"`
	Hosts             []string                   `json:"hosts"`
	ExclusiveHosts    []string                   `json:"exclusive_hosts"`
	ExclusiveAssetIDs []int64                    `json:"exclusive_asset_ids"`
	Tables            map[string]json.RawMessage `json:"tables"`
	StreamedTables    map[string]string          `json:"streamed_tables,omitempty"`
	DataCounts        map[string]int64           `json:"data_counts"`
	AggregateStats    map[string]any             `json:"aggregate_stats"`
}

func scanTaskArchive(sc interface{ Scan(...any) error }) (*TaskArchive, error) {
	assert.That(sc != nil, "row scanner must not be nil")
	var item TaskArchive
	var sources string
	err := sc.Scan(
		&item.ID, &item.TaskID, &item.State, &item.Phase, &item.Progress, &item.Error,
		&item.Warnings, &item.FormatVersion, &item.ArchivePath, &item.SHA256,
		&item.OriginalSize, &item.CompressedSize, &item.TaskName, &item.TaskDescription,
		&item.TaskGoal, &item.OriginalStatus, &item.CategoryIDSnapshot,
		&item.CategoryNameSnapshot, &sources, &item.RemainingTimeoutSeconds,
		&item.DataCounts, &item.AggregateStats, &item.ArchivedAt, &item.RequestedAt,
		&item.CreatedAt, &item.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(sources), &item.SourceTaskIDs); err != nil {
		return nil, err
	}
	if len(item.Warnings) == 0 {
		item.Warnings = json.RawMessage("[]")
	}
	if len(item.DataCounts) == 0 {
		item.DataCounts = json.RawMessage("{}")
	}
	if len(item.AggregateStats) == 0 {
		item.AggregateStats = json.RawMessage("{}")
	}
	return &item, nil
}

const taskArchiveCols = `id, task_id, state, phase, progress, COALESCE(error,''), warnings,
format_version, COALESCE(archive_path,''), COALESCE(sha256,''), original_size,
compressed_size, COALESCE(task_name,''), COALESCE(task_description,''),
COALESCE(task_goal,''), COALESCE(original_status,''), category_id_snapshot,
COALESCE(category_name_snapshot,''), array_to_json(source_task_ids)::text,
remaining_timeout_seconds, data_counts, aggregate_stats, archived_at,
requested_at, created_at, updated_at`

// GetTaskArchive returns one task archive record by ID, or nil when absent.
func (d *DB) GetTaskArchive(id int64) (*TaskArchive, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	item, err := scanTaskArchive(d.queryRowBG(`SELECT `+taskArchiveCols+` FROM task_archives WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return item, err
}

// GetTaskArchiveByTask returns one task archive record by task ID, or nil when absent.
func (d *DB) GetTaskArchiveByTask(taskID int64) (*TaskArchive, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	item, err := scanTaskArchive(d.queryRowBG(`SELECT `+taskArchiveCols+` FROM task_archives WHERE task_id=$1`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return item, err
}

// ListTaskArchives returns one filtered page of task archives.
func (d *DB) ListTaskArchives(search, state string, page, size int) (out TaskArchivePage, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if page < 1 {
		page = 1
	}
	assert.That(page >= 1, "page number must be at least 1")
	if size <= 0 || size > 100 {
		size = 20
	}
	assert.That(size > 0, "page size must be positive")
	search = strings.TrimSpace(search)
	state = strings.TrimSpace(state)
	where := `WHERE ($1='' OR task_id::text ILIKE '%'||$1||'%' OR task_name ILIKE '%'||$1||'%' OR task_description ILIKE '%'||$1||'%')
AND ($2='' OR state=$2)`
	out.Page, out.Size = page, size
	if scanErr := d.queryRowBG(`SELECT count(*) FROM task_archives `+where, search, state).Scan(&out.Total); scanErr != nil {
		return out, scanErr
	}
	rows, err := d.queryBG(`SELECT `+taskArchiveCols+` FROM task_archives `+where+`
ORDER BY COALESCE(archived_at, requested_at) DESC, id DESC LIMIT $3 OFFSET $4`, search, state, size, (page-1)*size)
	if err != nil {
		return out, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		item, scanErr := scanTaskArchive(rows)
		if scanErr != nil {
			return out, scanErr
		}
		out.Items = append(out.Items, *item)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return out, rowErr
	}
	return out, nil
}

type archiveTaskCandidate struct {
	name         string
	description  string
	goal         string
	status       string
	categoryID   *int64
	categoryName string
	paused       bool
	queued       bool
	deadline     *time.Time
}

// QueueTaskArchive validates task eligibility and enqueues an archive job.
func (d *DB) QueueTaskArchive(taskID int64) (*TaskArchive, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	cand, err := lockArchiveTaskCandidateTx(d.reqCtx, tx, taskID)
	if err != nil {
		return nil, err
	}
	if depErr := ensureNoLiveArchiveDependentTx(d.reqCtx, tx, taskID); depErr != nil {
		return nil, depErr
	}
	sources, err := loadTaskSourcesTx(d.reqCtx, tx, taskID)
	if err != nil {
		return nil, err
	}
	remaining := computeArchiveRemainingSeconds(cand.paused, cand.deadline)
	item, err := upsertQueuedTaskArchiveTx(d.reqCtx, tx, taskID, cand, sources, remaining)
	if err != nil {
		return nil, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	return item, nil
}

func lockArchiveTaskCandidateTx(ctx context.Context, tx *sql.Tx, taskID int64) (archiveTaskCandidate, error) {
	assert.That(tx != nil, "transaction must not be nil")
	var cand archiveTaskCandidate
	err := queryRowTx(ctx, tx, `SELECT COALESCE(t.name,''), t.description, t.goal, t.status,
 t.category_id, COALESCE(c.name,''), t.paused, t.queued, t.deadline_at
FROM tasks t LEFT JOIN task_categories c ON c.id=t.category_id
WHERE t.id=$1 AND t.deleted_at IS NULL FOR UPDATE OF t`, taskID).Scan(
		&cand.name, &cand.description, &cand.goal, &cand.status, &cand.categoryID,
		&cand.categoryName, &cand.paused, &cand.queued, &cand.deadline,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return cand, ErrTaskArchiveNotFound
	}
	if err != nil {
		return cand, err
	}
	if cand.queued {
		return cand, ErrTaskArchiveQueued
	}
	if !cand.paused && !IsTerminal(cand.status) {
		return cand, ErrTaskArchiveIneligible
	}
	return cand, nil
}

func ensureNoLiveArchiveDependentTx(ctx context.Context, tx *sql.Tx, taskID int64) error {
	assert.That(tx != nil, "transaction must not be nil")
	var dependent int64
	err := queryRowTx(ctx, tx, `SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
LEFT JOIN task_archives pending ON pending.task_id=child.id
WHERE relation.source_task_id=$1
  AND (pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving'))
LIMIT 1`, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func loadTaskSourcesTx(ctx context.Context, tx *sql.Tx, taskID int64) ([]int64, error) {
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := queryTx(ctx, tx, `SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at, source_task_id`, taskID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return scanInt64Column(rows)
}

func computeArchiveRemainingSeconds(paused bool, deadline *time.Time) int64 {
	if !paused || deadline == nil {
		return 0
	}
	remaining := int64(time.Until(*deadline).Seconds())
	if remaining < 0 {
		return 0
	}
	return remaining
}

func upsertQueuedTaskArchiveTx(ctx context.Context, tx *sql.Tx, taskID int64, cand archiveTaskCandidate, sources []int64, remaining int64) (*TaskArchive, error) {
	assert.That(tx != nil, "transaction must not be nil")
	if sources == nil {
		sources = []int64{}
	}
	_, err := execTx(ctx, tx, `INSERT INTO task_archives(
 task_id,state,phase,progress,error,warnings,format_version,task_name,
 task_description,task_goal,original_status,category_id_snapshot,
 category_name_snapshot,source_task_ids,remaining_timeout_seconds,requested_at)
VALUES ($1,$2,'queued',0,'','[]',$3,$4,$5,$6,$7,$8,$9,$10,$11,now())
	ON CONFLICT (task_id) DO UPDATE SET
	 state=CASE WHEN task_archives.state IN ('archive_failed') THEN EXCLUDED.state ELSE task_archives.state END,
	 phase=CASE WHEN task_archives.state IN ('archive_failed') THEN 'queued' ELSE task_archives.phase END,
	 progress=CASE WHEN task_archives.state IN ('archive_failed') THEN 0 ELSE task_archives.progress END,
	 error=CASE WHEN task_archives.state IN ('archive_failed') THEN '' ELSE task_archives.error END,
	 format_version=CASE WHEN task_archives.state IN ('archive_failed') THEN EXCLUDED.format_version ELSE task_archives.format_version END,
	 requested_at=CASE WHEN task_archives.state IN ('archive_failed') THEN now() ELSE task_archives.requested_at END`,
		taskID, ArchiveQueued, TaskArchiveFormatVersion, cand.name, cand.description, cand.goal, cand.status,
		cand.categoryID, cand.categoryName, sources, remaining)
	if err != nil {
		return nil, err
	}
	item, err := scanTaskArchive(queryRowTx(ctx, tx, `SELECT `+taskArchiveCols+` FROM task_archives WHERE task_id=$1`, taskID))
	if err != nil {
		return nil, err
	}
	if item.State != ArchiveQueued && item.State != ArchiveFailed {
		return nil, fmt.Errorf("%w: current state %s", ErrTaskArchiveState, item.State)
	}
	return item, nil
}

// QueueTaskArchiveRestore queues one ready or failed archive for restore.
func (d *DB) QueueTaskArchiveRestore(id int64) (*TaskArchive, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	item, err := scanTaskArchive(d.queryRowBG(`UPDATE task_archives
SET state=$2, phase='queued', progress=0, error='', requested_at=now()
WHERE id=$1 AND state IN ('ready','restore_failed') RETURNING `+taskArchiveCols, id, RestoreQueued))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskArchiveState
	}
	return item, err
}

// QueueTaskArchiveDelete checks dependencies and queues one archive for delete.
func (d *DB) QueueTaskArchiveDelete(id int64) (*TaskArchive, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var taskID int64
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT task_id FROM task_archives WHERE id=$1 AND state IN ('ready','delete_failed') FOR UPDATE`, id).Scan(&taskID); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return nil, ErrTaskArchiveState
		}
		return nil, scanErr
	}
	var dependent int64
	err = queryRowTx(d.reqCtx, tx, `SELECT task_id FROM task_archives
WHERE id<>$1 AND $2=ANY(source_task_ids) AND state NOT IN ('delete_queued','deleting') LIMIT 1`, id, taskID).Scan(&dependent)
	if err == nil {
		return nil, fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	item, err := scanTaskArchive(queryRowTx(d.reqCtx, tx, `UPDATE task_archives
SET state=$2, phase='queued', progress=0, error='', requested_at=now()
WHERE id=$1 RETURNING `+taskArchiveCols, id, DeleteQueued))
	if err != nil {
		return nil, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	return item, nil
}

// RecoverTaskArchiveJobs recovers archive jobs left active across a process restart.
func (d *DB) RecoverTaskArchiveJobs() error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE task_archives SET
	 state=CASE state WHEN 'archiving' THEN 'archive_failed'
	                  WHEN 'restoring' THEN 'restore_queued'
	                  WHEN 'deleting' THEN 'delete_queued' ELSE state END,
	 phase='interrupted',
	 error=CASE WHEN state='archiving' THEN 'The previous archive process exited abnormally; please retry manually' ELSE '' END
	WHERE state IN ('archiving','restoring','deleting')`)
	return err
}

func activeStateForQueued(queuedState string) string {
	switch queuedState {
	case ArchiveQueued:
		return Archiving
	case RestoreQueued:
		return Restoring
	case DeleteQueued:
		return Deleting
	default:
		return ""
	}
}

func failedStateForActive(activeState string) string {
	switch activeState {
	case Archiving:
		return ArchiveFailed
	case Restoring:
		return RestoreFailed
	case Deleting:
		return DeleteFailed
	default:
		return ""
	}
}

// ClaimTaskArchiveJob claims one queued FIFO archive job for the worker.
func (d *DB) ClaimTaskArchiveJob(ctx context.Context) (*TaskArchive, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var id int64
	var queuedState string
	err = tx.QueryRowContext(ctx, `SELECT id,state FROM task_archives
WHERE state IN ('archive_queued','restore_queued','delete_queued')
ORDER BY requested_at,id FOR UPDATE SKIP LOCKED LIMIT 1`).Scan(&id, &queuedState)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	active := activeStateForQueued(queuedState)
	assert.That(active != "", "queued archive state must map to an active state")
	item, err := scanTaskArchive(tx.QueryRowContext(ctx, `UPDATE task_archives
SET state=$2,phase='starting',progress=1,error='' WHERE id=$1 RETURNING `+taskArchiveCols, id, active))
	if err != nil {
		return nil, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	return item, nil
}

// UpdateTaskArchiveProgress updates the phase and clamped percentage on an archive job.
func (d *DB) UpdateTaskArchiveProgress(id int64, phase string, progress int) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if progress < 0 {
		progress = 0
	}
	if progress > 100 {
		progress = 100
	}
	_, err := d.execBG(`UPDATE task_archives SET phase=$2,progress=$3 WHERE id=$1`, id, phase, progress)
	return err
}

// AppendTaskArchiveWarning appends a non-empty warning message to an archive row.
func (d *DB) AppendTaskArchiveWarning(id int64, warning string) error {
	assert.That(d != nil, "DB must not be nil")
	if strings.TrimSpace(warning) == "" {
		return nil
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE task_archives SET warnings=warnings || jsonb_build_array($2::text) WHERE id=$1`, id, warning)
	return err
}

// IsTaskArchiveRestored reports if the task linked to archive ID is live again.
func (d *DB) IsTaskArchiveRestored(id int64) (bool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var restored bool
	err := d.queryRowBG(`SELECT task.deleted_at IS NULL AND task.archived_at IS NULL
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id WHERE archive.id=$1`, id).Scan(&restored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrTaskArchiveNotFound
	}
	return restored, err
}

// FailTaskArchiveJob marks an active archive job as failed with its error message.
func (d *DB) FailTaskArchiveJob(id int64, activeState string, cause error) error {
	assert.That(d != nil, "DB must not be nil")
	failed := failedStateForActive(activeState)
	if failed == "" {
		return fmt.Errorf("unknown active archive state %q", activeState)
	}
	message := "unknown archive failure"
	if cause != nil {
		message = cause.Error()
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE task_archives SET state=$2,phase='failed',error=$3 WHERE id=$1`, id, failed, message)
	return err
}

func queryArchiveRows(ctx context.Context, q rowsQuerier, inner string, args ...any) (raw json.RawMessage, count int64, err error) {
	assert.That(q != nil, "rows querier must not be nil")
	rows, err := q.QueryContext(ctx, `SELECT row_to_json(row_data)::text FROM (`+inner+`) row_data`, args...)
	if err != nil {
		return nil, 0, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return encodeArchiveRows(rows)
}

type archiveRowCursor interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}

func encodeArchiveRows(rows archiveRowCursor) (encoded json.RawMessage, count int64, err error) {
	assert.That(rows != nil, "rows must not be nil")
	var output bytes.Buffer
	output.WriteByte('[')
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, 0, err
		}
		if count > 0 {
			output.WriteByte(',')
		}
		output.Write(raw)
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	output.WriteByte(']')
	return json.RawMessage(output.Bytes()), count, nil
}

func writeArchiveRows(rows archiveRowCursor, writer io.Writer) (int64, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(writer != nil, "writer must not be nil")
	var count int64
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return 0, err
		}
		written, err := writer.Write(raw)
		if err != nil {
			return 0, err
		}
		if written != len(raw) {
			return 0, io.ErrShortWrite
		}
		nlWritten, err := io.WriteString(writer, "\n")
		if err != nil {
			return 0, err
		}
		if nlWritten != 1 {
			return 0, io.ErrShortWrite
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return count, nil
}

func streamArchiveRows(ctx context.Context, q rowsQuerier, writer io.Writer, inner string, args ...any) (count int64, err error) {
	assert.That(q != nil, "q must not be nil")
	assert.That(writer != nil, "writer must not be nil")
	rows, err := q.QueryContext(ctx, `SELECT row_to_json(row_data)::text FROM (`+inner+`) row_data`, args...)
	if err != nil {
		return 0, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return writeArchiveRows(rows, writer)
}

func rawRowCount(raw json.RawMessage) int64 {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil {
		return 0
	}
	return int64(len(rows))
}

func archiveAssetIDsQuery() string {
	return `SELECT id FROM assets WHERE $1=ANY(task_ids)
UNION SELECT link.asset_id FROM task_asset_links link WHERE link.task_id=$1
UNION SELECT anchor.asset_id FROM exploration_anchors anchor
      JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=$2
UNION SELECT value::bigint FROM findings finding
      CROSS JOIN LATERAL jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(finding.asset_ids)='array' THEN finding.asset_ids ELSE '[]'::jsonb END
      ) value WHERE finding.task_id=$1 AND value ~ '^[0-9]+$'
UNION SELECT value::bigint FROM task_intelligence intelligence
      CROSS JOIN LATERAL jsonb_array_elements_text(intelligence.asset_ids) value
      WHERE intelligence.task_id=$1 AND value ~ '^[0-9]+$'`
}

// SnapshotTaskArchive reads one repeatable PostgreSQL snapshot for a task archive.
func (d *DB) SnapshotTaskArchive(taskID int64) (*TaskArchiveSnapshot, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.snapshotTaskArchive(taskID, nil)
}

// SnapshotTaskArchiveWithLLMRecords snapshots a task and streams LLM records to llmRecords.
func (d *DB) SnapshotTaskArchiveWithLLMRecords(taskID int64, llmRecords io.Writer) (*TaskArchiveSnapshot, error) {
	assert.That(d != nil, "DB must not be nil")
	if llmRecords == nil {
		return nil, errors.New("nil LLM record archive writer")
	}
	return d.snapshotTaskArchive(taskID, llmRecords)
}

type archiveTableQuery struct {
	name  string
	query string
	args  []any
}

func archiveTableQueries(taskID, expID int64) []archiveTableQuery {
	taskIDText := strconv.FormatInt(taskID, 10)
	return []archiveTableQuery{
		{"tasks", `SELECT * FROM tasks WHERE id=$1`, []any{taskID}},
		{"explorations", `SELECT * FROM explorations WHERE id=$1`, []any{expID}},
		{"exploration_nodes", `SELECT * FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id`, []any{expID}},
		{"exploration_edges", `SELECT * FROM exploration_edges WHERE exploration_id=$1 ORDER BY src_id,dst_id`, []any{expID}},
		{"exploration_anchors", `SELECT anchor.* FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=$1 ORDER BY node_id,asset_id`, []any{expID}},
		{"task_constraints", `SELECT * FROM task_constraints WHERE exploration_id=$1 ORDER BY id`, []any{expID}},
		{"activity", `SELECT * FROM activity WHERE exploration_id=$1 ORDER BY id`, []any{expID}},
		{"task_relations", `SELECT * FROM task_relations WHERE task_id=$1 ORDER BY created_at,source_task_id`, []any{taskID}},
		{"task_asset_links", `SELECT * FROM task_asset_links WHERE task_id=$1 ORDER BY asset_id`, []any{taskID}},
		{"task_llm_profiles", `SELECT * FROM task_llm_profiles WHERE task_id=$1 ORDER BY position`, []any{taskID}},
		{"task_scope", `SELECT * FROM task_scope WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"findings", `SELECT * FROM findings WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"task_intelligence", `SELECT * FROM task_intelligence WHERE task_id=$1 ORDER BY id`, []any{taskID}},
		{"finding_traffic_bindings", `SELECT b.* FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE f.task_id=$1 ORDER BY b.finding_id,b.position,b.id`, []any{taskID}},
		{"traffic_evidence_snapshots", `SELECT s.* FROM traffic_evidence_snapshots s WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE b.snapshot_id=s.id AND f.task_id=$1) ORDER BY s.id`, []any{taskID}},
		{"llm_records", `SELECT * FROM llm_records WHERE COALESCE(task_id,'')=$1 ORDER BY id`, []any{taskIDText}},
		{"llm_usage", `SELECT * FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2 ORDER BY id`, []any{taskIDText, expID}},
		{"skill_usage", `SELECT * FROM skill_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id`, []any{taskID, expID}},
		{"tool_usage", `SELECT * FROM tool_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id`, []any{taskID, expID}},
		{"intercept_pending", `SELECT * FROM intercept_pending WHERE COALESCE(task_id,'')=$1 ORDER BY id`, []any{taskIDText}},
		{"side_question_sessions", `SELECT * FROM side_question_sessions WHERE task_id=$1 ORDER BY session_key`, []any{taskID}},
		{"side_question_requests", `SELECT r.* FROM side_question_requests r JOIN side_question_sessions s ON s.session_key=r.session_key WHERE s.task_id=$1 ORDER BY r.ordinal`, []any{taskID}},
		{"assets", `SELECT asset.* FROM assets asset WHERE asset.id IN (` + archiveAssetIDsQuery() + `) ORDER BY asset.id`, []any{taskID, expID}},
	}
}

func (d *DB) snapshotTaskArchive(taskID int64, llmRecords io.Writer) (*TaskArchiveSnapshot, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(d.reqCtx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if migErr := coordinateWithSchemaMigration(d.reqCtx, tx); migErr != nil {
		return nil, migErr
	}
	var expID int64
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&expID); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return nil, ErrTaskArchiveNotFound
		}
		return nil, scanErr
	}
	tables, counts, streamedTables, err := snapshotArchiveTablesTx(d.reqCtx, tx, taskID, expID, llmRecords)
	if err != nil {
		return nil, err
	}
	exclusiveAssetIDs, hosts, exclusiveHosts, err := archiveAssetMetadata(d.reqCtx, tx, taskID, expID, tables["assets"])
	if err != nil {
		return nil, err
	}
	sources, err := loadTaskSourcesTx(d.reqCtx, tx, taskID)
	if err != nil {
		return nil, err
	}
	stats, err := taskArchiveAggregates(d.reqCtx, tx, taskID, expID)
	if err != nil {
		return nil, err
	}
	snapshot := &TaskArchiveSnapshot{
		FormatVersion: TaskArchiveFormatVersion, CreatedAt: time.Now().UTC(), TaskID: taskID,
		ExplorationID: expID, SourceTaskIDs: sources, Hosts: hosts, ExclusiveHosts: exclusiveHosts,
		ExclusiveAssetIDs: exclusiveAssetIDs, Tables: tables, StreamedTables: streamedTables,
		DataCounts: counts, AggregateStats: stats,
	}
	return snapshot, tx.Commit()
}

func snapshotArchiveTablesTx(ctx context.Context, tx *sql.Tx, taskID, expID int64, llmRecords io.Writer) (
	tables map[string]json.RawMessage,
	counts map[string]int64,
	streamedTables map[string]string,
	err error,
) {
	assert.That(tx != nil, "transaction must not be nil")
	queries := archiveTableQueries(taskID, expID)
	tables = make(map[string]json.RawMessage, len(queries))
	counts = make(map[string]int64, len(queries))
	streamedTables = map[string]string{}
	for _, query := range queries {
		if query.name == "llm_records" && llmRecords != nil {
			count, streamErr := streamArchiveRows(ctx, tx, llmRecords, query.query, query.args...)
			if streamErr != nil {
				return nil, nil, nil, fmt.Errorf("snapshot %s: %w", query.name, streamErr)
			}
			tables[query.name] = json.RawMessage("[]")
			counts[query.name] = count
			streamedTables[query.name] = TaskArchiveLLMRecordsPath
			continue
		}
		raw, count, queryErr := queryArchiveRows(ctx, tx, query.query, query.args...)
		if queryErr != nil {
			return nil, nil, nil, fmt.Errorf("snapshot %s: %w", query.name, queryErr)
		}
		tables[query.name] = raw
		counts[query.name] = count
	}
	return tables, counts, streamedTables, nil
}

func archiveAssetMetadata(ctx context.Context, tx *sql.Tx, taskID, expID int64, assetRows json.RawMessage) (exclusiveIDs []int64, hosts, exclusiveHosts []string, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	var rows []map[string]any
	if unmarshalErr := json.Unmarshal(assetRows, &rows); unmarshalErr != nil {
		return nil, nil, nil, unmarshalErr
	}
	hosts = collectArchiveAssetHosts(rows)
	exclusiveHosts, err = hostsForTaskDeletion(ctx, tx, taskID, expID)
	if err != nil {
		return nil, nil, nil, err
	}
	rowsID, err := queryTx(ctx, tx, `WITH candidate AS (`+archiveAssetIDsQuery()+`)
SELECT asset.id FROM assets asset JOIN candidate ON candidate.id=asset.id
WHERE asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
 SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
 JOIN tasks task ON task.exploration_id=node.exploration_id
 WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
) ORDER BY asset.id`, taskID, expID)
	if err != nil {
		return nil, nil, nil, err
	}
	exclusiveIDs, err = scanInt64Column(rowsID)
	if err != nil {
		return nil, nil, nil, err
	}
	return exclusiveIDs, hosts, exclusiveHosts, nil
}

func collectArchiveAssetHosts(rows []map[string]any) []string {
	allHosts := map[string]struct{}{}
	for _, row := range rows {
		for _, key := range []string{"domain", "ip"} {
			if value, ok := row[key].(string); ok && strings.TrimSpace(value) != "" {
				allHosts[strings.ToLower(strings.TrimSpace(value))] = struct{}{}
			}
		}
		if rawURL, ok := row["url"].(string); ok && rawURL != "" {
			if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
				allHosts[strings.ToLower(parsed.Hostname())] = struct{}{}
			}
		}
	}
	hosts := make([]string, 0, len(allHosts))
	for host := range allHosts {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return hosts
}

func taskArchiveAggregates(ctx context.Context, tx *sql.Tx, taskID, expID int64) (map[string]any, error) {
	assert.That(tx != nil, "transaction must not be nil")
	stats := map[string]any{}
	var calls, input, output, cacheRead, cacheWrite int64
	if err := queryRowTx(ctx, tx, `SELECT count(*),COALESCE(sum(input_tokens),0),COALESCE(sum(output_tokens),0),
COALESCE(sum(cache_read),0),COALESCE(sum(cache_write),0)
FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2`, strconv.FormatInt(taskID, 10), expID).
		Scan(&calls, &input, &output, &cacheRead, &cacheWrite); err != nil {
		return nil, err
	}
	stats["tokens"] = map[string]int64{"calls": calls, "input_tokens": input, "output_tokens": output, "cache_read_tokens": cacheRead, "cache_write_tokens": cacheWrite}
	for _, item := range archiveAggregateQueries(taskID, expID) {
		var raw []byte
		if err := queryRowTx(ctx, tx, item.query, item.args...).Scan(&raw); err != nil {
			return nil, err
		}
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, err
		}
		stats[item.name] = value
	}
	return stats, nil
}

func archiveAggregateQueries(taskID, expID int64) []archiveTableQuery {
	taskIDText := strconv.FormatInt(taskID, 10)
	return []archiveTableQuery{
		{"token_profiles", `SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT COALESCE(profile_name,'') profile_name,count(*) calls,1 tasks,
       COALESCE(sum(input_tokens),0) input_tokens,COALESCE(sum(output_tokens),0) output_tokens,
       COALESCE(sum(cache_read),0) cache_read_tokens,COALESCE(sum(cache_write),0) cache_write_tokens
FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2
GROUP BY profile_name ORDER BY sum(input_tokens)+sum(output_tokens) DESC) x`, []any{taskIDText, expID}},
		{"token_daily", `SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT COALESCE(profile_name,'') profile_name,to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD') date,
       COALESCE(sum(input_tokens),0) input_tokens,COALESCE(sum(output_tokens),0) output_tokens,
       COALESCE(sum(cache_read),0) cache_read_tokens
FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2
GROUP BY profile_name,date ORDER BY date) x`, []any{taskIDText, expID}},
		{"skills", `SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT skill name,count(*) n FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND found GROUP BY skill) x`, []any{taskID, expID}},
		{"skill_stats", `SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT skill,count(*) calls,1 tasks,
       COALESCE(array_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),ARRAY[]::text[]) agents,
       max(ts) last_used
FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND found GROUP BY skill) x`, []any{taskID, expID}},
		{"missing_skill_stats", `SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT skill,count(*) calls,0 tasks,
       COALESCE(array_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),ARRAY[]::text[]) agents,
       max(ts) last_used
FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND NOT found GROUP BY skill) x`, []any{taskID, expID}},
		{"tools", `SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT tool_key name,count(*) n FROM tool_usage WHERE task_id=$1 OR exploration_id=$2 GROUP BY tool_key) x`, []any{taskID, expID}},
		{"findings", `SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT COALESCE(NULLIF(severity,''),'unknown') name,count(*) n FROM findings WHERE task_id=$1 GROUP BY severity) x`, []any{taskID}},
		{"finding_stats", `SELECT jsonb_build_object(
 'total',count(*),'pending',count(*) FILTER (WHERE status='pending'),
 'critical',count(*) FILTER (WHERE severity='critical'),'high',count(*) FILTER (WHERE severity='high'),
 'medium',count(*) FILTER (WHERE severity='medium'),'low',count(*) FILTER (WHERE severity='low'),
 'vulnclasses',COALESCE(jsonb_agg(DISTINCT vulnclass) FILTER (WHERE vulnclass<>''),'[]'::jsonb))
FROM findings WHERE task_id=$1`, []any{taskID}},
	}
}

func jsonInt64(value any) (int64, bool) {
	switch value := value.(type) {
	case float64:
		return int64(value), value == float64(int64(value))
	case json.Number:
		id, err := value.Int64()
		return id, err == nil
	case string:
		id, err := strconv.ParseInt(value, 10, 64)
		return id, err == nil
	default:
		return 0, false
	}
}
