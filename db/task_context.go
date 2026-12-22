package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

// IntentBlockedLLMQuota marks intents paused because the task LLM chain hit quota.
const IntentBlockedLLMQuota = "llm_quota_exhausted"

// TaskLLMProfile is one ordered entry in a task LLM failover chain.
type TaskLLMProfile struct {
	ProfileID   int64      `json:"profile_id"`
	Position    int        `json:"position"`
	Status      string     `json:"status"`
	LastError   string     `json:"last_error,omitempty"`
	ExhaustedAt *time.Time `json:"exhausted_at,omitempty"`
}

// TaskSource identifies one directly linked source task and its exploration.
type TaskSource struct {
	TaskID        int64
	ExplorationID int64
	Description   string
	Goal          string
	Status        string
}

// TaskLLMTransition reports the outcome after one LLM profile hits quota.
type TaskLLMTransition struct {
	PreviousProfileID int64
	NextProfileID     *int64
	ChainExhausted    bool
	Advanced          bool
	Stale             bool
}

func (d *DB) hydrateTaskContext(t *Task) error {
	assert.That(d != nil, "DB must not be nil")
	if t == nil {
		return nil
	}
	legacyProfileID, activeProfileID, revision, chain, err := d.taskLLMContext(t.ID)
	if err != nil {
		return err
	}
	sources, err := d.TaskSourceIDs(t.ID)
	if err != nil {
		return err
	}
	t.SourceTaskIDs = sources
	companies, err := d.TaskCompanyIDs(t.ID)
	if err != nil {
		return err
	}
	t.CompanyIDs = companies
	applyTaskLLMContext(t, legacyProfileID, activeProfileID, revision, chain)
	return nil
}

func applyTaskLLMContext(
	t *Task,
	legacyProfileID, activeProfileID *int64,
	revision int64,
	chain []TaskLLMProfile,
) {
	assert.That(t != nil, "task must not be nil")
	t.LLMProfileID = legacyProfileID
	t.ActiveLLMProfileID = activeProfileID
	t.LLMChainRevision = revision
	t.LLMProfileIDs = make([]int64, 0, len(chain))
	t.LLMFailoverState = "default"
	t.LLMFailoverReason = ""
	var latest *TaskLLMProfile
	activeReady := false
	for i := range chain {
		entry := chain[i]
		t.LLMProfileIDs = append(t.LLMProfileIDs, entry.ProfileID)
		if t.ActiveLLMProfileID != nil && entry.ProfileID == *t.ActiveLLMProfileID && entry.Status == "ready" {
			activeReady = true
		}
		if entry.ExhaustedAt != nil && (latest == nil || entry.ExhaustedAt.After(*latest.ExhaustedAt)) {
			entryCopy := entry
			latest = &entryCopy
		}
	}
	if len(chain) > 0 {
		if activeReady {
			t.LLMFailoverState = "ready"
		} else {
			t.LLMFailoverState = "chain_exhausted"
		}
	}
	if latest != nil {
		t.LLMFailoverReason = latest.LastError
	}
}

type taskBatchContext struct {
	legacyProfileID *int64
	activeProfileID *int64
	revision        int64
	chain           []TaskLLMProfile
	sourceIDs       []int64
	companyIDs      []int64
}

func (d *DB) hydrateTasksContext(tasks []*Task) error {
	assert.That(d != nil, "DB must not be nil")
	if len(tasks) == 0 {
		return nil
	}
	assert.That(len(tasks) > 0, "tasks must not be empty")
	ids := make([]int64, 0, len(tasks))
	contexts := make(map[int64]*taskBatchContext, len(tasks))
	byID := make(map[int64]*Task, len(tasks))
	for _, task := range tasks {
		if task == nil {
			continue
		}
		ids = append(ids, task.ID)
		contexts[task.ID] = &taskBatchContext{}
		byID[task.ID] = task
	}
	if len(ids) == 0 {
		return nil
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	if err := d.loadBatchTaskLLMContexts(ids, contexts); err != nil {
		return err
	}
	if err := d.loadBatchTaskSourceIDs(ids, contexts); err != nil {
		return err
	}
	if err := d.loadBatchTaskCompanyIDs(ids, contexts); err != nil {
		return err
	}
	for id, ctxData := range contexts {
		task := byID[id]
		task.SourceTaskIDs = ctxData.sourceIDs
		task.CompanyIDs = ctxData.companyIDs
		applyTaskLLMContext(task, ctxData.legacyProfileID, ctxData.activeProfileID, ctxData.revision, ctxData.chain)
	}
	return nil
}

func (d *DB) loadBatchTaskLLMContexts(ids []int64, contexts map[int64]*taskBatchContext) (err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(contexts != nil, "contexts must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT t.id, t.llm_profile_id, t.active_llm_profile_id, t.llm_chain_revision,
       p.profile_id, p.position, p.status, COALESCE(p.last_error,''), p.exhausted_at
FROM tasks t
LEFT JOIN task_llm_profiles p ON p.task_id=t.id
WHERE t.id=ANY($1::bigint[])
ORDER BY t.id, p.position NULLS LAST`, ids)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var taskID, revision int64
		var legacy, active, profileID, position sql.NullInt64
		var status, lastError sql.NullString
		var exhaustedAt sql.NullTime
		if scanErr := rows.Scan(
			&taskID, &legacy, &active, &revision,
			&profileID, &position, &status, &lastError, &exhaustedAt,
		); scanErr != nil {
			return scanErr
		}
		ctxData := contexts[taskID]
		if ctxData == nil {
			continue
		}
		ctxData.revision = revision
		if legacy.Valid {
			id := legacy.Int64
			ctxData.legacyProfileID = &id
		}
		if active.Valid {
			id := active.Int64
			ctxData.activeProfileID = &id
		}
		if profileID.Valid {
			ctxData.chain = append(ctxData.chain, buildTaskLLMProfile(profileID.Int64, int(position.Int64), status.String, lastError.String, exhaustedAt))
		}
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return rows.Err()
}

func buildTaskLLMProfile(profileID int64, position int, status, lastError string, exhaustedAt sql.NullTime) TaskLLMProfile {
	entry := TaskLLMProfile{
		ProfileID: profileID,
		Position:  position,
		Status:    status,
		LastError: lastError,
	}
	if exhaustedAt.Valid {
		ts := exhaustedAt.Time
		entry.ExhaustedAt = &ts
	}
	return entry
}

func (d *DB) loadBatchTaskSourceIDs(ids []int64, contexts map[int64]*taskBatchContext) (err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(contexts != nil, "contexts must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT task_id, source_task_id
FROM task_relations
WHERE task_id=ANY($1::bigint[])
ORDER BY task_id, created_at, source_task_id`, ids)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var taskID, sourceID int64
		if scanErr := rows.Scan(&taskID, &sourceID); scanErr != nil {
			return scanErr
		}
		if ctxData := contexts[taskID]; ctxData != nil {
			ctxData.sourceIDs = append(ctxData.sourceIDs, sourceID)
		}
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return rows.Err()
}

func (d *DB) loadBatchTaskCompanyIDs(ids []int64, contexts map[int64]*taskBatchContext) (err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(contexts != nil, "contexts must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT task_id, company_id
FROM task_scope
WHERE task_id=ANY($1::bigint[]) AND kind='company' AND company_id IS NOT NULL
ORDER BY task_id, id`, ids)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var taskID, companyID int64
		if scanErr := rows.Scan(&taskID, &companyID); scanErr != nil {
			return scanErr
		}
		if ctxData := contexts[taskID]; ctxData != nil {
			ctxData.companyIDs = append(ctxData.companyIDs, companyID)
		}
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return rows.Err()
}

func (d *DB) taskLLMContext(taskID int64) (legacyProfileID, activeProfileID *int64, revision int64, chain []TaskLLMProfile, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT t.llm_profile_id, t.active_llm_profile_id, t.llm_chain_revision,
       p.profile_id, p.position, p.status, COALESCE(p.last_error,''), p.exhausted_at
FROM tasks t
LEFT JOIN task_llm_profiles p ON p.task_id=t.id
WHERE t.id=$1
ORDER BY p.position NULLS LAST`, taskID)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	found := false
	for rows.Next() {
		var legacy, active, profileID, position sql.NullInt64
		var rowRevision int64
		var status, lastError sql.NullString
		var exhaustedAt sql.NullTime
		if scanErr := rows.Scan(&legacy, &active, &rowRevision, &profileID, &position, &status, &lastError, &exhaustedAt); scanErr != nil {
			return nil, nil, 0, nil, scanErr
		}
		if !found {
			found = true
			revision = rowRevision
			if legacy.Valid {
				id := legacy.Int64
				legacyProfileID = &id
			}
			if active.Valid {
				id := active.Int64
				activeProfileID = &id
			}
		}
		if profileID.Valid {
			chain = append(chain, buildTaskLLMProfile(profileID.Int64, int(position.Int64), status.String, lastError.String, exhaustedAt))
		}
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, nil, 0, nil, rowErr
	}
	if !found {
		return nil, nil, 0, nil, sql.ErrNoRows
	}
	return legacyProfileID, activeProfileID, revision, chain, nil
}

// TaskSourceIDs returns direct source task IDs for a task.
func (d *DB) TaskSourceIDs(taskID int64) ([]int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at, source_task_id`, taskID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return scanInt64Column(rows)
}

// TaskCompanyIDs returns company IDs linked to a task scope.
func (d *DB) TaskCompanyIDs(taskID int64) ([]int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT company_id FROM task_scope
WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL
ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	return scanInt64Column(rows)
}

// TaskSources returns live source task summaries for a task.
func (d *DB) TaskSources(taskID int64) (out []TaskSource, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT t.id, t.exploration_id, t.description, t.goal, t.status
FROM task_relations r
JOIN tasks t ON t.id=r.source_task_id AND t.deleted_at IS NULL
WHERE r.task_id=$1
ORDER BY r.created_at, r.source_task_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var source TaskSource
		if scanErr := rows.Scan(&source.TaskID, &source.ExplorationID, &source.Description, &source.Goal, &source.Status); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, source)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// TaskLLMProfiles returns the ordered LLM failover chain for a task.
func (d *DB) TaskLLMProfiles(taskID int64) (out []TaskLLMProfile, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT profile_id, position, status, COALESCE(last_error,''), exhausted_at
FROM task_llm_profiles WHERE task_id=$1 ORDER BY position`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var entry TaskLLMProfile
		if scanErr := rows.Scan(&entry.ProfileID, &entry.Position, &entry.Status, &entry.LastError, &entry.ExhaustedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, entry)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// ReplaceTaskLLMProfiles atomically replaces and resets a task LLM failover chain.
func (d *DB) ReplaceTaskLLMProfiles(taskID int64, profileIDs []int64, activeProfileID int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var lockedID int64
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&lockedID); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return fmt.Errorf("task %d not found", taskID)
		}
		return scanErr
	}
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM task_llm_profiles WHERE task_id=$1`, taskID); delErr != nil {
		return delErr
	}
	if insErr := insertTaskLLMProfiles(d.reqCtx, tx, taskID, profileIDs); insErr != nil {
		return insErr
	}
	active, err := resolveActiveChainProfile(profileIDs, activeProfileID)
	if err != nil {
		return err
	}
	if _, updErr := execTx(d.reqCtx, tx, `UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, taskID, active); updErr != nil {
		return updErr
	}
	return tx.Commit()
}

func resolveActiveChainProfile(profileIDs []int64, activeProfileID int64) (any, error) {
	if len(profileIDs) == 0 {
		return nil, nil
	}
	assert.That(len(profileIDs) > 0, "profileIDs must not be empty")
	if activeProfileID == 0 {
		return profileIDs[0], nil
	}
	for _, id := range profileIDs {
		if id == activeProfileID {
			return activeProfileID, nil
		}
	}
	return nil, fmt.Errorf("active LLM profile %d is not in the task chain", activeProfileID)
}

// MarkTaskLLMProfileQuotaExhausted marks one profile exhausted and advances the chain cursor.
func (d *DB) MarkTaskLLMProfileQuotaExhausted(taskID, profileID int64, reason string) (TaskLLMTransition, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.markTaskLLMProfileQuotaExhausted(taskID, profileID, 0, false, reason)
}

// MarkTaskLLMProfileQuotaExhaustedAtRevision applies a quota failure when the chain version matches.
func (d *DB) MarkTaskLLMProfileQuotaExhaustedAtRevision(taskID, profileID, revision int64, reason string) (TaskLLMTransition, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.markTaskLLMProfileQuotaExhausted(taskID, profileID, revision, true, reason)
}

func (d *DB) markTaskLLMProfileQuotaExhausted(taskID, profileID, revision int64, checkRevision bool, reason string) (TaskLLMTransition, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var out TaskLLMTransition
	tx, err := d.beginBG()
	if err != nil {
		return out, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var active sql.NullInt64
	var currentRevision int64
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT active_llm_profile_id, llm_chain_revision FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&active, &currentRevision); scanErr != nil {
		return out, scanErr
	}
	out.PreviousProfileID = profileID
	if checkRevision && revision != currentRevision {
		out.Stale = true
		return out, tx.Commit()
	}
	var position int
	var entryStatus string
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT position, status FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`, taskID, profileID).Scan(&position, &entryStatus); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return out, tx.Commit()
		}
		return out, scanErr
	}
	if !active.Valid {
		out.ChainExhausted = true
		return out, tx.Commit()
	}
	if updErr := markChainEntryExhaustedTx(d.reqCtx, tx, taskID, profileID, entryStatus, reason); updErr != nil {
		return out, updErr
	}
	if active.Int64 != profileID {
		next := active.Int64
		out.NextProfileID = &next
		return out, tx.Commit()
	}
	if advErr := advanceTaskLLMChainCursorTx(d.reqCtx, tx, taskID, position, &out); advErr != nil {
		return out, advErr
	}
	return out, tx.Commit()
}

func markChainEntryExhaustedTx(ctx context.Context, tx *sql.Tx, taskID, profileID int64, entryStatus, reason string) error {
	assert.That(tx != nil, "transaction must not be nil")
	if entryStatus == "quota_exhausted" {
		return nil
	}
	cleanReason := truncateUTF8(strings.TrimSpace(reason), 1000)
	_, err := execTx(ctx, tx, `UPDATE task_llm_profiles
SET status='quota_exhausted', last_error=$3, exhausted_at=now()
WHERE task_id=$1 AND profile_id=$2`, taskID, profileID, cleanReason)
	return err
}

func advanceTaskLLMChainCursorTx(ctx context.Context, tx *sql.Tx, taskID int64, position int, out *TaskLLMTransition) error {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(out != nil, "out must not be nil")
	var next int64
	err := queryRowTx(ctx, tx, `SELECT profile_id FROM task_llm_profiles
WHERE task_id=$1 AND position>$2 AND status='ready'
ORDER BY position LIMIT 1`, taskID, position).Scan(&next)
	if err == nil {
		out.Advanced = true
		out.NextProfileID = &next
		_, updErr := execTx(ctx, tx, `UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, taskID, next)
		return updErr
	}
	if errors.Is(err, sql.ErrNoRows) {
		out.Advanced = true
		out.ChainExhausted = true
		_, updErr := execTx(ctx, tx, `UPDATE tasks
SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, taskID)
		return updErr
	}
	return err
}

func truncateUTF8(value string, maxBytes int) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	if maxBytes <= 0 {
		return ""
	}
	if len(value) <= maxBytes {
		return value
	}
	end := maxBytes
	for end > 0 && !utf8.ValidString(value[:end]) {
		end--
	}
	assert.That(end <= maxBytes, "truncated UTF-8 length must stay within limit")
	return value[:end]
}

// SetIntentBlockedReason marks one intent blocked with the given reason.
func (s *ExplorationStore) SetIntentBlockedReason(id int64, reason string) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	_, err := s.db.execBG(`UPDATE exploration_nodes
SET state='blocked', blocked_reason=NULLIF($1,''), completed_at=now()
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, reason, id, s.expID)
	return err
}

// ReopenIntentsByBlockedReason reopens all blocked intents that match reason.
func (s *ExplorationStore) ReopenIntentsByBlockedReason(reason string) (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`UPDATE exploration_nodes
SET state='open', blocked_reason=NULL, completed_at=NULL
WHERE exploration_id=$1 AND kind='intent' AND state='blocked' AND blocked_reason=$2`, s.expID, reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
