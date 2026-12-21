package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/infrashift/lantern/internal/assert"
)

// ErrFindingCaseReviewBusy reports that a task already has a queued or active review.
const ErrFindingCaseReviewBusy = sentinelError("this task already has a queued or running finding review; wait for it to finish or stop it, then retry")

// FindingCaseReviewReservation holds one reserved finding review conversation and IDs.
type FindingCaseReviewReservation struct {
	TaskID         int64
	ConversationID int64
	FindingIDs     []int64
}

func sortedBatchTaskIDs(batches map[int64][]int64) []int64 {
	tasks := make([]int64, 0, len(batches))
	for task := range batches {
		tasks = append(tasks, task)
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i] < tasks[j] })
	assert.That(len(tasks) == len(batches), "sorted task IDs must match batch count")
	return tasks
}

// CreateFindingCaseReviews reserves all requested source tasks atomically for review.
func (d *DB) CreateFindingCaseReviews(ctx context.Context, batches map[int64][]int64) ([]FindingCaseReviewReservation, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tasks := sortedBatchTaskIDs(batches)
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	for _, task := range tasks {
		if lockErr := ensureTaskReviewIdleTx(ctx, tx, task); lockErr != nil {
			return nil, lockErr
		}
	}
	out := make([]FindingCaseReviewReservation, 0, len(tasks))
	for _, task := range tasks {
		res, reserveErr := reserveTaskFindingReviewTx(ctx, tx, task, batches[task])
		if reserveErr != nil {
			return nil, reserveErr
		}
		out = append(out, res)
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func ensureTaskReviewIdleTx(ctx context.Context, tx *sql.Tx, task int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if err := lockCaseTask(ctx, tx, task); err != nil {
		return err
	}
	var busy bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM finding_case_review_runs WHERE task_id=$1 AND state IN ('queued','running'))`, task).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return fmt.Errorf("%w (Task #%d)", ErrFindingCaseReviewBusy, task)
	}
	return nil
}

func reserveTaskFindingReviewTx(ctx context.Context, tx *sql.Tx, task int64, rawIDs []int64) (FindingCaseReviewReservation, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	ids := make([]int64, 0, len(rawIDs))
	seen := map[int64]bool{}
	for _, id := range rawIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		var source int64
		if err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, id).Scan(&source); err != nil {
			return FindingCaseReviewReservation{}, err
		}
		if source != task {
			return FindingCaseReviewReservation{}, errors.New("the selected findings do not belong to the source task")
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return FindingCaseReviewReservation{}, errors.New("select at least one original report")
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	return insertFindingReviewRunTx(ctx, tx, task, fmt.Sprintf("Finding review · task#%d", task), ids)
}

func insertFindingReviewRunTx(ctx context.Context, tx *sql.Tx, task int64, title string, ids []int64) (FindingCaseReviewReservation, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(len(ids) > 0, "review run finding IDs must not be empty")
	raw, err := json.Marshal(ids)
	if err != nil {
		return FindingCaseReviewReservation{}, err
	}
	var conv int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title) VALUES('reporter',$1) RETURNING id`, title).Scan(&conv); err != nil {
		return FindingCaseReviewReservation{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO finding_case_review_runs(conversation_id,task_id,finding_ids) VALUES($1,$2,$3)`, conv, task, string(raw)); err != nil {
		return FindingCaseReviewReservation{}, err
	}
	assert.That(conv > 0, "review conversation ID must be positive")
	return FindingCaseReviewReservation{TaskID: task, ConversationID: conv, FindingIDs: ids}, nil
}

// ListFindingIDsByTask returns filtered finding IDs grouped by task ID.
func (d *DB) ListFindingIDsByTask(f FindingFilter, maxPerTask int) (out map[int64][]int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	scoped, err := d.applyAssetScope(f)
	if err != nil {
		return nil, err
	}
	where, args := scoped.where()
	if where == "" {
		where = " WHERE f.task_id IS NOT NULL AND t.id IS NOT NULL"
	} else {
		where += " AND f.task_id IS NOT NULL AND t.id IS NOT NULL"
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT f.task_id, f.id FROM findings f LEFT JOIN tasks t ON f.task_id = t.id`+where+` ORDER BY f.task_id ASC, f.created_at DESC, f.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[int64][]int64{}
	for rows.Next() {
		var taskID, findingID int64
		if scanErr := rows.Scan(&taskID, &findingID); scanErr != nil {
			return nil, scanErr
		}
		if maxPerTask > 0 && len(out[taskID]) >= maxPerTask {
			continue
		}
		out[taskID] = append(out[taskID], findingID)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// CreateAutoFindingCaseReviews reserves idle tasks for automatic finding review runs.
func (d *DB) CreateAutoFindingCaseReviews(ctx context.Context, batches map[int64][]int64) ([]FindingCaseReviewReservation, int, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tasks := sortedBatchTaskIDs(batches)
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return nil, 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	idleTasks, skippedBusy, err := collectIdleReviewTasksTx(ctx, tx, tasks)
	if err != nil {
		return nil, skippedBusy, err
	}
	if len(idleTasks) == 0 {
		if skippedBusy > 0 {
			return nil, skippedBusy, ErrFindingCaseReviewBusy
		}
		return []FindingCaseReviewReservation{}, 0, tx.Commit()
	}
	out, err := reserveAutoReviewTasksTx(ctx, tx, idleTasks, batches)
	if err != nil {
		return nil, skippedBusy, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, skippedBusy, commitErr
	}
	return out, skippedBusy, nil
}

func collectIdleReviewTasksTx(ctx context.Context, tx *sql.Tx, tasks []int64) (idle []int64, skippedBusy int, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	idle = make([]int64, 0, len(tasks))
	for _, task := range tasks {
		if lockErr := lockCaseTask(ctx, tx, task); lockErr != nil {
			return nil, skippedBusy, lockErr
		}
		var busy bool
		if scanErr := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM finding_case_review_runs WHERE task_id=$1 AND state IN ('queued','running'))`, task).Scan(&busy); scanErr != nil {
			return nil, skippedBusy, scanErr
		}
		if busy {
			skippedBusy++
			continue
		}
		idle = append(idle, task)
	}
	assert.That(len(idle)+skippedBusy == len(tasks), "idle plus busy tasks must equal total tasks")
	return idle, skippedBusy, nil
}

func reserveAutoReviewTasksTx(ctx context.Context, tx *sql.Tx, idleTasks []int64, batches map[int64][]int64) ([]FindingCaseReviewReservation, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	out := make([]FindingCaseReviewReservation, 0, len(idleTasks))
	for _, task := range idleTasks {
		ids, err := filterTaskOwnedFindingsTx(ctx, tx, task, batches[task])
		if err != nil {
			return nil, err
		}
		if len(ids) < 2 {
			continue
		}
		res, err := insertFindingReviewRunTx(ctx, tx, task, fmt.Sprintf("AI finding merge · task#%d", task), ids)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func filterTaskOwnedFindingsTx(ctx context.Context, tx *sql.Tx, task int64, rawIDs []int64) ([]int64, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	ids := make([]int64, 0, len(rawIDs))
	seen := map[int64]bool{}
	for _, id := range rawIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		var source sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, id).Scan(&source); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, err
		}
		if !source.Valid || source.Int64 != task {
			continue
		}
		ids = append(ids, id)
	}
	assert.That(len(ids) <= len(rawIDs), "filtered finding IDs cannot exceed input count")
	return ids, nil
}
