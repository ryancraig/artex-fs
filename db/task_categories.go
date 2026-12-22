package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/infrashift/lantern/internal/assert"
)

// Task category name length and batch update limits.
const (
	MaxTaskCategoryNameRunes = 80
	MaxTaskCategoryBatchSize = 100
)

// Sentinel errors for task category operations.
const (
	ErrTaskCategoryInvalid      = sentinelError("invalid task category")
	ErrTaskCategoryNameConflict = sentinelError("task category name already exists")
	ErrTaskCategoryNotFound     = sentinelError("task category not found")
	ErrTaskCategoryTaskNotFound = sentinelError("task not found")
)

// TaskCategory is a reusable task category label and live task count.
type TaskCategory struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	NKey      string    `json:"-"`
	TaskCount int       `json:"task_count"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const taskCategoryCols = `category.id, category.name, category.nkey,
       count(task.id) FILTER (WHERE task.deleted_at IS NULL),
       category.created_at, category.updated_at`

func scanTaskCategory(row interface{ Scan(...any) error }) (TaskCategory, error) {
	assert.That(row != nil, "row scanner must not be nil")
	var category TaskCategory
	err := row.Scan(&category.ID, &category.Name, &category.NKey, &category.TaskCount, &category.CreatedAt, &category.UpdatedAt)
	return category, err
}

func normalizeTaskCategoryName(name string) (normName, normKey string, err error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return "", "", fmt.Errorf("%w: name is required", ErrTaskCategoryInvalid)
	}
	if utf8.RuneCountInString(name) > MaxTaskCategoryNameRunes {
		return "", "", fmt.Errorf("%w: name exceeds %d characters", ErrTaskCategoryInvalid, MaxTaskCategoryNameRunes)
	}
	assert.That(name != "", "normalized task category name must not be empty")
	return name, strings.ToLower(name), nil
}

func taskCategoryUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CreateTaskCategory inserts one new task category by normalized name.
func (d *DB) CreateTaskCategory(name string) (*TaskCategory, error) {
	assert.That(d != nil, "DB must not be nil")
	name, nkey, err := normalizeTaskCategoryName(name)
	if err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	category, err := scanTaskCategory(d.queryRowBG(`
WITH inserted AS (
    INSERT INTO task_categories(name, nkey)
    VALUES ($1,$2)
    ON CONFLICT (nkey) DO NOTHING
    RETURNING *
)
SELECT inserted.id, inserted.name, inserted.nkey, 0, inserted.created_at, inserted.updated_at
FROM inserted`, name, nkey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskCategoryNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &category, nil
}

// ListTaskCategories returns all task categories ordered by name.
func (d *DB) ListTaskCategories() (categories []*TaskCategory, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT ` + taskCategoryCols + `
FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
GROUP BY category.id
ORDER BY category.name, category.id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	categories = []*TaskCategory{}
	for rows.Next() {
		category, scanErr := scanTaskCategory(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		categories = append(categories, &category)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return categories, nil
}

// GetTaskCategory returns one task category by ID, or nil when absent.
func (d *DB) GetTaskCategory(id int64) (*TaskCategory, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	category, err := scanTaskCategory(d.queryRowBG(`
SELECT `+taskCategoryCols+`
FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
WHERE category.id=$1
GROUP BY category.id`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &category, nil
}

// RenameTaskCategory updates one task category name and returns the updated row.
func (d *DB) RenameTaskCategory(id int64, name string) (*TaskCategory, error) {
	assert.That(d != nil, "DB must not be nil")
	name, nkey, err := normalizeTaskCategoryName(name)
	if err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	category, err := scanTaskCategory(d.queryRowBG(`
WITH updated AS (
    UPDATE task_categories SET name=$2, nkey=$3 WHERE id=$1 RETURNING *
)
SELECT updated.id, updated.name, updated.nkey,
       (SELECT count(*) FROM tasks WHERE category_id=updated.id AND deleted_at IS NULL),
       updated.created_at, updated.updated_at
FROM updated`, id, name, nkey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskCategoryNotFound
	}
	if taskCategoryUniqueViolation(err) {
		return nil, ErrTaskCategoryNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &category, nil
}

// DeleteTaskCategory deletes a task category and clears affected task links.
func (d *DB) DeleteTaskCategory(id int64) (bool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	result, err := d.execBG(`DELETE FROM task_categories WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	assert.That(result != nil, "SQL result must not be nil")
	rows, err := result.RowsAffected()
	return rows > 0, err
}

// SetTaskCategory updates the category of one live task.
func (d *DB) SetTaskCategory(taskID int64, categoryID *int64) (*TaskCategory, error) {
	assert.That(d != nil, "DB must not be nil")
	if categoryID == nil {
		return nil, d.clearTaskCategory(taskID)
	}
	if *categoryID <= 0 {
		return nil, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	category, err := scanTaskCategory(d.queryRowBG(`
WITH selected AS (
    SELECT * FROM task_categories WHERE id=$2
), updated AS (
    UPDATE tasks SET category_id=$2
    WHERE id=$1 AND deleted_at IS NULL AND EXISTS (SELECT 1 FROM selected)
    RETURNING id
)
SELECT selected.id, selected.name, selected.nkey,
       (SELECT count(*) FROM tasks WHERE category_id=selected.id AND deleted_at IS NULL),
       selected.created_at, selected.updated_at
FROM selected, updated`, taskID, *categoryID))
	if errors.Is(err, sql.ErrNoRows) {
		var taskExists bool
		if checkErr := d.queryRowBG(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID).Scan(&taskExists); checkErr != nil {
			return nil, checkErr
		}
		if !taskExists {
			return nil, ErrTaskCategoryTaskNotFound
		}
		return nil, ErrTaskCategoryNotFound
	}
	if err != nil {
		return nil, err
	}
	return &category, nil
}

func (d *DB) clearTaskCategory(taskID int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	result, err := d.execBG(`UPDATE tasks SET category_id=NULL WHERE id=$1 AND deleted_at IS NULL`, taskID)
	if err != nil {
		return err
	}
	assert.That(result != nil, "SQL result must not be nil")
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrTaskCategoryTaskNotFound
	}
	return nil
}

// SetTasksCategory moves a batch of live tasks into one category atomically.
func (d *DB) SetTasksCategory(taskIDs []int64, categoryID *int64) ([]int64, *TaskCategory, error) {
	assert.That(d != nil, "DB must not be nil")
	if err := validateTaskCategoryBatch(taskIDs, categoryID); err != nil {
		return nil, nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return nil, nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if categoryID != nil {
		var exists bool
		if scanErr := queryRowTx(d.reqCtx, tx, `SELECT EXISTS(SELECT 1 FROM task_categories WHERE id=$1)`, *categoryID).Scan(&exists); scanErr != nil {
			return nil, nil, scanErr
		}
		if !exists {
			return nil, nil, ErrTaskCategoryNotFound
		}
	}
	rows, err := queryTx(d.reqCtx, tx, `
UPDATE tasks SET category_id=$2
WHERE id=ANY($1::bigint[]) AND deleted_at IS NULL
RETURNING id`, taskIDs, categoryID)
	if err != nil {
		return nil, nil, err
	}
	updated, err := scanInt64Column(rows)
	if err != nil {
		return nil, nil, err
	}
	var category *TaskCategory
	if categoryID != nil {
		fetched, fetchErr := scanTaskCategory(queryRowTx(d.reqCtx, tx, `
SELECT `+taskCategoryCols+`
FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
WHERE category.id=$1
GROUP BY category.id`, *categoryID))
		if fetchErr != nil {
			return nil, nil, fetchErr
		}
		category = &fetched
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, nil, commitErr
	}
	return updated, category, nil
}

func validateTaskCategoryBatch(taskIDs []int64, categoryID *int64) error {
	if len(taskIDs) == 0 {
		return fmt.Errorf("%w: task ids are required", ErrTaskCategoryInvalid)
	}
	assert.That(len(taskIDs) > 0, "taskIDs must not be empty")
	if len(taskIDs) > MaxTaskCategoryBatchSize {
		return fmt.Errorf("%w: at most %d tasks per request", ErrTaskCategoryInvalid, MaxTaskCategoryBatchSize)
	}
	for _, id := range taskIDs {
		if id <= 0 {
			return fmt.Errorf("%w: task id must be positive", ErrTaskCategoryInvalid)
		}
	}
	if categoryID != nil && *categoryID <= 0 {
		return fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
	}
	return nil
}
