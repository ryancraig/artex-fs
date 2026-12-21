package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/infrashift/lantern/internal/assert"
)

// Rune length limits for task template fields.
const (
	MaxTaskTemplateNameRunes = 120
	MaxTaskTemplateTextRunes = 16000
)

// Sentinel errors for task template operations.
const (
	ErrTaskTemplateInvalid      = sentinelError("invalid task template")
	ErrTaskTemplateNameConflict = sentinelError("task template name already exists")
	ErrTaskTemplateNotFound     = sentinelError("task template not found")
)

// TaskTemplate is a reusable task preset with default scope and rules.
type TaskTemplate struct {
	ID             int64                    `json:"id"`
	Name           string                   `json:"name"`
	NKey           string                   `json:"-"`
	Description    string                   `json:"description"`
	Goal           string                   `json:"goal"`
	Remark         string                   `json:"remark"`
	CategoryID     *int64                   `json:"category_id"`
	InterceptRules []TaskInterceptRuleInput `json:"intercept_rules"`
	WorkerCount    int                      `json:"worker_count"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
}

// TaskTemplateInput holds fields to create or replace a task template.
type TaskTemplateInput struct {
	Name           string
	Description    string
	Goal           string
	Remark         string
	CategoryID     *int64
	InterceptRules []TaskInterceptRuleInput
	WorkerCount    int
}

// TaskTemplatePatch holds optional fields for a partial template update.
type TaskTemplatePatch struct {
	Name              *string
	Description       *string
	Goal              *string
	Remark            *string
	CategoryID        *int64
	SetCategoryID     bool
	InterceptRules    []TaskInterceptRuleInput
	SetInterceptRules bool
	WorkerCount       *int
}

const taskTemplateCols = `id, name, nkey, description, goal, COALESCE(remark,''), category_id, intercept_rules, COALESCE(worker_count,0), created_at, updated_at`

func scanTaskTemplate(row interface{ Scan(...any) error }) (TaskTemplate, error) {
	assert.That(row != nil, "row scanner must not be nil")
	var t TaskTemplate
	var rulesRaw []byte
	if err := row.Scan(&t.ID, &t.Name, &t.NKey, &t.Description, &t.Goal, &t.Remark, &t.CategoryID, &rulesRaw, &t.WorkerCount, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return t, err
	}
	t.InterceptRules = []TaskInterceptRuleInput{}
	if len(rulesRaw) > 0 {
		if err := json.Unmarshal(rulesRaw, &t.InterceptRules); err != nil {
			return t, err
		}
		if t.InterceptRules == nil {
			t.InterceptRules = []TaskInterceptRuleInput{}
		}
	}
	return t, nil
}

func marshalTemplateRules(rules []TaskInterceptRuleInput) ([]byte, error) {
	if rules == nil {
		rules = []TaskInterceptRuleInput{}
	}
	return json.Marshal(rules)
}

func taskTemplateName(name string) string { return strings.Join(strings.Fields(name), " ") }

func taskTemplateNKey(name string) string { return strings.ToLower(taskTemplateName(name)) }

func normalizeTaskTemplateInput(in TaskTemplateInput) (TaskTemplateInput, string, error) {
	in.Name = taskTemplateName(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.Goal = strings.TrimSpace(in.Goal)
	switch {
	case in.Name == "":
		return in, "", fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Name) > MaxTaskTemplateNameRunes:
		return in, "", fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
	case in.Description == "":
		return in, "", fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Description) > MaxTaskTemplateTextRunes:
		return in, "", fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	case in.Goal == "":
		return in, "", fmt.Errorf("%w: goal is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Goal) > MaxTaskTemplateTextRunes:
		return in, "", fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	}
	in.Remark = strings.TrimSpace(in.Remark)
	if utf8.RuneCountInString(in.Remark) > MaxTaskRemarkRunes {
		return in, "", fmt.Errorf("%w: remark exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskRemarkRunes)
	}
	in.WorkerCount = normalizeWorkerCount(in.WorkerCount)
	if err := validateWorkerCount(in.WorkerCount); err != nil {
		return in, "", fmt.Errorf("%w: %w", ErrTaskTemplateInvalid, err)
	}
	return in, taskTemplateNKey(in.Name), nil
}

func normalizeTaskTemplatePatch(patch TaskTemplatePatch) (TaskTemplatePatch, *string, error) {
	if patch.Name == nil && patch.Description == nil && patch.Goal == nil && patch.Remark == nil && !patch.SetCategoryID && !patch.SetInterceptRules && patch.WorkerCount == nil {
		return patch, nil, fmt.Errorf("%w: no fields supplied", ErrTaskTemplateInvalid)
	}
	nkey, err := normalizeTemplatePatchText(&patch)
	if err != nil {
		return patch, nil, err
	}
	if patch.Remark != nil {
		remark := strings.TrimSpace(*patch.Remark)
		if utf8.RuneCountInString(remark) > MaxTaskRemarkRunes {
			return patch, nil, fmt.Errorf("%w: remark exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskRemarkRunes)
		}
		patch.Remark = &remark
	}
	if patch.WorkerCount != nil {
		n := normalizeWorkerCount(*patch.WorkerCount)
		if workerErr := validateWorkerCount(n); workerErr != nil {
			return patch, nil, fmt.Errorf("%w: %w", ErrTaskTemplateInvalid, workerErr)
		}
		patch.WorkerCount = &n
	}
	return patch, nkey, nil
}

func normalizeTemplatePatchText(patch *TaskTemplatePatch) (*string, error) {
	assert.That(patch != nil, "template patch must not be nil")
	var nkey *string
	if patch.Name != nil {
		name := taskTemplateName(*patch.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(name) > MaxTaskTemplateNameRunes {
			return nil, fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
		}
		key := taskTemplateNKey(name)
		patch.Name = &name
		nkey = &key
	}
	if patch.Description != nil {
		description := strings.TrimSpace(*patch.Description)
		if description == "" {
			return nil, fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(description) > MaxTaskTemplateTextRunes {
			return nil, fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Description = &description
	}
	if patch.Goal != nil {
		goal := strings.TrimSpace(*patch.Goal)
		if goal == "" {
			return nil, fmt.Errorf("%w: goal is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(goal) > MaxTaskTemplateTextRunes {
			return nil, fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Goal = &goal
	}
	return nkey, nil
}

func taskTemplateUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CreateTaskTemplate inserts one reusable task template.
func (d *DB) CreateTaskTemplate(in TaskTemplateInput) (*TaskTemplate, error) {
	assert.That(d != nil, "DB must not be nil")
	in, nkey, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(in.InterceptRules)
	if err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	t, err := scanTaskTemplate(d.queryRowBG(`
INSERT INTO task_templates(name, nkey, description, goal, remark, category_id, intercept_rules, worker_count)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (nkey) DO NOTHING
RETURNING `+taskTemplateCols, in.Name, nkey, in.Description, in.Goal, in.Remark, in.CategoryID, rulesJSON, in.WorkerCount))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListTaskTemplates returns all templates ordered newest updated first.
func (d *DB) ListTaskTemplates() (out []*TaskTemplate, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + taskTemplateCols + ` FROM task_templates ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []*TaskTemplate{}
	for rows.Next() {
		t, scanErr := scanTaskTemplate(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, &t)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// GetTaskTemplate returns one template by ID, or nil when absent.
func (d *DB) GetTaskTemplate(id int64) (*TaskTemplate, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	t, err := scanTaskTemplate(d.queryRowBG(`SELECT `+taskTemplateCols+` FROM task_templates WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UpdateTaskTemplate replaces the editable fields of one task template.
func (d *DB) UpdateTaskTemplate(id int64, in TaskTemplateInput) (*TaskTemplate, error) {
	assert.That(d != nil, "DB must not be nil")
	in, _, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	return d.PatchTaskTemplate(id, TaskTemplatePatch{
		Name: &in.Name, Description: &in.Description, Goal: &in.Goal, Remark: &in.Remark,
		WorkerCount: &in.WorkerCount,
	})
}

// PatchTaskTemplate updates only the supplied fields of one template atomically.
func (d *DB) PatchTaskTemplate(id int64, patch TaskTemplatePatch) (*TaskTemplate, error) {
	assert.That(d != nil, "DB must not be nil")
	patch, nkey, err := normalizeTaskTemplatePatch(patch)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(patch.InterceptRules)
	if err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	t, err := scanTaskTemplate(d.queryRowBG(`UPDATE task_templates
SET name=CASE WHEN $2 THEN $3::text ELSE name END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    description=CASE WHEN $5 THEN $6::text ELSE description END,
    goal=CASE WHEN $7 THEN $8::text ELSE goal END,
    remark=CASE WHEN $9 THEN $10::text ELSE remark END,
    category_id=CASE WHEN $11 THEN $12::bigint ELSE category_id END,
    intercept_rules=CASE WHEN $13 THEN $14::jsonb ELSE intercept_rules END,
    worker_count=CASE WHEN $15 THEN $16::integer ELSE worker_count END
WHERE id=$1
RETURNING `+taskTemplateCols,
		id,
		patch.Name != nil, patch.Name, nkey,
		patch.Description != nil, patch.Description,
		patch.Goal != nil, patch.Goal,
		patch.Remark != nil, patch.Remark,
		patch.SetCategoryID, patch.CategoryID,
		patch.SetInterceptRules, rulesJSON,
		patch.WorkerCount != nil, patch.WorkerCount,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskTemplateNotFound
	}
	if taskTemplateUniqueViolation(err) {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// DeleteTaskTemplate deletes one template and reports if it existed.
func (d *DB) DeleteTaskTemplate(id int64) (bool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	result, err := d.execBG(`DELETE FROM task_templates WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	assert.That(result != nil, "SQL result must not be nil")
	n, err := result.RowsAffected()
	return n > 0, err
}
