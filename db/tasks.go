package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

// Task is a row in the task registry linked one-to-one with an exploration.
type Task struct {
	ID                   int64      `json:"id"`
	Name                 string     `json:"name"`
	Remark               string     `json:"remark"`
	CategoryID           *int64     `json:"category_id,omitempty"`
	CategoryName         string     `json:"category_name,omitempty"`
	Pinned               bool       `json:"pinned"`
	PinnedAt             *time.Time `json:"pinned_at,omitempty"`
	Description          string     `json:"description"`
	Goal                 string     `json:"goal"`
	ExplorationID        int64      `json:"exploration_id"`
	Status               string     `json:"status"`
	Paused               bool       `json:"paused"`
	PauseReason          string     `json:"pause_reason,omitempty"`
	Queued               bool       `json:"queued"`
	QueuedAt             *time.Time `json:"queued_at,omitempty"`
	QueueMode            string     `json:"queue_mode,omitempty"`
	LLMProfileID         *int64     `json:"llm_profile_id,omitempty"`
	LLMProfileIDs        []int64    `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID   *int64     `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision     int64      `json:"-"`
	LLMFailoverState     string     `json:"llm_failover_state,omitempty"`
	LLMFailoverReason    string     `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs        []int64    `json:"source_task_ids,omitempty"`
	CompanyIDs           []int64    `json:"company_ids,omitempty"`
	ParentRef            string     `json:"parent_ref,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	CompletedAt          *time.Time `json:"completed_at,omitempty"`
	NoResultSeconds      int        `json:"no_result_seconds"`
	NoResultMinFindings  int        `json:"no_result_min_findings"`
	NoResultMinSeverity  string     `json:"no_result_min_severity"`
	NoResultBaseSeconds  int64      `json:"no_result_base_seconds"`
	NoResultCheckedAt    *time.Time `json:"no_result_checked_at,omitempty"`
	StopReason           string     `json:"stop_reason"`
	TimeoutSeconds       int        `json:"timeout_seconds"`
	FirstRunAt           *time.Time `json:"first_run_at,omitempty"`
	DeadlineAt           *time.Time `json:"deadline_at,omitempty"`
	ActiveRunSeconds     int64      `json:"active_run_seconds"`
	RunSegmentStartedAt  *time.Time `json:"run_segment_started_at,omitempty"`
	PlanHeartbeatSeconds int        `json:"plan_heartbeat_seconds"`
	CoverageEnabled      bool       `json:"coverage_enabled"`
	ShareGlobalAssets    bool       `json:"share_global_assets"`
	WorkerCount          int        `json:"worker_count"`
	ScopePolicy          string     `json:"-"`
	// Delegator and Agent name the person and the ACP Agent that started the
	// task through /mcp. They are empty for other tasks.
	Delegator string `json:"-"`
	Agent     string `json:"-"`
}

// TaskDeleteResult reports related row counts removed with a task delete.
type TaskDeleteResult struct {
	AssetsDeleted     int64
	AssetsDetached    int64
	FindingsDeleted   int64
	LLMRecordsDeleted int64
}

// TaskDeletePreparation holds host candidates resolved inside a task delete transaction.
type TaskDeletePreparation struct {
	ExplorationID int64
	TrafficHosts  []string
}

// TaskDeletePreparer stages reversible external cleanup inside the task delete transaction.
type TaskDeletePreparer interface {
	PrepareTaskDelete(TaskDeletePreparation) error
}

// IsTerminal reports if a task status is a finished terminal state.
func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

// Task limits and default bounds.
const (
	MinPlanHeartbeatSeconds = 600
	MaxTaskSourceCount      = 8
	MaxTaskCompanyCount     = 32
	MaxTaskWorkerCount      = 50
	MaxTaskRemarkRunes      = 2000
	taskCompanyAssetSource  = "company"
)

// Sentinel errors for task company link checks.
const (
	ErrTaskCompanyIDsInvalid = sentinelError("invalid task company ids")
	ErrTaskCompanyNotFound   = sentinelError("task company not found")
)

// NormalizeTaskCompanyIDs validates and deduplicates task company IDs in order.
func NormalizeTaskCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	normalized := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrTaskCompanyIDsInvalid)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	assert.That(len(normalized) <= MaxTaskCompanyCount, "normalized task company count must stay bounded")
	return normalized, nil
}

func normalizeHeartbeat(sec int) int {
	if sec < MinPlanHeartbeatSeconds {
		return MinPlanHeartbeatSeconds
	}
	return sec
}

func normalizeWorkerCount(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func validateWorkerCount(n int) error {
	if n < 0 {
		return fmt.Errorf("worker count cannot be negative")
	}
	if n > MaxTaskWorkerCount {
		return fmt.Errorf("worker count must be %d or fewer", MaxTaskWorkerCount)
	}
	return nil
}

// CreateTask creates an exploration and task in one transaction.
func (d *DB) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	assert.That(d != nil, "DB must not be nil")
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return d.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

// TaskCreateOptions holds all task fields committed atomically on task insert.
type TaskCreateOptions struct {
	Schedule             *TaskScheduleInput
	Name                 string
	CategoryID           *int64
	SourceTaskIDs        []int64
	CompanyIDs           []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	NoResultSeconds      int
	NoResultMinFindings  int
	NoResultMinSeverity  string
	PlanHeartbeatSeconds int
	CoverageEnabled      *bool
	ShareGlobalAssets    bool
	WorkerCount          int
	Remark               string
	InterceptRules       []TaskInterceptRuleInput
	ScopePolicy          string // JSON of CUE #ScopePolicy, or empty
	Delegator            string // ACP sub claim of the caller, or empty
	Agent                string // ACP act.sub claim of the caller, or empty
}

// CreateTaskWithOptions inserts an exploration, task, relations, and LLM chain in one transaction.
func (d *DB) CreateTaskWithOptions(description, goal string, opts TaskCreateOptions) (*Task, error) {
	assert.That(d != nil, "DB must not be nil")
	if err := normalizeTaskCreateOptions(&opts); err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	expID, err := insertTaskExplorationTx(d.reqCtx, tx, description, goal)
	if err != nil {
		return nil, err
	}
	categoryName, err := loadTaskCategoryNameTx(d.reqCtx, tx, opts.CategoryID)
	if err != nil {
		return nil, err
	}
	t, err := insertTaskRowTx(d.reqCtx, tx, description, goal, expID, categoryName, opts)
	if err != nil {
		return nil, err
	}
	if linkErr := attachTaskCreateLinksTx(d.reqCtx, tx, t, opts); linkErr != nil {
		return nil, linkErr
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	assert.That(t.ID > 0, "created task ID must be positive")
	return t, nil
}

func normalizeTaskCreateOptions(opts *TaskCreateOptions) error {
	assert.That(opts != nil, "task create options must not be nil")
	if err := NormalizeNoResultOptions(opts); err != nil {
		return err
	}
	if len(opts.SourceTaskIDs) > MaxTaskSourceCount {
		return fmt.Errorf("too many source tasks: got %d, maximum is %d", len(opts.SourceTaskIDs), MaxTaskSourceCount)
	}
	companyIDs, err := NormalizeTaskCompanyIDs(opts.CompanyIDs)
	if err != nil {
		return err
	}
	opts.CompanyIDs = companyIDs
	if opts.TimeoutSeconds < 0 {
		opts.TimeoutSeconds = 0
	}
	opts.PlanHeartbeatSeconds = normalizeHeartbeat(opts.PlanHeartbeatSeconds)
	opts.WorkerCount = normalizeWorkerCount(opts.WorkerCount)
	if err := validateWorkerCount(opts.WorkerCount); err != nil {
		return err
	}
	opts.Remark = strings.TrimSpace(opts.Remark)
	if utf8.RuneCountInString(opts.Remark) > MaxTaskRemarkRunes {
		return fmt.Errorf("notes must be %d characters or fewer", MaxTaskRemarkRunes)
	}
	return nil
}

func insertTaskExplorationTx(ctx context.Context, tx *sql.Tx, description, goal string) (int64, error) {
	assert.That(tx != nil, "transaction must not be nil")
	var expID int64
	if err := queryRowTx(ctx, tx, `INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal).Scan(&expID); err != nil {
		return 0, err
	}
	originPayload, err := json.Marshal(map[string]any{
		"summary":     "Task origin: " + description + "; goal: " + goal,
		"description": description,
		"goal":        goal,
	})
	if err != nil {
		return 0, err
	}
	if _, err := execTx(ctx, tx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
		return 0, err
	}
	assert.That(expID > 0, "created exploration ID must be positive")
	return expID, nil
}

func loadTaskCategoryNameTx(ctx context.Context, tx *sql.Tx, categoryID *int64) (string, error) {
	assert.That(tx != nil, "transaction must not be nil")
	if categoryID == nil {
		return "", nil
	}
	if *categoryID <= 0 {
		return "", fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
	}
	var categoryName string
	if err := queryRowTx(ctx, tx, `SELECT name FROM task_categories WHERE id=$1`, *categoryID).Scan(&categoryName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrTaskCategoryNotFound
		}
		return "", err
	}
	return categoryName, nil
}

func insertTaskRowTx(ctx context.Context, tx *sql.Tx, description, goal string, expID int64, categoryName string, opts TaskCreateOptions) (*Task, error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(expID > 0, "precondition failed: expID > 0")
	coverageEnabled := opts.CoverageEnabled == nil || *opts.CoverageEnabled
	var active *int64
	if len(opts.LLMProfileIDs) > 0 {
		id := opts.LLMProfileIDs[0]
		active = &id
	}
	t := &Task{
		Name: opts.Name, CategoryID: opts.CategoryID, CategoryName: categoryName,
		Description: description, Goal: goal, ExplorationID: expID,
		LLMProfileID: active, ActiveLLMProfileID: active,
		LLMProfileIDs:   append([]int64(nil), opts.LLMProfileIDs...),
		SourceTaskIDs:   append([]int64(nil), opts.SourceTaskIDs...),
		CompanyIDs:      append([]int64(nil), opts.CompanyIDs...),
		NoResultSeconds: opts.NoResultSeconds, NoResultMinFindings: opts.NoResultMinFindings, NoResultMinSeverity: opts.NoResultMinSeverity,
		TimeoutSeconds: opts.TimeoutSeconds, PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds,
		CoverageEnabled: coverageEnabled, ShareGlobalAssets: opts.ShareGlobalAssets, WorkerCount: opts.WorkerCount, Remark: opts.Remark,
		ScopePolicy: opts.ScopePolicy, Delegator: opts.Delegator, Agent: opts.Agent,
	}
	if err := queryRowTx(ctx, tx, `
INSERT INTO tasks(name, remark, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, coverage_enabled, worker_count, share_global_assets, no_result_seconds, no_result_min_findings, no_result_min_severity, scope_policy, delegator, agent)
VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
RETURNING id, status, paused, created_at`,
		opts.Name, opts.Remark, opts.CategoryID, description, goal, expID, active,
		opts.TimeoutSeconds, opts.PlanHeartbeatSeconds, coverageEnabled, opts.WorkerCount,
		opts.ShareGlobalAssets, opts.NoResultSeconds, opts.NoResultMinFindings, opts.NoResultMinSeverity, opts.ScopePolicy,
		opts.Delegator, opts.Agent,
	).Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt); err != nil {
		return nil, err
	}
	if len(opts.LLMProfileIDs) == 0 {
		t.LLMFailoverState = "default"
	} else {
		t.LLMFailoverState = "ready"
	}
	return t, nil
}

func attachTaskCreateLinksTx(ctx context.Context, tx *sql.Tx, t *Task, opts TaskCreateOptions) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	assert.That(t != nil, "t must not be nil")
	if err := insertTaskRelations(ctx, tx, t.ID, opts.SourceTaskIDs); err != nil {
		return err
	}
	if err := insertTaskCompanies(ctx, tx, t.ID, opts.CompanyIDs); err != nil {
		return err
	}
	if err := insertTaskLLMProfiles(ctx, tx, t.ID, opts.LLMProfileIDs); err != nil {
		return err
	}
	if err := insertTaskInterceptRules(ctx, tx, t.ID, opts.InterceptRules); err != nil {
		return err
	}
	if opts.Schedule == nil {
		return nil
	}
	in, err := normalizeScheduleInput(*opts.Schedule)
	if err != nil {
		return err
	}
	in.TaskIDs = []int64{t.ID}
	if _, err = insertTaskSchedule(ctx, tx, in); err != nil {
		return err
	}
	if !in.StartImmediately {
		if _, err = tx.ExecContext(ctx, `UPDATE tasks SET paused=true,pause_reason='paused_by_schedule',schedule_paused=true,queue_mode='bootstrap' WHERE id=$1`, t.ID); err != nil {
			return err
		}
		t.Paused = true
		t.QueueMode = "bootstrap"
	}
	return nil
}

func insertTaskCompanies(ctx context.Context, tx *sql.Tx, taskID int64, companyIDs []int64) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	if len(companyIDs) == 0 {
		return nil
	}
	assert.That(len(companyIDs) > 0, "companyIDs must not be empty")
	if err := lockCompanyScopeMutation(ctx, tx); err != nil {
		return err
	}
	var inserted int
	err := tx.QueryRowContext(ctx, `
WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason)
    SELECT $1, 'company', companies.id, 'manual', 'Company linked at task creation'
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted`, taskID, companyIDs).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}
	if _, updErr := tx.ExecContext(ctx, `
UPDATE assets
SET task_ids=CASE
    WHEN $1=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, $1)
END
WHERE company_id=ANY($2::bigint[])`, taskID, companyIDs); updErr != nil {
		return updErr
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, asset.id, $3, 'Company linked at task creation: ' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY($2::bigint[])
  AND $1=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL`, taskID, companyIDs, taskCompanyAssetSource)
	return err
}

func insertTaskRelations(ctx context.Context, tx *sql.Tx, taskID int64, sourceIDs []int64) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	seen := map[int64]bool{}
	for _, sourceID := range sourceIDs {
		if sourceID <= 0 || sourceID == taskID || seen[sourceID] {
			return fmt.Errorf("invalid or duplicate source task id %d", sourceID)
		}
		seen[sourceID] = true
		res, err := tx.ExecContext(ctx, `INSERT INTO task_relations(task_id, source_task_id)
SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL`, taskID, sourceID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("source task %d not found", sourceID)
		}
	}
	return nil
}

func insertTaskLLMProfiles(ctx context.Context, tx *sql.Tx, taskID int64, profileIDs []int64) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	seen := map[int64]bool{}
	for position, profileID := range profileIDs {
		if profileID <= 0 || seen[profileID] {
			return fmt.Errorf("invalid or duplicate LLM profile id %d", profileID)
		}
		seen[profileID] = true
		var format string
		if err := tx.QueryRowContext(ctx, `SELECT format FROM llm_profiles WHERE id=$1`, profileID).Scan(&format); err == nil && format == "jev" {
			return ErrJevProfileJudgeOnly
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, taskID, profileID, position); err != nil {
			return err
		}
	}
	return nil
}

const taskCols = `id, COALESCE(name,''), remark, category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, COALESCE(pause_reason,''), queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(coverage_enabled,true), share_global_assets, COALESCE(worker_count,0), first_run_at, deadline_at, COALESCE(active_run_seconds,0), run_segment_started_at, no_result_seconds, no_result_min_findings, no_result_min_severity, no_result_base_seconds, no_result_checked_at, stop_reason, scope_policy, delegator, agent`

func scanTask(sc interface{ Scan(...any) error }) (*Task, error) {
	assert.That(sc != nil, "row scanner must not be nil")
	var t Task
	if err := sc.Scan(&t.ID, &t.Name, &t.Remark, &t.CategoryID, &t.CategoryName, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.PauseReason, &t.Queued, &t.QueuedAt, &t.QueueMode, &t.LLMProfileID, &t.ActiveLLMProfileID, &t.ParentRef, &t.PinnedAt, &t.CreatedAt, &t.CompletedAt, &t.TimeoutSeconds, &t.PlanHeartbeatSeconds, &t.CoverageEnabled, &t.ShareGlobalAssets, &t.WorkerCount, &t.FirstRunAt, &t.DeadlineAt, &t.ActiveRunSeconds, &t.RunSegmentStartedAt, &t.NoResultSeconds, &t.NoResultMinFindings, &t.NoResultMinSeverity, &t.NoResultBaseSeconds, &t.NoResultCheckedAt, &t.StopReason, &t.ScopePolicy, &t.Delegator, &t.Agent); err != nil {
		return nil, err
	}
	t.Pinned = t.PinnedAt != nil
	return &t, nil
}

// SetTaskScopePolicy stores the scope policy JSON of a task.
func (d *DB) SetTaskScopePolicy(ctx context.Context, id int64, policy string) error {
	assert.That(d != nil && ctx != nil, "DB and context must not be nil")
	assert.That(id > 0, "task ID must be positive")
	_, err := d.ExecContext(ctx, `UPDATE tasks SET scope_policy=$2, updated_at=now() WHERE id=$1`, id, policy)
	return err
}

// RetestTaskID returns the task of the finding that a retest chat examines, or 0.
func (d *DB) RetestTaskID(ctx context.Context, conversationID int64) (int64, error) {
	assert.That(d != nil && ctx != nil, "DB and context must not be nil")
	assert.That(conversationID > 0, "conversation ID must be positive")
	var id int64
	err := d.QueryRowContext(ctx, `SELECT COALESCE(f.task_id,0) FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE r.conversation_id=$1`, conversationID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// SetParentRef stores the parent task reference for a spawned child task.
func (d *DB) SetParentRef(id int64, parentRef string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
	return err
}

// ListTasks returns live tasks ordered with pinned tasks first, then newest IDs.
func (d *DB) ListTasks() ([]*Task, error) {
	assert.That(d != nil, "DB must not be nil")
	out, err := d.queryLiveTasks()
	if err != nil {
		return nil, err
	}
	if hydrateErr := d.hydrateTasksContext(out); hydrateErr != nil {
		return nil, hydrateErr
	}
	return out, nil
}

func (d *DB) queryLiveTasks() (out []*Task, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + taskCols + ` FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		t, scanErr := scanTask(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, t)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// TaskPatch updates editable metadata, asset visibility, and worker concurrency.
type TaskPatch struct {
	Name              *string
	Remark            *string
	Pinned            *bool
	ShareGlobalAssets *bool
	WorkerCount       *int
}

// UpdateTask applies partial metadata or runtime updates and returns the task row.
func (d *DB) UpdateTask(id int64, patch TaskPatch) (*Task, error) {
	assert.That(d != nil, "DB must not be nil")
	if patch.WorkerCount != nil {
		if err := validateWorkerCount(*patch.WorkerCount); err != nil {
			return nil, err
		}
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	task, err := scanTask(d.queryRowBG(`UPDATE tasks SET
	name = CASE WHEN $2::boolean THEN $3 ELSE name END,
	remark = CASE WHEN $5::boolean THEN $6 ELSE remark END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	share_global_assets = COALESCE($7::boolean, share_global_assets),
	worker_count = COALESCE($8::integer, worker_count)
WHERE id=$1 AND deleted_at IS NULL
RETURNING `+taskCols, id, patch.Name != nil, patch.Name, patch.Pinned, patch.Remark != nil, patch.Remark, patch.ShareGlobalAssets, patch.WorkerCount))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return task, nil
}

// GetTask returns one live task by ID, or nil when absent.
func (d *DB) GetTask(id int64) (*Task, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	t, err := scanTask(d.queryRowBG(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if hydrateErr := d.hydrateTaskContext(t); hydrateErr != nil {
		return nil, hydrateErr
	}
	return t, nil
}

// SetPaused updates a task paused flag.
func (d *DB) SetPaused(id int64, paused bool) error {
	assert.That(d != nil, "DB must not be nil")
	_, _, err := d.SetPausedRuntime(id, paused)
	return err
}

// SetPausedRuntime updates the paused flag and folds any open run segment into active seconds.
func (d *DB) SetPausedRuntime(id int64, paused bool) (active int64, started *time.Time, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.queryRowBG(`UPDATE tasks
SET paused=$1,
    active_run_seconds=active_run_seconds + CASE WHEN $1 AND run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
    run_segment_started_at=CASE WHEN $1 THEN NULL ELSE run_segment_started_at END
WHERE id=$2
RETURNING active_run_seconds, run_segment_started_at`, paused, id).Scan(&active, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return active, started, err
}

// StartTaskRunSegment stamps run_segment_started_at when a task is live and unpaused.
func (d *DB) StartTaskRunSegment(id int64) (active int64, started *time.Time, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.queryRowBG(`UPDATE tasks
SET run_segment_started_at=COALESCE(run_segment_started_at, now())
WHERE id=$1 AND deleted_at IS NULL AND status IN ('created','running') AND NOT paused AND NOT queued
RETURNING active_run_seconds, run_segment_started_at`, id).Scan(&active, &started)
	if errors.Is(err, sql.ErrNoRows) {
		err = d.queryRowBG(`SELECT active_run_seconds, run_segment_started_at FROM tasks WHERE id=$1`, id).Scan(&active, &started)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil, nil
		}
	}
	return active, started, err
}

// FinalizeTaskRunSegment folds an open run segment into active_run_seconds.
func (d *DB) FinalizeTaskRunSegment(id int64) (active int64, started *time.Time, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.queryRowBG(`UPDATE tasks
SET active_run_seconds=active_run_seconds + GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint),
    run_segment_started_at=NULL
WHERE id=$1 AND run_segment_started_at IS NOT NULL
RETURNING active_run_seconds, run_segment_started_at`, id).Scan(&active, &started)
	if errors.Is(err, sql.ErrNoRows) {
		err = d.queryRowBG(`SELECT active_run_seconds, run_segment_started_at FROM tasks WHERE id=$1`, id).Scan(&active, &started)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil, nil
		}
	}
	return active, started, err
}

// Enqueue places a task in the persistent queue with mode bootstrap or resume.
func (d *DB) Enqueue(id int64, mode string) error {
	assert.That(d != nil, "DB must not be nil")
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    active_run_seconds=active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
    run_segment_started_at=NULL,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=$1`, id, mode)
	return err
}

// Dequeue clears the queued hold on a task and optionally clears its queue mode.
func (d *DB) Dequeue(id int64, clearMode bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE tasks
SET queued=false,
    queued_at=NULL,
    queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END
WHERE id=$1`, id, clearMode)
	return err
}

// SetQueued queues a task in bootstrap mode or dequeues it.
func (d *DB) SetQueued(id int64, queued bool) error {
	assert.That(d != nil, "DB must not be nil")
	if queued {
		return d.Enqueue(id, "bootstrap")
	}
	return d.Dequeue(id, true)
}

// SetStatus updates a task lifecycle status.
func (d *DB) SetStatus(id int64, status string) error {
	assert.That(d != nil, "DB must not be nil")
	_, _, err := d.SetStatusRuntime(id, status)
	return err
}

// SetStatusRuntime updates a task status and returns the committed runtime clock values.
func (d *DB) SetStatusRuntime(id int64, status string) (active int64, started *time.Time, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.queryRowBG(`
UPDATE tasks
   SET status = $1,
       stop_reason = CASE WHEN $1 IN ('done','failed') OR ($1 NOT IN ('done','failed','timeout') AND status IN ('done','failed','timeout')) THEN '' ELSE stop_reason END,
       pause_reason = CASE WHEN $1 IN ('done','failed','timeout') THEN '' ELSE pause_reason END,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
       active_run_seconds = active_run_seconds + CASE WHEN $1 IN ('done','failed','timeout') AND run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
       run_segment_started_at = CASE WHEN $1 IN ('done','failed','timeout') THEN NULL ELSE run_segment_started_at END
 WHERE id = $2
 RETURNING active_run_seconds, run_segment_started_at`, status, id).Scan(&active, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return active, started, err
}

// SetTerminalStatusGuarded transitions a non-terminal task to a terminal status once.
func (d *DB) SetTerminalStatusGuarded(id int64, status string) (won bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	_, _, won, err = d.SetTerminalStatusGuardedRuntime(id, status)
	return won, err
}

// SetTerminalStatusGuardedRuntime transitions a non-terminal task and returns runtime values.
func (d *DB) SetTerminalStatusGuardedRuntime(id int64, status string) (active int64, started *time.Time, won bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	return d.SetTerminalStatusGuardedReasonRuntime(id, status, "")
}

// SetTerminalStatusGuardedReasonRuntime commits a terminal status and stop reason atomically.
func (d *DB) SetTerminalStatusGuardedReasonRuntime(id int64, status, reason string) (active int64, started *time.Time, won bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	reason = TerminalStopReason(status, reason)
	err = d.queryRowBG(`
UPDATE tasks
   SET status = $1,
       pause_reason = '',
       stop_reason = $3,
       completed_at = COALESCE(completed_at, now()),
       active_run_seconds = active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
       run_segment_started_at = NULL
 WHERE id = $2 AND status NOT IN ('done','failed','timeout')
 RETURNING active_run_seconds, run_segment_started_at`, status, id, reason).Scan(&active, &started)
	if errors.Is(err, sql.ErrNoRows) {
		err = d.queryRowBG(`SELECT active_run_seconds, run_segment_started_at FROM tasks WHERE id=$1`, id).Scan(&active, &started)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil, false, nil
		}
		return active, started, false, err
	}
	return active, started, err == nil, err
}

// ClearOpenTaskRunSegments clears open run segment timestamps left after shutdown.
func (d *DB) ClearOpenTaskRunSegments() (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`UPDATE tasks SET run_segment_started_at=NULL WHERE run_segment_started_at IS NOT NULL`)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// StampFirstRun records a task first-run timestamp and deadline once.
func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var deadline *time.Time
	err := d.queryRowBG(`
UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
 RETURNING deadline_at`, id, timeoutSeconds).Scan(&deadline)
	return deadline, err
}

// DeleteTask deletes a task and its exploration and keeps global assets.
func (d *DB) DeleteTask(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	_, err := d.DeleteTaskCascade(id, false, false)
	return err
}

// DeleteTaskCascade deletes a task, its exploration, and optional related rows.
func (d *DB) DeleteTaskCascade(id int64, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	assert.That(d != nil, "DB must not be nil")
	deleteRecords := len(deleteLLMRecords) > 0 && deleteLLMRecords[0]
	return d.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, deleteRecords, nil)
}

// DeleteTaskCascadePrepared coordinates reversible external cleanup with the SQL cascade delete.
func (d *DB) DeleteTaskCascadePrepared(
	id int64,
	deleteAssets, deleteFindings, deleteLLMRecords bool,
	preparer TaskDeletePreparer,
) (TaskDeleteResult, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var result TaskDeleteResult
	tx, err := d.beginBG()
	if err != nil {
		return result, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var expID int64
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return result, nil
		}
		return result, scanErr
	}
	if deleteAssets || preparer != nil {
		if _, lockErr := execTx(d.reqCtx, tx, `LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); lockErr != nil {
			return result, lockErr
		}
	}
	if preparer != nil {
		hosts, hostErr := hostsForTaskDeletion(d.reqCtx, tx, id, expID)
		if hostErr != nil {
			return result, hostErr
		}
		if prepErr := preparer.PrepareTaskDelete(TaskDeletePreparation{
			ExplorationID: expID,
			TrafficHosts:  hosts,
		}); prepErr != nil {
			return result, prepErr
		}
	}
	if cleanErr := deleteTaskRelatedRowsTx(d.reqCtx, tx, id, expID, deleteAssets, deleteFindings, deleteLLMRecords, &result); cleanErr != nil {
		return result, cleanErr
	}
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM tasks WHERE id=$1`, id); delErr != nil {
		return result, delErr
	}
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM explorations WHERE id=$1`, expID); delErr != nil {
		return result, delErr
	}
	return result, tx.Commit()
}

func deleteTaskRelatedRowsTx(ctx context.Context, tx *sql.Tx, id, expID int64, deleteAssets, deleteFindings, deleteLLMRecords bool, result *TaskDeleteResult) error {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(result != nil, "result must not be nil")
	if deleteAssets {
		deleted, detached, err := deleteExclusiveTaskAssetsTx(ctx, tx, id, expID)
		if err != nil {
			return err
		}
		result.AssetsDeleted = deleted
		result.AssetsDetached = detached
	}
	if deleteFindings {
		res, err := execTx(ctx, tx, `DELETE FROM findings WHERE task_id = $1`, id)
		if err != nil {
			return err
		}
		assert.That(res != nil, "SQL result must not be nil")
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		result.FindingsDeleted = n
	}
	if deleteLLMRecords {
		res, err := execTx(ctx, tx, `DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(id, 10))
		if err != nil {
			return err
		}
		assert.That(res != nil, "SQL result must not be nil")
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		result.LLMRecordsDeleted = n
	}
	return nil
}

func deleteExclusiveTaskAssetsTx(ctx context.Context, tx *sql.Tx, id, expID int64) (deleted, detached int64, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	res, err := execTx(ctx, tx, `
WITH candidate_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id`, id, expID)
	if err != nil {
		return 0, 0, err
	}
	deleted, err = res.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	res, err = execTx(ctx, tx, `UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)`, id)
	if err != nil {
		return 0, 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	detached, err = res.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	return deleted, detached, nil
}
