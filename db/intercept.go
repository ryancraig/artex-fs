package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// InterceptRule is one row from intercept_rules.
type InterceptRule struct {
	ID             int64     `json:"id"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	Priority       int       `json:"priority"`
	MatchTarget    string    `json:"match_target"`
	MatchType      string    `json:"match_type"`
	Pattern        string    `json:"pattern"`
	Action         string    `json:"action"`
	Message        string    `json:"message"`
	TimeoutEnabled bool      `json:"timeout_enabled"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	TimeoutAction  string    `json:"timeout_action"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// InterceptPending is one row from intercept_pending.
type InterceptPending struct {
	ID             int64           `json:"id"`
	RuleID         *int64          `json:"rule_id"`
	ConversationID *int64          `json:"conversation_id"`
	TaskID         *string         `json:"task_id"`
	AgentName      string          `json:"agent_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	Status         string          `json:"status"`
	DecisionSource string          `json:"decision_source"`
	Reason         string          `json:"reason"`
	DecidedAt      *time.Time      `json:"decided_at"`
	CreatedAt      time.Time       `json:"created_at"`
}

const interceptRuleCols = `id, name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, created_at, updated_at`

func scanInterceptRule(row interface{ Scan(...any) error }) (InterceptRule, error) {
	assert.That(row != nil, "row scanner must not be nil")
	var r InterceptRule
	err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.Priority,
		&r.MatchTarget, &r.MatchType, &r.Pattern, &r.Action, &r.Message,
		&r.TimeoutEnabled, &r.TimeoutSeconds, &r.TimeoutAction,
		&r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ListInterceptRules returns all intercept rules sorted by priority and ID.
func (d *DB) ListInterceptRules() (out []InterceptRule, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + interceptRuleCols + ` FROM intercept_rules ORDER BY priority DESC, id`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		r, scanErr := scanInterceptRule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateInterceptRule inserts a new intercept rule row.
func (d *DB) CreateInterceptRule(name, matchTarget, matchType, pattern, action, message string, priority int, enabled, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	row := d.queryRowBG(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING `+interceptRuleCols,
		name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction)
	return scanInterceptRule(row)
}

// UpdateInterceptRule updates all editable fields of one intercept rule.
func (d *DB) UpdateInterceptRule(id int64, name, matchTarget, matchType, pattern, action, message string, priority int, enabled, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	row := d.queryRowBG(`
UPDATE intercept_rules
   SET name=$2, enabled=$3, priority=$4, match_target=$5,
       match_type=$6, pattern=$7, action=$8, message=$9,
       timeout_enabled=$10, timeout_seconds=$11, timeout_action=$12
WHERE id=$1
RETURNING `+interceptRuleCols,
		id, name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction)
	return scanInterceptRule(row)
}

// DeleteInterceptRule deletes one intercept rule by ID.
func (d *DB) DeleteInterceptRule(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM intercept_rules WHERE id=$1`, id)
	return err
}

// ToggleInterceptRule sets the enabled flag of one intercept rule.
func (d *DB) ToggleInterceptRule(id int64, enabled bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE intercept_rules SET enabled=$2 WHERE id=$1`, id, enabled)
	return err
}

func normalizeInterceptParams(ruleID, convID int64, taskID string, input []byte) (rulePtr, convPtr *int64, taskPtr *string, raw json.RawMessage) {
	raw = json.RawMessage(input)
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	if convID != 0 {
		convPtr = &convID
	}
	if taskID != "" {
		taskPtr = &taskID
	}
	if ruleID != 0 {
		rulePtr = &ruleID
	}
	return rulePtr, convPtr, taskPtr, raw
}

// CreateInterceptPending inserts one pending approval row and returns its ID.
func (d *DB) CreateInterceptPending(ruleID, convID int64, taskID, agentName, toolName string, input []byte, reason string, audits ...*InterceptAudit) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	ruleIDPtr, convIDPtr, taskIDPtr, raw := normalizeInterceptParams(ruleID, convID, taskID, input)
	var id int64
	err := d.queryRowBG(`
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		ruleIDPtr, convIDPtr, taskIDPtr, agentName, toolName, raw, reason, interceptSource(ruleID, reason), firstAudit(audits)).Scan(&id)
	return id, err
}

// DecideInterceptPending sets the status and decided_at timestamp of one pending approval.
func (d *DB) DecideInterceptPending(id int64, status string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE intercept_pending SET status=$2, decided_at=NOW() WHERE id=$1`, id, status)
	return err
}

// CreateDecidedIntercept inserts one already-decided intercept record and returns its ID.
func (d *DB) CreateDecidedIntercept(ruleID, convID int64, taskID, agentName, toolName string, input []byte, status, reason string, audits ...*InterceptAudit) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	ruleIDPtr, convIDPtr, taskIDPtr, raw := normalizeInterceptParams(ruleID, convID, taskID, input)
	var id int64
	err := d.queryRowBG(`
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), $9, $10) RETURNING id`,
		ruleIDPtr, convIDPtr, taskIDPtr, agentName, toolName, raw, status, reason, interceptSource(ruleID, reason), firstAudit(audits)).Scan(&id)
	return id, err
}

const interceptPendingCols = `id, rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, created_at, decision_source`

func scanInterceptPending(s interface{ Scan(...any) error }, p *InterceptPending) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(p != nil, "p must not be nil")
	return s.Scan(&p.ID, &p.RuleID, &p.ConversationID, &p.TaskID, &p.AgentName,
		&p.ToolName, &p.ToolInput, &p.Status, &p.Reason, &p.DecidedAt, &p.CreatedAt, &p.DecisionSource)
}

func scanInterceptPendingRows(rows *sql.Rows) ([]InterceptPending, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	var out []InterceptPending
	for rows.Next() {
		var p InterceptPending
		if err := scanInterceptPending(rows, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListPendingIntercepts returns all unresolved approval requests in newest-first order.
func (d *DB) ListPendingIntercepts() (out []InterceptPending, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + interceptPendingCols + ` FROM intercept_pending WHERE status='pending' ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInterceptPendingRows(rows)
}

// ListPendingInterceptsByTask returns unresolved approval requests for one task.
func (d *DB) ListPendingInterceptsByTask(taskID string) (out []InterceptPending, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT `+interceptPendingCols+` FROM intercept_pending WHERE status='pending' AND task_id=$1 ORDER BY created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInterceptPendingRows(rows)
}

// InterceptPendingSummary holds the count and agent names of pending approval requests.
type InterceptPendingSummary struct {
	Count      int      `json:"count"`
	AgentNames []string `json:"agent_names,omitempty"`
}

// CountPendingIntercepts returns the count of unresolved approval requests.
func (d *DB) CountPendingIntercepts() (int, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var count int
	if err := d.queryRowBG(`SELECT COUNT(*) FROM intercept_pending WHERE status='pending'`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// TaskPendingInterceptSummary returns the pending count and distinct agent names for one task.
func (d *DB) TaskPendingInterceptSummary(taskID string) (out InterceptPendingSummary, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT agent_name, COUNT(*) FROM intercept_pending WHERE status='pending' AND task_id=$1 GROUP BY agent_name ORDER BY agent_name`, taskID)
	if err != nil {
		return InterceptPendingSummary{}, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = InterceptPendingSummary{AgentNames: []string{}}
	for rows.Next() {
		var agent string
		var n int
		if scanErr := rows.Scan(&agent, &n); scanErr != nil {
			return InterceptPendingSummary{}, scanErr
		}
		out.Count += n
		if agent != "" {
			out.AgentNames = append(out.AgentNames, agent)
		}
	}
	return out, rows.Err()
}

// GetInterceptPending returns one pending record by ID, or nil if absent.
func (d *DB) GetInterceptPending(id int64) (*InterceptPending, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var p InterceptPending
	err := scanInterceptPending(
		d.queryRowBG(`SELECT `+interceptPendingCols+` FROM intercept_pending WHERE id=$1`, id),
		&p,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// InterceptApprovalRow joins intercept_pending with conversation and rule metadata.
type InterceptApprovalRow struct {
	InterceptPending
	ConvTitle    string `json:"conv_title"`
	ConvAgentKey string `json:"conv_agent_key"`
	RuleName     string `json:"rule_name"`
}

func scanInterceptApprovalRow(rows interface{ Scan(...any) error }, r *InterceptApprovalRow) error {
	return rows.Scan(
		&r.ID, &r.RuleID, &r.ConversationID, &r.TaskID, &r.AgentName,
		&r.ToolName, &r.ToolInput, &r.Status, &r.Reason, &r.DecidedAt, &r.CreatedAt,
		&r.DecisionSource, &r.ConvTitle, &r.ConvAgentKey, &r.RuleName,
	)
}

func scanInterceptApprovalRows(rows *sql.Rows) ([]InterceptApprovalRow, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := []InterceptApprovalRow{}
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

const approvalDecisionSource = `CASE
 WHEN ip.audit->>'decision_reason' LIKE 'manually approved%' OR ip.audit->>'decision_reason' LIKE 'manually denied%'
   OR ip.audit->>'decision_reason' LIKE '人工允许%' OR ip.audit->>'decision_reason' LIKE '人工拒绝%' THEN 'manual'
 ELSE COALESCE(NULLIF(ip.decision_source,''), CASE
   WHEN ip.rule_id IS NOT NULL THEN 'rule'
   WHEN ip.reason LIKE '[Model]%' OR ip.reason LIKE '[模型]%' THEN 'model' ELSE 'unknown' END)
 END`

const approvalRowColumns = `ip.id, ip.rule_id, ip.conversation_id, ip.task_id, ip.agent_name,
       ip.tool_name, ip.tool_input, ip.status, ip.reason, ip.decided_at, ip.created_at, ` + approvalDecisionSource + `,
       COALESCE(c.title,'') AS conv_title,
       COALESCE(c.agent_key,'') AS conv_agent_key,
       COALESCE(ir.name,'') AS rule_name`

const approvalRowJoins = `
FROM intercept_pending ip
LEFT JOIN conversations c ON c.id = ip.conversation_id
LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id`

const approvalRowSearchJoins = approvalRowJoins + `
LEFT JOIN tasks t ON t.id::text = ip.task_id`

const approvalRowSelect = `SELECT ` + approvalRowColumns + approvalRowJoins
const approvalRowSearchSelect = `SELECT ` + approvalRowColumns + approvalRowSearchJoins
const approvalRowSelectWithAudit = `SELECT ` + approvalRowColumns + `, ip.audit` + approvalRowJoins

func interceptSource(ruleID int64, reason string) string {
	if ruleID != 0 {
		return "rule"
	}
	if strings.HasPrefix(reason, "[Model]") || strings.HasPrefix(reason, "[模型]") {
		return "model"
	}
	return "unknown"
}

func firstAudit(audits []*InterceptAudit) any {
	if len(audits) == 0 || audits[0] == nil {
		return nil
	}
	raw, err := json.Marshal(audits[0])
	if err != nil {
		return nil
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	return raw
}

// ListAllIntercepts returns up to limit approval rows in newest-first order.
func (d *DB) ListAllIntercepts(limit int) (out []InterceptApprovalRow, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(approvalRowSelect+` ORDER BY ip.created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInterceptApprovalRows(rows)
}

// InterceptApprovalFilter holds optional filters for approval history queries.
type InterceptApprovalFilter struct {
	Status         string
	DecisionSource string
	Search         string
	CreatedFrom    string
	CreatedTo      string
}

// InterceptApprovalPage holds one 1-based page of approval history and count metadata.
type InterceptApprovalPage struct {
	Items            []InterceptApprovalRow
	Total            int
	TotalApproximate bool
	TotalCapped      bool
	HasMore          bool
}

const defaultInterceptExactCountCap = 10000

func (d *DB) interceptCountCap() int {
	assert.That(d != nil, "DB must not be nil")
	if d.interceptExactCountCap > 0 {
		return d.interceptExactCountCap
	}
	return defaultInterceptExactCountCap
}

// ListAllInterceptsPage returns one 1-based page of global approval history.
func (d *DB) ListAllInterceptsPage(page, size int, filter InterceptApprovalFilter) (InterceptApprovalPage, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.listInterceptsPage("", page, size, filter)
}

// ListTaskIntercepts returns all approval rows for one task in newest-first order.
func (d *DB) ListTaskIntercepts(taskID string) ([]InterceptApprovalRow, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.ListTaskInterceptsLimit(taskID, 0)
}

// ListTaskInterceptsLimit returns up to limit approval rows for one task.
func (d *DB) ListTaskInterceptsLimit(taskID string, limit int) (out []InterceptApprovalRow, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	q := approvalRowSelect + ` WHERE ip.task_id=$1 ORDER BY ip.created_at DESC, ip.id DESC`
	args := []any{taskID}
	if limit > 0 {
		q += ` LIMIT $2`
		args = append(args, limit)
	}
	rows, err := d.queryBG(q, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInterceptApprovalRows(rows)
}

// ListTaskInterceptsPage returns one 1-based page of approval history for one task.
func (d *DB) ListTaskInterceptsPage(taskID string, page, size int, filter InterceptApprovalFilter) (InterceptApprovalPage, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.listInterceptsPage(taskID, page, size, filter)
}

func (d *DB) estimateInterceptTableRows() (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var relTuples, liveTuples, deadTuples int64
	err := d.queryRowBG(`
		SELECT
			CASE WHEN c.reltuples >= 0 THEN c.reltuples::bigint ELSE -1 END,
			pg_stat_get_live_tuples(c.oid),
			pg_stat_get_dead_tuples(c.oid)
		FROM pg_class c
		WHERE c.oid = 'intercept_pending'::regclass`).Scan(&relTuples, &liveTuples, &deadTuples)
	if err != nil {
		return 0, err
	}
	if liveTuples > 0 {
		return liveTuples, nil
	}
	if liveTuples == 0 && deadTuples > 0 {
		return 0, nil
	}
	if relTuples > 0 {
		return relTuples, nil
	}
	return 0, nil
}

type interceptWhereQuery struct {
	where         string
	args          []any
	hasConditions bool
	hasTextSearch bool
}

func appendEqCond(conds []string, args []any, column, value string) (outConds []string, outArgs []any) {
	if value == "" {
		return conds, args
	}
	args = append(args, value)
	conds = append(conds, column+"=$"+strconv.Itoa(len(args)))
	return conds, args
}

func buildInterceptWhere(taskID string, filter InterceptApprovalFilter) (interceptWhereQuery, error) {
	conds := []string{}
	args := []any{}
	conds, args = appendEqCond(conds, args, "ip.task_id", taskID)
	conds, args = appendEqCond(conds, args, "ip.status", filter.Status)
	conds, args = appendEqCond(conds, args, approvalDecisionSource, filter.DecisionSource)
	if filter.CreatedFrom != "" {
		args = append(args, filter.CreatedFrom)
		conds = append(conds, "ip.created_at >= $"+strconv.Itoa(len(args))+"::date")
	}
	if filter.CreatedTo != "" {
		args = append(args, filter.CreatedTo)
		conds = append(conds, "ip.created_at < ($"+strconv.Itoa(len(args))+"::date + INTERVAL '1 day')")
	}
	conds, args, hasText, err := appendInterceptSearchCond(conds, args, filter.Search)
	if err != nil {
		return interceptWhereQuery{}, err
	}
	q := interceptWhereQuery{args: args, hasConditions: len(conds) > 0, hasTextSearch: hasText}
	if q.hasConditions {
		q.where = " WHERE " + strings.Join(conds, " AND ")
	}
	return q, nil
}

func appendInterceptSearchCond(conds []string, args []any, raw string) (outConds []string, outArgs []any, hasText bool, err error) {
	search := strings.TrimSpace(raw)
	if search == "" {
		return conds, args, false, nil
	}
	if strings.HasPrefix(search, "#") {
		id, parseErr := strconv.ParseInt(strings.TrimPrefix(search, "#"), 10, 64)
		if parseErr != nil || id <= 0 {
			return nil, nil, false, fmt.Errorf("approval number must be # followed by a positive integer")
		}
		conds, args = appendEqCond(conds, args, "ip.id", strconv.FormatInt(id, 10))
		return conds, args, false, nil
	}
	pattern := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(search)
	args = append(args, "%"+pattern+"%")
	like := "$" + strconv.Itoa(len(args))
	conds = append(conds, `(
      ip.id::text ILIKE `+like+`
      OR ip.conversation_id::text ILIKE `+like+`
      OR COALESCE(ip.task_id, '') ILIKE `+like+`
      OR COALESCE(ip.agent_name, '') ILIKE `+like+`
      OR COALESCE(ip.tool_name, '') ILIKE `+like+`
      OR COALESCE(ip.tool_input::text, '') ILIKE `+like+`
      OR COALESCE(ip.reason, '') ILIKE `+like+`
      OR COALESCE(ip.audit::text, '') ILIKE `+like+`
      OR COALESCE(c.title, '') ILIKE `+like+`
      OR COALESCE(c.agent_key, '') ILIKE `+like+`
      OR COALESCE(t.name, '') ILIKE `+like+`
      OR COALESCE(t.description, '') ILIKE `+like+`
      OR COALESCE(t.goal, '') ILIKE `+like+`
      OR COALESCE(ir.name, '') ILIKE `+like+`
    )`)
	return conds, args, true, nil
}

func (d *DB) fetchInterceptPageRows(wq interceptWhereQuery, size, offset int) (out []InterceptApprovalRow, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	selectClause := approvalRowSelect
	if wq.hasTextSearch {
		selectClause = approvalRowSearchSelect
	}
	limitArg := len(wq.args) + 1
	offsetArg := limitArg + 1
	dataQ := selectClause + wq.where +
		" ORDER BY ip.created_at DESC, ip.id DESC LIMIT $" + strconv.Itoa(limitArg) +
		" OFFSET $" + strconv.Itoa(offsetArg)
	dataArgs := make([]any, 0, len(wq.args)+2)
	dataArgs = append(dataArgs, wq.args...)
	dataArgs = append(dataArgs, size+1, offset)
	rows, err := d.queryBG(dataQ, dataArgs...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInterceptApprovalRows(rows)
}

func (d *DB) listInterceptsPage(taskID string, page, size int, filter InterceptApprovalFilter) (InterceptApprovalPage, error) {
	assert.That(d != nil, "DB must not be nil")
	if page < 1 {
		page = 1
	}
	assert.That(page >= 1, "page number must be at least 1")
	if size <= 0 {
		size = 20
	}
	assert.That(size > 0, "page size must be positive")
	if size > 100 {
		size = 100
	}
	offset := (page - 1) * size
	wq, err := buildInterceptWhere(taskID, filter)
	if err != nil {
		return InterceptApprovalPage{}, err
	}
	out, err := d.fetchInterceptPageRows(wq, size, offset)
	if err != nil {
		return InterceptApprovalPage{}, err
	}
	hasMore := len(out) > size
	if hasMore {
		out = out[:size]
	}
	if !hasMore && (len(out) > 0 || offset == 0) {
		return InterceptApprovalPage{Items: out, Total: offset + len(out)}, nil
	}
	return d.resolveInterceptPageTotal(out, wq, hasMore, offset, size)
}

func (d *DB) resolveInterceptPageTotal(out []InterceptApprovalRow, wq interceptWhereQuery, hasMore bool, offset, size int) (InterceptApprovalPage, error) {
	assert.That(d != nil, "DB must not be nil")
	capLimit := d.interceptCountCap()
	if capLimit < offset+size {
		capLimit = offset + size
	}
	if !wq.hasConditions {
		if est, estErr := d.estimateInterceptTableRows(); estErr == nil && est > int64(capLimit) {
			total := int(est)
			if hasMore && total <= offset+len(out) {
				total = offset + len(out) + 1
			}
			return InterceptApprovalPage{Items: out, Total: total, TotalApproximate: true, HasMore: hasMore}, nil
		}
	}
	countFrom := "FROM intercept_pending ip"
	if wq.hasTextSearch {
		countFrom = approvalRowSearchJoins
	}
	capArg := len(wq.args) + 1
	countArgs := make([]any, 0, len(wq.args)+1)
	countArgs = append(countArgs, wq.args...)
	countArgs = append(countArgs, capLimit+1)
	var counted int
	countQ := "SELECT COUNT(*) FROM (SELECT 1 " + countFrom + wq.where + " LIMIT $" + strconv.Itoa(capArg) + ") s"
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if err := d.queryRowBG(countQ, countArgs...).Scan(&counted); err != nil {
		return InterceptApprovalPage{}, err
	}
	if counted > capLimit {
		return InterceptApprovalPage{Items: out, Total: capLimit, TotalApproximate: true, TotalCapped: true, HasMore: hasMore}, nil
	}
	return InterceptApprovalPage{Items: out, Total: counted, HasMore: hasMore}, nil
}
