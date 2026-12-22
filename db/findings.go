package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/fingerprint"
)

// Finding is a row in the standalone findings table.
type Finding struct {
	ExportCaseID int64
	// LatestRetest is the last completed retest with a verdict. Only the
	// report exports set it.
	LatestRetest          *FindingRetest `json:"-"`
	ExportMemberIDs       []int64
	TrafficCount          int
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	TrafficBindings       []FindingTrafficBinding
	ID                    int64
	TaskID                *int64
	NodeID                *int64
	VulnClass             string
	Name                  string
	Severity              string
	Summary               string
	Evidence              string
	Worker                string
	AssetIDs              []int64
	Location              fingerprint.Location
	Status                string
	Remark                string
	Report                string
	ReportConversationID  *int64 `json:"report_conversation_id,omitempty"`
	CreatedAt             time.Time
	TaskDescription       string
}

// Finding triage states for findings.status.
const (
	FindingPending       = "pending"
	FindingInProgress    = "in_progress"
	FindingConfirmed     = "confirmed"
	FindingResolved      = "resolved"
	FindingFixed         = "fixed"
	FindingFalsePositive = "false_positive"
	FindingIgnored       = "ignored"
	FindingDuplicate     = "duplicate"
	FindingRiskAccepted  = "risk_accepted"
)

// ValidFindingStatus reports if s is an accepted triage state.
func ValidFindingStatus(s string) bool {
	switch s {
	case FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted:
		return true
	}
	return false
}

// Finding severity levels for findings.severity.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// ValidSeverity reports if s is an accepted severity level.
func ValidSeverity(s string) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return true
	}
	return false
}

// MaxFindingRemarkRunes is the maximum rune count allowed for a finding remark.
const MaxFindingRemarkRunes = 2000

// AddFinding inserts a row into the standalone findings table and returns its ID.
func (d *DB) AddFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	aidsJSON := []byte("[]")
	if assetIDs != nil {
		raw, err := json.Marshal(assetIDs)
		if err != nil {
			return 0, err
		}
		assert.That(len(raw) > 0, "marshaled JSON must not be empty")
		aidsJSON = raw
	}
	var tid, nid *int64
	if taskID > 0 {
		tid = &taskID
	}
	if nodeID > 0 {
		nid = &nodeID
	}
	var id int64
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err := d.queryRowBG(
		`INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		tid, nid, vulnclass, name, severity, summary, evidence, worker, string(aidsJSON),
	).Scan(&id)
	return id, err
}

const findingSelectCols = `f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
		f.evidence, f.worker, f.asset_ids, COALESCE(f.status, 'pending'), COALESCE(f.remark, ''), f.created_at,
	       COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
	(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id), f.location`

func scanFindings(rows *sql.Rows) ([]*Finding, error) {
	assert.That(rows != nil, "rows must not be nil")
	var out []*Finding
	for rows.Next() {
		f := &Finding{}
		var aidsJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.Remark, &f.CreatedAt, &f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount, &f.Location); err != nil {
			return nil, err
		}
		unmarshalAssetJSONField("finding.asset_ids", []byte(aidsJSON), &f.AssetIDs)
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListFindings returns the most recent findings joined with task description.
func (d *DB) ListFindings(limit int) (out []*Finding, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if limit <= 0 {
		limit = 500
	}
	assert.That(limit > 0, "query limit must be positive")
	rows, err := d.queryBG(`
		SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		ORDER BY f.created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanFindings(rows)
}

// FindingFilter narrows a paginated findings query.
type FindingFilter struct {
	Severity      string
	Status        string
	VulnClass     string
	TaskID        string
	Query         string
	Sort          string
	TimeDirection string
	From          string
	To            string
	AssetScope    string

	assetIDs  []int64
	assetNone bool
	assetMiss bool
}

func (f FindingFilter) timeOrder() string {
	if f.TimeDirection == "asc" {
		return "ASC"
	}
	return "DESC"
}

// FindingUnassignedTask is the task filter sentinel for findings without a live task.
const FindingUnassignedTask = "__unassigned__"

func (f FindingFilter) where() (clause string, args []any) {
	var conds []string
	conds, args = appendExactFilterConds(conds, args, f)
	conds, args = appendTimeAndTaskConds(conds, args, f)
	conds, args = appendAssetAndQueryConds(conds, args, f)
	if len(conds) == 0 {
		return "", args
	}
	assert.That(len(conds) > 0, "conds must not be empty")
	return " WHERE " + strings.Join(conds, " AND "), args
}

func appendExactFilterConds(conds []string, args []any, f FindingFilter) (outConds []string, outArgs []any) {
	for _, pair := range []struct {
		col string
		val string
	}{
		{"severity", f.Severity},
		{"status", f.Status},
		{"vulnclass", f.VulnClass},
	} {
		if pair.val == "" {
			continue
		}
		args = append(args, pair.val)
		conds = append(conds, fmt.Sprintf("f.%s = $%d", pair.col, len(args)))
	}
	return conds, args
}

func appendTimeAndTaskConds(conds []string, args []any, f FindingFilter) (outConds []string, outArgs []any) {
	if from := strings.TrimSpace(f.From); from != "" {
		if parsed, err := time.Parse(time.RFC3339, from); err == nil {
			args = append(args, parsed)
			conds = append(conds, fmt.Sprintf("f.created_at >= $%d", len(args)))
		}
	}
	if to := strings.TrimSpace(f.To); to != "" {
		if parsed, err := time.Parse(time.RFC3339, to); err == nil {
			args = append(args, parsed)
			conds = append(conds, fmt.Sprintf("f.created_at <= $%d", len(args)))
		}
	}
	if f.TaskID == FindingUnassignedTask {
		conds = append(conds, "(f.task_id IS NULL OR t.id IS NULL)")
	} else if tid, err := strconv.ParseInt(f.TaskID, 10, 64); err == nil && tid > 0 {
		args = append(args, tid)
		conds = append(conds, fmt.Sprintf("f.task_id = $%d", len(args)))
	}
	return conds, args
}

func appendAssetAndQueryConds(conds []string, args []any, f FindingFilter) (outConds []string, outArgs []any) {
	switch {
	case f.assetMiss:
		conds = append(conds, "FALSE")
	case f.assetNone:
		conds = append(conds, `(
			jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0
			OR NOT EXISTS (
				SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v)
				JOIN assets a ON a.id = e.v::bigint
			)
		)`)
	case len(f.assetIDs) > 0:
		args = append(args, assetIDContainments(f.assetIDs))
		conds = append(conds, fmt.Sprintf("f.asset_ids @> ANY($%d::jsonb[])", len(args)))
	}
	if query := strings.TrimSpace(f.Query); query != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
		args = append(args, "%"+escaped+"%")
		placeholder := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(`(
			COALESCE(f.name, '') ILIKE %s ESCAPE '\' OR
			f.vulnclass ILIKE %s ESCAPE '\' OR
			f.summary ILIKE %s ESCAPE '\' OR
			f.evidence ILIKE %s ESCAPE '\' OR
			COALESCE(f.remark, '') ILIKE %s ESCAPE '\' OR
			COALESCE(f.report, '') ILIKE %s ESCAPE '\'
		)`, placeholder, placeholder, placeholder, placeholder, placeholder, placeholder))
	}
	return conds, args
}

// ListFindingsPage returns one 1-based page of findings and the total count.
func (d *DB) ListFindingsPage(f FindingFilter, page, pageSize int) (out []*Finding, total int, err error) {
	assert.That(d != nil, "DB must not be nil")
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	assert.That(pageSize > 0, "page size must be positive")
	scoped, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, err
	}
	where, args := scoped.where()
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if countErr := d.queryRowBG(`SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id`+where, args...).Scan(&total); countErr != nil {
		return nil, 0, countErr
	}
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*Finding{}, total, nil
	}
	order := "f.created_at " + scoped.timeOrder() + ", f.id DESC"
	if scoped.Sort == "severity" {
		order = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, ` + order
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	q := fmt.Sprintf(`
		SELECT %s
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d`, findingSelectCols, where, order, len(args)+1, len(args)+2)
	rows, err := d.queryBG(q, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, err = scanFindings(rows)
	return out, total, err
}

// FindingGroup is one task-level finding bucket in the global findings list.
type FindingGroup struct {
	TaskID          *int64    `json:"task_id"`
	TaskName        string    `json:"task_name"`
	TaskDescription string    `json:"task_description"`
	TaskStatus      string    `json:"task_status"`
	TaskStopReason  string    `json:"task_stop_reason"`
	Count           int       `json:"count"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	LastFoundAt     time.Time `json:"last_found_at"`
}

// ListFindingGroups returns one page of task groups plus group and finding totals.
func (d *DB) ListFindingGroups(f FindingFilter, page, pageSize int) (groups []FindingGroup, groupTotal, findingTotal int, err error) {
	assert.That(d != nil, "DB must not be nil")
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	assert.That(pageSize > 0, "page size must be positive")
	scoped, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, 0, err
	}
	where, args := scoped.where()
	grouped := ` FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` + where +
		` GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued, t.stop_reason`
	countQuery := `SELECT COUNT(*), COALESCE(SUM(finding_count),0) FROM (SELECT COUNT(*) AS finding_count` + grouped + `) grouped_findings`
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if countErr := d.queryRowBG(countQuery, args...).Scan(&groupTotal, &findingTotal); countErr != nil {
		return nil, 0, 0, countErr
	}
	if groupTotal == 0 || page > (groupTotal-1)/pageSize+1 {
		return []FindingGroup{}, groupTotal, findingTotal, nil
	}
	order := "MAX(f.created_at) " + scoped.timeOrder() + ", t.id DESC NULLS LAST"
	if scoped.Sort == "severity" {
		order = `MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, ` + order
	}
	groups, err = d.queryFindingGroupPage(grouped, order, append(append([]any{}, args...), pageSize, (page-1)*pageSize))
	return groups, groupTotal, findingTotal, err
}

func (d *DB) queryFindingGroupPage(grouped, order string, pageArgs []any) (groups []FindingGroup, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(len(pageArgs) >= 2, "length invariant failed: len(pageArgs) >= 2")
	query := fmt.Sprintf(`SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
		CASE
			WHEN t.status IN ('done','failed','timeout') THEN t.status
			WHEN t.queued THEN 'queued'
			WHEN t.paused THEN 'paused'
			ELSE t.status
		END, ''), COALESCE(t.stop_reason,''),
		COUNT(*),
		COUNT(*) FILTER (WHERE f.severity='critical'),
		COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'),
		COUNT(*) FILTER (WHERE f.severity='low'),
		MAX(f.created_at)%s
		ORDER BY %s LIMIT $%d OFFSET $%d`, grouped, order, len(pageArgs)-1, len(pageArgs))
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(query, pageArgs...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	groups = []FindingGroup{}
	for rows.Next() {
		var group FindingGroup
		var taskID sql.NullInt64
		if scanErr := rows.Scan(&taskID, &group.TaskName, &group.TaskDescription, &group.TaskStatus, &group.TaskStopReason, &group.Count,
			&group.Critical, &group.High, &group.Medium, &group.Low, &group.LastFoundAt); scanErr != nil {
			return nil, scanErr
		}
		if taskID.Valid {
			id := taskID.Int64
			group.TaskID = &id
		}
		groups = append(groups, group)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return groups, nil
}

// ErrFindingOriginUnavailable reports that a finding lacks a live task and node.
const ErrFindingOriginUnavailable = sentinelError("finding origin is no longer available")

// AddFindingFollowUpIntent creates a priority-10 follow-up intent and audit row from a live finding.
func (s *ExplorationStore) AddFindingFollowUpIntent(findingID, findingNodeID int64, description string, audit Activity) (int64, Activity, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return 0, Activity{}, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	liveNodeID, anchors, err := loadLiveFindingAnchorsTx(s.db.reqCtx, tx, findingID, findingNodeID, s.expID)
	if err != nil {
		return 0, Activity{}, err
	}
	intentID, err := insertFollowUpIntentNodeTx(s.db.reqCtx, tx, s.expID, findingID, liveNodeID, description, anchors)
	if err != nil {
		return 0, Activity{}, err
	}
	audit, err = insertFollowUpIntentAuditTx(s.db.reqCtx, tx, s.expID, intentID, audit)
	if err != nil {
		return 0, Activity{}, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, Activity{}, commitErr
	}
	assert.That(intentID > 0, "follow-up intent ID must be positive")
	return intentID, audit, nil
}

func loadLiveFindingAnchorsTx(ctx context.Context, tx *sql.Tx, findingID, findingNodeID, expID int64) (liveNodeID int64, anchors []int64, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	err = queryRowTx(ctx, tx, `SELECT n.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id
		JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
		WHERE f.id=$1 AND f.node_id=$2 AND t.exploration_id=$3 AND n.kind='finding'
		FOR SHARE OF f, t, n`, findingID, findingNodeID, expID).Scan(&liveNodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, ErrFindingOriginUnavailable
	}
	if err != nil {
		return 0, nil, err
	}
	rows, err := queryTx(ctx, tx, `SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, liveNodeID)
	if err != nil {
		return 0, nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	anchors, err = scanInt64Column(rows)
	return liveNodeID, anchors, err
}

func insertFollowUpIntentNodeTx(ctx context.Context, tx *sql.Tx, expID, findingID, liveNodeID int64, description string, anchors []int64) (int64, error) {
	assert.That(tx != nil, "transaction must not be nil")
	payload := map[string]any{
		"summary":                description,
		"source_finding_id":      findingID,
		"source_finding_node_id": liveNodeID,
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	var intentID int64
	if err := queryRowTx(ctx, tx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES ($1,'intent',$2,10,'open','human') RETURNING id`, expID, raw).Scan(&intentID); err != nil {
		return 0, err
	}
	if _, err := execTx(ctx, tx, `INSERT INTO exploration_anchors(node_id,asset_id)
		SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2
		ON CONFLICT DO NOTHING`, intentID, liveNodeID); err != nil {
		return 0, err
	}
	if _, err := execTx(ctx, tx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
		VALUES ($1,$2,$3,$4)`, expID, liveNodeID, RelDerivedFrom, intentID); err != nil {
		return 0, err
	}
	return intentID, nil
}

func insertFollowUpIntentAuditTx(ctx context.Context, tx *sql.Tx, expID, intentID int64, audit Activity) (Activity, error) {
	assert.That(tx != nil, "transaction must not be nil")
	audit.NodeID = &intentID
	if summary := strings.TrimSpace(audit.Summary); summary != "" {
		audit.Summary = fmt.Sprintf("%s #%d", summary, intentID)
	} else {
		audit.Summary = ""
	}
	metadata := audit.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	if err := queryRowTx(ctx, tx, `
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14)
RETURNING id, created_at`, expID, audit.NodeID, utf8Clean(audit.Worker), utf8Clean(audit.Kind), utf8Clean(audit.Tool), utf8Clean(audit.ToolUseID), audit.IsError,
		utf8Clean(audit.Summary), utf8Clean(audit.Detail), metadata, audit.InputTokens, audit.OutputTokens, audit.CacheReadTokens, audit.CacheWriteTokens).
		Scan(&audit.ID, &audit.CreatedAt); err != nil {
		return Activity{}, err
	}
	audit.Metadata = metadata
	return audit, nil
}

// ListFindingsForExport returns full findings with report text for export.
func (d *DB) ListFindingsForExport(f FindingFilter, ids []int64) (out []*Finding, err error) {
	assert.That(d != nil, "DB must not be nil")
	const order = `ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC`
	cols := findingSelectCols + `, COALESCE(f.report, '')`
	q, args, err := d.buildExportFindingsQuery(f, ids, cols, order)
	if err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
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
	for rows.Next() {
		item := &Finding{}
		var aidsJSON string
		if scanErr := rows.Scan(&item.ID, &item.TaskID, &item.NodeID, &item.VulnClass, &item.Name, &item.Severity,
			&item.Summary, &item.Evidence, &item.Worker, &aidsJSON, &item.Status, &item.Remark, &item.CreatedAt,
			&item.TaskDescription, &item.EvidenceVersion, &item.ReportEvidenceVersion, &item.TrafficCount, &item.Location, &item.Report); scanErr != nil {
			return nil, scanErr
		}
		unmarshalAssetJSONField("export_finding.asset_ids", []byte(aidsJSON), &item.AssetIDs)
		out = append(out, item)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

func (d *DB) buildExportFindingsQuery(f FindingFilter, ids []int64, cols, order string) (query string, args []any, err error) {
	assert.That(d != nil, "DB must not be nil")
	if len(ids) > 0 {
		ph := make([]string, len(ids))
		args = make([]any, 0, len(ids))
		for i, id := range ids {
			ph[i] = fmt.Sprintf("$%d", i+1)
			args = append(args, id)
		}
		return `SELECT ` + cols + ` FROM findings f LEFT JOIN tasks t ON f.task_id = t.id WHERE f.id IN (` + strings.Join(ph, ",") + `) ` + order, args, nil
	}
	scoped, err := d.applyAssetScope(f)
	if err != nil {
		return "", nil, err
	}
	where, wargs := scoped.where()
	return `SELECT ` + cols + ` FROM findings f LEFT JOIN tasks t ON f.task_id = t.id` + where + ` ` + order, wargs, nil
}

// FindingStats holds global finding counts, vulnerability classes, and task options.
type FindingStats struct {
	Distinct    *FindingDistinctStats `json:"distinct,omitempty"`
	Total       int                   `json:"total"`
	Pending     int                   `json:"pending"`
	Critical    int                   `json:"critical"`
	High        int                   `json:"high"`
	Medium      int                   `json:"medium"`
	Low         int                   `json:"low"`
	VulnClasses []string              `json:"vulnclasses"`
	Tasks       []FindingTaskOption   `json:"tasks"`
}

// FindingTaskOption holds one task entry in the finding task filter list.
type FindingTaskOption struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// FindingStats returns global finding counts, sorted vulnerability classes, and task options.
func (d *DB) FindingStats() (*FindingStats, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	st := &FindingStats{VulnClasses: []string{}, Tasks: []FindingTaskOption{}}
	if err := d.queryRowBG(`SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE status = 'pending'),
		COUNT(*) FILTER (WHERE severity = 'critical'),
		COUNT(*) FILTER (WHERE severity = 'high'),
		COUNT(*) FILTER (WHERE severity = 'medium'),
		COUNT(*) FILTER (WHERE severity = 'low')
		FROM findings`).Scan(&st.Total, &st.Pending, &st.Critical, &st.High, &st.Medium, &st.Low); err != nil {
		return nil, err
	}
	classes, err := d.loadFindingVulnClasses()
	if err != nil {
		return nil, err
	}
	st.VulnClasses = classes
	tasks, err := d.loadFindingTaskOptions()
	if err != nil {
		return nil, err
	}
	st.Tasks = tasks
	if mergeErr := d.mergeArchivedFindingStats(st); mergeErr != nil {
		return nil, mergeErr
	}
	return st, nil
}

func (d *DB) loadFindingVulnClasses() (classes []string, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT DISTINCT vulnclass FROM findings WHERE vulnclass <> '' ORDER BY vulnclass`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	classes = []string{}
	for rows.Next() {
		var vc string
		if scanErr := rows.Scan(&vc); scanErr != nil {
			return nil, scanErr
		}
		classes = append(classes, vc)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return classes, nil
}

func (d *DB) loadFindingTaskOptions() (tasks []FindingTaskOption, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*)
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.task_id IS NOT NULL
		GROUP BY f.task_id, t.name, t.description
		ORDER BY MAX(f.created_at) DESC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	tasks = []FindingTaskOption{}
	for rows.Next() {
		var opt FindingTaskOption
		if scanErr := rows.Scan(&opt.ID, &opt.Name, &opt.Description, &opt.Count); scanErr != nil {
			return nil, scanErr
		}
		tasks = append(tasks, opt)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return tasks, nil
}

func (d *DB) mergeArchivedFindingStats(st *FindingStats) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(st != nil, "st must not be nil")
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return err
	}
	vulnclasses := make(map[string]bool, len(st.VulnClasses))
	for _, vulnclass := range st.VulnClasses {
		vulnclasses[vulnclass] = true
	}
	for _, aggregate := range archived {
		cold := aggregate.FindingStats
		st.Total += cold.Total
		st.Pending += cold.Pending
		st.Critical += cold.Critical
		st.High += cold.High
		st.Medium += cold.Medium
		st.Low += cold.Low
		for _, vulnclass := range cold.VulnClasses {
			if vulnclass != "" {
				vulnclasses[vulnclass] = true
			}
		}
	}
	st.VulnClasses = st.VulnClasses[:0]
	for vulnclass := range vulnclasses {
		st.VulnClasses = append(st.VulnClasses, vulnclass)
	}
	sort.Strings(st.VulnClasses)
	return nil
}

// FilteredFindingStats returns filtered hot finding counts alongside global filter options.
func (d *DB) FilteredFindingStats(filter FindingFilter) (*FindingStats, error) {
	assert.That(d != nil, "DB must not be nil")
	st, err := d.FindingStats()
	if err != nil {
		return nil, err
	}
	scoped, err := d.applyAssetScope(filter)
	if err != nil {
		return nil, err
	}
	where, args := scoped.where()
	st.Distinct = new(FindingDistinctStats)
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.queryRowBG(`SELECT COUNT(*),
		COUNT(*) FILTER (WHERE f.status='pending'),
		COUNT(*) FILTER (WHERE f.severity='critical'),
		COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'),
		COUNT(*) FILTER (WHERE f.severity='low'),
		COUNT(DISTINCT CASE WHEN m.case_id IS NULL THEN 'f:'||f.id ELSE 'c:'||m.case_id END)
		FROM findings f LEFT JOIN tasks t ON t.id=f.task_id
		LEFT JOIN finding_case_members m ON m.finding_id=f.id`+where, args...).Scan(
		&st.Total, &st.Pending, &st.Critical, &st.High, &st.Medium, &st.Low, &st.Distinct.Total)
	if err != nil {
		return nil, err
	}
	st.Distinct.Reports = st.Total
	st.Distinct.Critical, st.Distinct.High = st.Critical, st.High
	st.Distinct.Medium, st.Distinct.Low = st.Medium, st.Low
	st.Distinct.Unassessed = st.Total - st.Critical - st.High - st.Medium - st.Low
	return st, nil
}

// GetFinding returns one finding row with full Markdown report, or nil when absent.
func (d *DB) GetFinding(id int64) (*Finding, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	f := &Finding{}
	var aidsJSON string
	var reportConv sql.NullInt64
	err := d.queryRowBG(`SELECT `+findingSelectCols+`, COALESCE(f.report, ''), f.report_conversation_id
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.id = $1`, id).Scan(
		&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
		&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.Remark, &f.CreatedAt,
		&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount, &f.Location, &f.Report, &reportConv)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	unmarshalAssetJSONField("get_finding.asset_ids", []byte(aidsJSON), &f.AssetIDs)
	if reportConv.Valid {
		f.ReportConversationID = &reportConv.Int64
	}
	if f.ReportConversationID == nil && strings.TrimSpace(f.Report) != "" {
		if resolved, resolveErr := d.ResolveFindingReportConversation(f.ID); resolveErr == nil {
			f.ReportConversationID = resolved
		}
	}
	return f, nil
}

// SetFindingReportConversationID links a finding to its report conversation ID.
func (d *DB) SetFindingReportConversationID(findingID, conversationID int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE findings SET report_conversation_id=$2 WHERE id=$1`, findingID, conversationID)
	return err
}

// ResolveFindingReportConversation finds and stores an unlinked report conversation ID.
func (d *DB) ResolveFindingReportConversation(findingID int64) (*int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var id int64
	err := d.queryRowBG(`SELECT c.id FROM conversations c
	JOIN conversation_activities a ON a.conversation_id=c.id
	WHERE c.agent_key='reporter' AND (
	 c.title = 'Finding report · finding#' || $1::text OR
	 c.title ILIKE '%finding#' || $1::text || '%' OR
	 a.detail ILIKE '%finding_id=' || $1::text || '%' OR
	 a.detail ILIKE '%"finding_id":' || $1::text || '%'
	)
	ORDER BY CASE WHEN EXISTS (
		SELECT 1 FROM conversation_activities r
		WHERE r.conversation_id=c.id AND (r.tool='update_finding_report' OR r.summary ILIKE 'finding % report updated%')
	) THEN 0 ELSE 1 END,
	c.created_at ASC, c.id ASC LIMIT 1`, findingID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if setErr := d.SetFindingReportConversationID(findingID, id); setErr != nil {
		return nil, setErr
	}
	return &id, nil
}

// DeleteFinding removes one finding row and its exploration node atomically.
func (d *DB) DeleteFinding(id int64) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	tx, err := d.BeginEvidenceTx(d.reqCtx)
	if err != nil {
		return 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := LockFindingEvidenceTx(d.reqCtx, tx, id, nil); lockErr != nil {
		if errors.Is(lockErr, ErrFindingNotFound) {
			return 0, tx.Commit()
		}
		return 0, lockErr
	}
	var nodeID sql.NullInt64
	if scanErr := queryRowTx(d.reqCtx, tx, `DELETE FROM findings WHERE id=$1 RETURNING node_id`, id).Scan(&nodeID); scanErr != nil {
		return 0, scanErr
	}
	if nodeID.Valid {
		if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'`, nodeID.Int64); delErr != nil {
			return 0, delErr
		}
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, commitErr
	}
	return 1, nil
}

// DeleteFindings deletes findings by explicit ID list or by filter atomically.
func (d *DB) DeleteFindings(ctx context.Context, f FindingFilter, ids []int64) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	scoped, uniqueIDs, empty, err := d.prepareDeleteFindingsScope(ctx, f, ids)
	if err != nil || empty {
		return 0, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	targetIDs, taskIDs, err := selectDeleteFindingTargetsTx(ctx, tx, scoped, uniqueIDs)
	if err != nil || len(targetIDs) == 0 {
		if err != nil {
			return 0, err
		}
		return 0, tx.Commit()
	}
	for _, tid := range taskIDs {
		if lockErr := lockTaskEvidenceTxCtx(ctx, tx, tid); lockErr != nil {
			return 0, lockErr
		}
	}
	if lockErr := lockFindingsForUpdateTx(ctx, tx, targetIDs); lockErr != nil {
		return 0, lockErr
	}
	deleted, nodeIDs, err := deleteTargetFindingsTx(ctx, tx, targetIDs)
	if err != nil {
		return 0, err
	}
	if len(nodeIDs) > 0 {
		if _, delErr := tx.ExecContext(ctx, `DELETE FROM exploration_nodes WHERE id = ANY($1::bigint[]) AND kind='finding'`, nodeIDs); delErr != nil {
			return 0, delErr
		}
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, commitErr
	}
	return deleted, nil
}

func (d *DB) prepareDeleteFindingsScope(ctx context.Context, f FindingFilter, ids []int64) (scoped FindingFilter, uniqueIDs []int64, empty bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if len(ids) > 0 {
		seen := make(map[int64]struct{}, len(ids))
		for _, id := range ids {
			if id <= 0 {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			uniqueIDs = append(uniqueIDs, id)
		}
		return scoped, uniqueIDs, len(uniqueIDs) == 0, nil
	}
	scoped, err = d.applyAssetScopeCtx(ctx, f)
	return scoped, nil, false, err
}

func findingDeleteTargetsQuery(where string) string {
	var b strings.Builder
	b.WriteString(`SELECT f.id, f.task_id FROM findings f LEFT JOIN tasks t ON f.task_id = t.id`)
	b.WriteString(where)
	b.WriteString(` ORDER BY f.id ASC`)
	return b.String()
}

func selectDeleteFindingTargetsTx(ctx context.Context, tx *sql.Tx, scoped FindingFilter, uniqueIDs []int64) (targetIDs, taskIDs []int64, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var rows *sql.Rows
	if len(uniqueIDs) > 0 {
		rows, err = tx.QueryContext(ctx, `SELECT f.id, f.task_id FROM findings f WHERE f.id = ANY($1::bigint[]) ORDER BY f.id ASC`, uniqueIDs)
	} else {
		where, args := scoped.where()
		rows, err = tx.QueryContext(ctx, findingDeleteTargetsQuery(where), args...)
	}
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	taskSet := map[int64]struct{}{}
	for rows.Next() {
		var id int64
		var taskID sql.NullInt64
		if scanErr := rows.Scan(&id, &taskID); scanErr != nil {
			return nil, nil, scanErr
		}
		targetIDs = append(targetIDs, id)
		if taskID.Valid && taskID.Int64 > 0 {
			taskSet[taskID.Int64] = struct{}{}
		}
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, nil, rowErr
	}
	taskIDs = make([]int64, 0, len(taskSet))
	for tid := range taskSet {
		taskIDs = append(taskIDs, tid)
	}
	sort.Slice(taskIDs, func(i, j int) bool { return taskIDs[i] < taskIDs[j] })
	return targetIDs, taskIDs, nil
}

func lockFindingsForUpdateTx(ctx context.Context, tx *sql.Tx, targetIDs []int64) (err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, `SELECT id FROM findings WHERE id = ANY($1::bigint[]) ORDER BY id ASC FOR UPDATE`, targetIDs)
	if err != nil {
		return err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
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
	}
	return rows.Err()
}

func deleteTargetFindingsTx(ctx context.Context, tx *sql.Tx, targetIDs []int64) (deleted int64, nodeIDs []int64, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, `DELETE FROM findings WHERE id = ANY($1::bigint[]) RETURNING node_id`, targetIDs)
	if err != nil {
		return 0, nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var nodeID sql.NullInt64
		if scanErr := rows.Scan(&nodeID); scanErr != nil {
			return 0, nil, scanErr
		}
		deleted++
		if nodeID.Valid {
			nodeIDs = append(nodeIDs, nodeID.Int64)
		}
	}
	if rowErr := rows.Err(); rowErr != nil {
		return 0, nil, rowErr
	}
	return deleted, nodeIDs, nil
}

// DeleteFindingsByTask deletes all standalone findings rows for a task.
func (d *DB) DeleteFindingsByTask(taskID int64) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`DELETE FROM findings WHERE task_id=$1`, taskID)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// SetFindingStatus updates one finding triage state without a push event.
func (d *DB) SetFindingStatus(id int64, status string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`UPDATE findings SET status=$1 WHERE id=$2`, status, id)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// SetFindingReportByNodeID sets the Markdown report on the finding for nodeID.
func (d *DB) SetFindingReportByNodeID(nodeID int64, report string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.SetFindingReportVersionByNodeID(d.reqCtx, nodeID, report, nil)
}

func (d *DB) setFindingCol(id int64, col, jsonKey, val string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(col != "", "precondition failed: col != ''")
	assert.That(jsonKey != "", "precondition failed: jsonKey != ''")
	var nodeID *int64
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err := d.queryRowBG(`UPDATE findings SET `+col+`=$1 WHERE id=$2 RETURNING node_id`, val, id).Scan(&nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if nodeID != nil {
		if _, syncErr := d.execBG(`UPDATE exploration_nodes
			SET payload = jsonb_set(payload, '{`+jsonKey+`}', to_jsonb($1::text))
			WHERE id = $2`, val, *nodeID); syncErr != nil {
			log.Printf("[findings] best-effort sync %s to node %d failed: %v", jsonKey, *nodeID, syncErr)
		}
	}
	return 1, nil
}

// SetFindingSeverity updates one finding severity and mirrors it to its node.
func (d *DB) SetFindingSeverity(id int64, severity string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.setFindingCol(id, "severity", "severity", severity)
}

// SetFindingName updates one finding name and mirrors it to its node.
func (d *DB) SetFindingName(id int64, name string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.setFindingCol(id, "name", "name", name)
}

// SetFindingVulnClass updates one finding vulnerability class and mirrors it to its node.
func (d *DB) SetFindingVulnClass(id int64, vulnclass string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.setFindingCol(id, "vulnclass", "vulnclass", vulnclass)
}

// SetFindingSummary updates one finding summary and mirrors it to its node.
func (d *DB) SetFindingSummary(id int64, summary string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.setFindingCol(id, "summary", "summary", summary)
}

// SetFindingEvidence updates one finding evidence text on the findings table.
func (d *DB) SetFindingEvidence(id int64, evidence string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`UPDATE findings SET evidence=$1 WHERE id=$2`, evidence, id)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// SetFindingReport updates one finding report and aligns its report evidence version.
func (d *DB) SetFindingReport(id int64, report string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`UPDATE findings SET report=$1, report_evidence_version=evidence_version WHERE id=$2`, report, id)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// SetFindingRemark updates one finding manual remark.
func (d *DB) SetFindingRemark(id int64, remark string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	remark = strings.TrimSpace(remark)
	if utf8.RuneCountInString(remark) > MaxFindingRemarkRunes {
		return 0, fmt.Errorf("notes must be %d characters or fewer", MaxFindingRemarkRunes)
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`UPDATE findings SET remark=$1 WHERE id=$2`, remark, id)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// FindingMeta holds standalone finding metadata keyed by exploration node ID.
type FindingMeta struct {
	TrafficCount int
	ID           int64
	Status       string
	Remark       string
	Evidence     string
	AssetIDs     []int64
}

// FindingMetaByNodeID returns standalone finding metadata for a task via the asset store.
func (s *AssetStore) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	return s.db.FindingMetaByNodeID(taskID)
}

// FindingMetaByNodeID maps finding node IDs of a task to standalone finding metadata.
func (d *DB) FindingMetaByNodeID(taskID int64) (out map[int64]FindingMeta, err error) {
	assert.That(d != nil, "DB must not be nil")
	out = map[int64]FindingMeta{}
	if taskID <= 0 {
		return out, nil
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT node_id, id, COALESCE(status,'pending'), COALESCE(remark,''), COALESCE(evidence,''), asset_ids, (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id) FROM findings
		WHERE task_id=$1 AND node_id IS NOT NULL`, taskID)
	if err != nil {
		return out, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var nid int64
		var m FindingMeta
		var aidsJSON string
		if scanErr := rows.Scan(&nid, &m.ID, &m.Status, &m.Remark, &m.Evidence, &aidsJSON, &m.TrafficCount); scanErr != nil {
			return out, scanErr
		}
		unmarshalAssetJSONField("finding_meta.asset_ids", []byte(aidsJSON), &m.AssetIDs)
		out[nid] = m
	}
	if rowErr := rows.Err(); rowErr != nil {
		return out, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}
