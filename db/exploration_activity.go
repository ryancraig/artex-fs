package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// Activity is one recorded worker step in an exploration.
type Activity struct {
	ID               int64           `json:"id"`
	NodeID           *int64          `json:"node_id,omitempty"`
	Worker           string          `json:"worker,omitempty"`
	Kind             string          `json:"kind,omitempty"`
	Tool             string          `json:"tool,omitempty"`
	ToolUseID        string          `json:"tool_use_id,omitempty"`
	IsError          bool            `json:"is_error"`
	Summary          string          `json:"summary,omitempty"`
	Detail           string          `json:"-"`
	Metadata         json.RawMessage `json:"metadata,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	InputTokens      *int            `json:"input_tokens,omitempty"`
	OutputTokens     *int            `json:"output_tokens,omitempty"`
	CacheReadTokens  *int            `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int            `json:"cache_write_tokens,omitempty"`
	SourceTaskID     int64           `json:"source_task_id,omitempty"`
	Inherited        bool            `json:"inherited,omitempty"`
	MainSeg          *int            `json:"main_seg,omitempty"`
}

// TokenUsage holds summed token counts for one worker or exploration.
type TokenUsage struct {
	Worker           string `json:"worker"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

func (u *TokenUsage) add(other TokenUsage) {
	u.InputTokens += other.InputTokens
	u.OutputTokens += other.OutputTokens
	u.CacheReadTokens += other.CacheReadTokens
	u.CacheWriteTokens += other.CacheWriteTokens
}

// SessionTokenUsage holds completed-run token totals for one session key.
type SessionTokenUsage struct {
	Session          string `json:"session"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// DailyTokenBucket holds one UTC day of global token totals.
type DailyTokenBucket struct {
	Day             string `json:"day"`
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

// GoalCounts holds total and met goal counts for one exploration.
type GoalCounts struct{ Total, Met int }

// FindingSeverityCounts holds finding counts by severity level.
type FindingSeverityCounts struct{ Critical, High, Medium, Low int }

// TaskListMetrics holds summary counts for one task list row.
type TaskListMetrics struct {
	Tokens         TokenUsage
	LastActivity   int64
	Goals          GoalCounts
	RunningIntents int
	Findings       FindingSeverityCounts
}

// TokenDailyAll returns UTC daily token totals for the past days across all explorations.
func (d *DB) TokenDailyAll(days int) (out []DailyTokenBucket, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if days <= 0 {
		days = 30
	}
	rows, err := d.queryBG(`
		SELECT TO_CHAR(DATE_TRUNC('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
		       COALESCE(SUM(input_tokens), 0),
		       COALESCE(SUM(output_tokens), 0),
		       COALESCE(SUM(cache_read_tokens), 0)
		FROM activity
		WHERE kind = 'result'
		  AND created_at >= NOW() - ($1 * INTERVAL '1 day')
		GROUP BY day
		ORDER BY day`, days)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var b DailyTokenBucket
		if err := rows.Scan(&b.Day, &b.InputTokens, &b.OutputTokens, &b.CacheReadTokens); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return out, rows.Err()
}

// AppendActivity inserts one activity record and returns its ID.
func (s *ExplorationStore) AppendActivity(a Activity) (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	metadata := a.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	var id int64
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14,$15)
RETURNING id`, s.expID, a.NodeID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError, utf8Clean(a.Summary), utf8Clean(a.Detail),
		metadata, a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens, a.MainSeg).Scan(&id)
	return id, err
}

// ExplorationDiag returns diagnostic counts for one exploration ID.
func (d *DB) ExplorationDiag(expID int64) (expExists bool, taskRefs int, maxExpID int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.queryRowBG(`SELECT
		EXISTS(SELECT 1 FROM explorations WHERE id=$1),
		(SELECT COUNT(*) FROM tasks WHERE exploration_id=$1),
		COALESCE((SELECT MAX(id) FROM explorations),0)`, expID).Scan(&expExists, &taskRefs, &maxExpID)
	return expExists, taskRefs, maxExpID, err
}

// TokenTotal returns summed result-row tokens for this exploration.
func (s *ExplorationStore) TokenTotal() (TokenUsage, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var u TokenUsage
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE exploration_id=$1 AND kind='result'`, s.expID).
		Scan(&u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
	return u, err
}

// TokenTotalsAll returns summed result-row tokens grouped by exploration ID.
func (d *DB) TokenTotalsAll() (out map[int64]TokenUsage, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT exploration_id,
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE kind='result' GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[int64]TokenUsage{}
	for rows.Next() {
		var eid int64
		var u TokenUsage
		if err := rows.Scan(&eid, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
			return nil, err
		}
		out[eid] = u
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// LastActivityAll returns the latest activity epoch timestamp per exploration ID.
func (d *DB) LastActivityAll() (out map[int64]int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT exploration_id, EXTRACT(EPOCH FROM MAX(created_at))::bigint FROM activity GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInt64PairMap(rows)
}

const taskListMetricsAllQuery = `
		SELECT task.exploration_id,
		       COALESCE(token_metrics.input_tokens,0),
		       COALESCE(token_metrics.output_tokens,0),
		       COALESCE(token_metrics.cache_read_tokens,0),
		       COALESCE(token_metrics.cache_write_tokens,0),
		       COALESCE(latest_activity.created_at,0),
		       COALESCE(goal_metrics.total,0),
		       COALESCE(goal_metrics.met,0),
		       COALESCE(intent_metrics.running,0),
		       COALESCE(finding_metrics.critical,0),
		       COALESCE(finding_metrics.high,0),
		       COALESCE(finding_metrics.medium,0),
		       COALESCE(finding_metrics.low,0)
		FROM tasks task
		LEFT JOIN LATERAL (
			SELECT SUM(input_tokens) AS input_tokens,
			       SUM(output_tokens) AS output_tokens,
			       SUM(cache_read_tokens) AS cache_read_tokens,
			       SUM(cache_write_tokens) AS cache_write_tokens
			FROM activity
			WHERE exploration_id=task.exploration_id AND kind='result'
		) token_metrics ON true
		LEFT JOIN LATERAL (
			SELECT EXTRACT(EPOCH FROM created_at)::bigint AS created_at
			FROM activity
			WHERE exploration_id=task.exploration_id
			ORDER BY created_at DESC
			LIMIT 1
		) latest_activity ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS total,
			       COUNT(*) FILTER (WHERE state='met') AS met
			FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='goal'
		) goal_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS running
			FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='intent' AND state='running'
		) intent_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) FILTER (WHERE severity='critical') AS critical,
			       COUNT(*) FILTER (WHERE severity='high')     AS high,
			       COUNT(*) FILTER (WHERE severity='medium')   AS medium,
			       COUNT(*) FILTER (WHERE severity='low')      AS low
			FROM findings
			WHERE task_id=task.id
		) finding_metrics ON true
		WHERE task.deleted_at IS NULL`

// TaskListMetricsAll returns summary metrics for every active task.
func (d *DB) TaskListMetricsAll() (out map[int64]TaskListMetrics, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(taskListMetricsAllQuery)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[int64]TaskListMetrics{}
	for rows.Next() {
		var explorationID int64
		var metrics TaskListMetrics
		if err := rows.Scan(
			&explorationID,
			&metrics.Tokens.InputTokens,
			&metrics.Tokens.OutputTokens,
			&metrics.Tokens.CacheReadTokens,
			&metrics.Tokens.CacheWriteTokens,
			&metrics.LastActivity,
			&metrics.Goals.Total,
			&metrics.Goals.Met,
			&metrics.RunningIntents,
			&metrics.Findings.Critical,
			&metrics.Findings.High,
			&metrics.Findings.Medium,
			&metrics.Findings.Low,
		); err != nil {
			return nil, err
		}
		out[explorationID] = metrics
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// GoalCountsAll returns total and met goal counts grouped by exploration ID.
func (d *DB) GoalCountsAll() (out map[int64]GoalCounts, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
		SELECT exploration_id,
		       COUNT(*) AS total,
		       COUNT(*) FILTER (WHERE state = 'met') AS met
		FROM exploration_nodes
		WHERE kind = 'goal'
		GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[int64]GoalCounts{}
	for rows.Next() {
		var eid int64
		var gc GoalCounts
		if err := rows.Scan(&eid, &gc.Total, &gc.Met); err != nil {
			return nil, err
		}
		out[eid] = gc
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// TokenStatsByWorker returns summed result-row tokens grouped by worker.
func (s *ExplorationStore) TokenStatsByWorker() (out []TokenUsage, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT COALESCE(worker,''),
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE exploration_id=$1 AND kind='result'
	GROUP BY worker ORDER BY worker`, s.expID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []TokenUsage{}
	for rows.Next() {
		var u TokenUsage
		if err := rows.Scan(&u.Worker, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// TokenStatsBySession returns summed result-row tokens grouped by session key.
func (s *ExplorationStore) TokenStatsBySession() (out []SessionTokenUsage, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT
		CASE
			WHEN COALESCE(a.worker,'')='mainagent' THEN 'main:' || COALESCE(a.main_seg,0)::text
			WHEN COALESCE(a.worker,'')='planner' THEN 'plan'
			WHEN n.id IS NOT NULL THEN 'intent:' || n.id::text
			ELSE ''
		END AS session_key,
		COALESCE(SUM(a.input_tokens),0), COALESCE(SUM(a.output_tokens),0),
		COALESCE(SUM(a.cache_read_tokens),0), COALESCE(SUM(a.cache_write_tokens),0)
	FROM activity a
	LEFT JOIN exploration_nodes n
	  ON n.id=a.node_id AND n.exploration_id=a.exploration_id AND n.kind='intent'
	WHERE a.exploration_id=$1 AND a.kind='result'
	  AND (COALESCE(a.worker,'') IN ('mainagent','planner') OR n.id IS NOT NULL)
	GROUP BY session_key
	ORDER BY session_key`, s.expID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []SessionTokenUsage{}
	for rows.Next() {
		var u SessionTokenUsage
		if err := rows.Scan(&u.Session, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

const activitySummaryCols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg`

func scanActivityRows(rows *sql.Rows, sinceID int64) ([]Activity, int64, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := []Activity{}
	cursor := sinceID
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.Metadata, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens, &a.MainSeg); err != nil {
			return nil, sinceID, err
		}
		if a.ID > cursor {
			cursor = a.ID
		}
		out = append(out, a)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, cursor, rows.Err()
}

func scanTerminalActivityRows(rows *sql.Rows, sinceID int64) ([]Activity, int64, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := []Activity{}
	cursor := sinceID
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, sinceID, err
		}
		if a.ID > cursor {
			cursor = a.ID
		}
		out = append(out, a)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, cursor, rows.Err()
}

func reverseActivities(desc []Activity, limit int) ([]Activity, bool) {
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, hasMore
}

// ActivityList returns activity steps after sinceID and the new cursor.
func (s *ExplorationStore) ActivityList(nodeID *int64, sinceID int64, limit int) (out []Activity, cursor int64, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 300
	}
	assert.That(limit > 0, "query limit must be positive")
	var rows *sql.Rows
	if nodeID != nil {
		rows, err = s.db.queryBG(`SELECT `+activitySummaryCols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND id>$3 ORDER BY id LIMIT $4`, s.expID, *nodeID, sinceID, limit)
	} else {
		rows, err = s.db.queryBG(`SELECT `+activitySummaryCols+`
FROM activity WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT $3`, s.expID, sinceID, limit)
	}
	if err != nil {
		return nil, sinceID, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanActivityRows(rows, sinceID)
}

// ActivityListForTerminalIntent returns inherited steps after sinceID for one terminal intent.
func (s *ExplorationStore) ActivityListForTerminalIntent(nodeID, sinceID int64, limit int) (out []Activity, cursor int64, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 300
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
		a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND a.id>$3
	  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id LIMIT $4`, s.expID, nodeID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTerminalActivityRows(rows, sinceID)
}

// ActivitySessionFilter selects one session slice within an exploration activity stream.
type ActivitySessionFilter struct {
	Worker  string
	NodeID  *int64
	Main    bool
	MainSeg *int
}

func (f ActivitySessionFilter) cond(argStart int) (clause string, args []any) {
	switch {
	case f.NodeID != nil:
		return fmt.Sprintf(" AND node_id=$%d", argStart), []any{*f.NodeID}
	case f.Main:
		seg := 0
		if f.MainSeg != nil {
			seg = *f.MainSeg
		}
		if seg == 0 {
			return " AND worker='mainagent' AND COALESCE(main_seg,0)=0", nil
		}
		return fmt.Sprintf(" AND worker='mainagent' AND main_seg=$%d", argStart), []any{seg}
	case f.Worker != "":
		return fmt.Sprintf(" AND worker=$%d", argStart), []any{f.Worker}
	default:
		return "", nil
	}
}

// ActivityPage returns one reverse-paginated slice of steps in oldest-first ID order.
func (s *ExplorationStore) ActivityPage(f ActivitySessionFilter, before int64, limit int) (out []Activity, hasMore bool, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 200
	}
	assert.That(limit > 0, "query limit must be positive")
	args := []any{s.expID}
	cond, cargs := f.cond(len(args) + 1)
	args = append(args, cargs...)
	beforeArg := len(args) + 1
	args = append(args, before)
	limitArg := len(args) + 1
	args = append(args, limit+1)
	q := fmt.Sprintf(`SELECT `+activitySummaryCols+`
FROM activity WHERE exploration_id=$1%s AND ($%d <= 0 OR id < $%d)
ORDER BY id DESC LIMIT $%d`, cond, beforeArg, beforeArg, limitArg)
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(q, args...)
	if err != nil {
		return nil, false, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	desc, _, err := scanActivityRows(rows, 0)
	if err != nil {
		return nil, false, err
	}
	out, hasMore = reverseActivities(desc, limit)
	return out, hasMore, nil
}

// ActivityPageForTerminalIntent returns one reverse-paginated slice for one terminal intent.
func (s *ExplorationStore) ActivityPageForTerminalIntent(nodeID, before int64, limit int) (out []Activity, hasMore bool, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 200
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
		a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2
	  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND ($3 <= 0 OR a.id < $3)
	ORDER BY a.id DESC LIMIT $4`, s.expID, nodeID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	desc, _, err := scanTerminalActivityRows(rows, 0)
	if err != nil {
		return nil, false, err
	}
	out, hasMore = reverseActivities(desc, limit)
	return out, hasMore, nil
}

// ActivityMaxID returns the highest activity ID in this exploration, or 0 if none exists.
func (s *ExplorationStore) ActivityMaxID() (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var maxID sql.NullInt64
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT MAX(id) FROM activity WHERE exploration_id=$1`, s.expID).Scan(&maxID)
	if err != nil {
		return 0, err
	}
	return maxID.Int64, nil
}

// MainSession is one main-agent conversation segment of a task.
type MainSession struct {
	Seq       int       `json:"seq"`
	CreatedAt time.Time `json:"created_at"`
}

// CurrentMainSeg returns the highest main-session segment number, or 0.
func (s *ExplorationStore) CurrentMainSeg() (int, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var seg int
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT COALESCE(MAX(seq),0) FROM main_sessions WHERE exploration_id=$1`, s.expID).Scan(&seg)
	return seg, err
}

// ListMainSessions returns all main-session segments newest-first, plus segment 0.
func (s *ExplorationStore) ListMainSessions() (out []MainSession, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT seq, created_at FROM main_sessions WHERE exploration_id=$1 ORDER BY seq DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []MainSession{}
	for rows.Next() {
		var m MainSession
		if err := rows.Scan(&m.Seq, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out = append(out, MainSession{Seq: 0})
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// NewMainSession inserts and returns the next main-session segment.
func (s *ExplorationStore) NewMainSession() (MainSession, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var m MainSession
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`
INSERT INTO main_sessions(exploration_id, seq)
VALUES ($1, COALESCE((SELECT MAX(seq) FROM main_sessions WHERE exploration_id=$1),0)+1)
RETURNING seq, created_at`, s.expID).Scan(&m.Seq, &m.CreatedAt)
	return m, err
}

// ActivityDetail returns the full detail text for one activity step.
func (s *ExplorationStore) ActivityDetail(id int64) (string, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var d sql.NullString
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT detail FROM activity WHERE id=$1 AND exploration_id=$2`, id, s.expID).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return d.String, err
}

const traceCols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,'')`

func scanTrace(rows *sql.Rows) ([]Activity, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// ActivityTrace returns action and result step summaries for one node.
func (s *ExplorationStore) ActivityTrace(nodeID int64, limit int) (out []Activity, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 500
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
ORDER BY id LIMIT $3`, s.expID, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTrace(rows)
}

// ActivityTraceForTerminalIntent returns step summaries for one terminal intent.
func (s *ExplorationStore) ActivityTraceForTerminalIntent(nodeID int64, limit int) (out []Activity, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 500
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id LIMIT $3`, s.expID, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTrace(rows)
}

// ActivityTraceSearch finds worker steps whose summary or detail matches q.
func (s *ExplorationStore) ActivityTraceSearch(nodeID *int64, q string, limit int) (out []Activity, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 100
	}
	assert.That(limit > 0, "query limit must be positive")
	like := "%" + q + "%"
	var rows *sql.Rows
	if nodeID != nil {
		rows, err = s.db.queryBG(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
AND (summary ILIKE $3 OR detail ILIKE $3) ORDER BY id LIMIT $4`, s.expID, *nodeID, like, limit)
	} else {
		rows, err = s.db.queryBG(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL AND kind NOT IN ('thinking','usage')
AND (summary ILIKE $2 OR detail ILIKE $2) ORDER BY id LIMIT $3`, s.expID, like, limit)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTrace(rows)
}

// ActivityTraceSearchForTerminalIntent searches steps of one terminal intent.
func (s *ExplorationStore) ActivityTraceSearchForTerminalIntent(nodeID int64, q string, limit int) (out []Activity, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 100
	}
	assert.That(limit > 0, "query limit must be positive")
	like := "%" + q + "%"
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND (a.summary ILIKE $3 OR a.detail ILIKE $3)
	ORDER BY a.id LIMIT $4`, s.expID, nodeID, like, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTrace(rows)
}

// ActivityTraceSearchTerminalIntents searches steps across all terminal intents.
func (s *ExplorationStore) ActivityTraceSearchTerminalIntents(q string, limit int) (out []Activity, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 100
	}
	assert.That(limit > 0, "query limit must be positive")
	like := "%" + q + "%"
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND (a.summary ILIKE $2 OR a.detail ILIKE $2)
	ORDER BY a.id LIMIT $3`, s.expID, like, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTrace(rows)
}

// ActivityTraceSearchExcluding searches worker steps other than excludeNodeID.
func (s *ExplorationStore) ActivityTraceSearchExcluding(excludeNodeID int64, q string, limit int) (out []Activity, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if excludeNodeID <= 0 {
		return s.ActivityTraceSearch(nil, q, limit)
	}
	if limit <= 0 {
		limit = 100
	}
	assert.That(limit > 0, "query limit must be positive")
	like := "%" + q + "%"
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL AND node_id <> $2
AND kind NOT IN ('thinking','usage')
AND (summary ILIKE $3 OR detail ILIKE $3) ORDER BY id LIMIT $4`, s.expID, excludeNodeID, like, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTrace(rows)
}

func scanActivityDetails(rows *sql.Rows) ([]Activity, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Kind, &a.Tool, &a.IsError, &a.Detail); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// ActivityByIDs returns detail rows for specific step IDs other than thought records.
func (s *ExplorationStore) ActivityByIDs(ids []int64) (out []Activity, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if len(ids) == 0 {
		return nil, nil
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	ph := make([]string, len(ids))
	args := make([]any, len(ids)+1)
	args[0] = s.expID
	for i, id := range ids {
		ph[i] = fmt.Sprintf("$%d", i+2)
		args[i+1] = id
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT id, node_id, COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(detail,'')
FROM activity WHERE exploration_id=$1 AND kind<>'thinking' AND id IN (`+strings.Join(ph, ",")+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanActivityDetails(rows)
}

// ActivityByIDsForTerminalIntents returns detail rows for specific step IDs of terminal intents.
func (s *ExplorationStore) ActivityByIDsForTerminalIntents(ids []int64) (out []Activity, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if len(ids) == 0 {
		return nil, nil
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	ph := make([]string, len(ids))
	args := make([]any, len(ids)+1)
	args[0] = s.expID
	for i, id := range ids {
		ph[i] = fmt.Sprintf("$%d", i+2)
		args[i+1] = id
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT a.id, a.node_id, COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.detail,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.kind NOT IN ('thinking','usage') AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.id IN (`+strings.Join(ph, ",")+`) ORDER BY a.id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanActivityDetails(rows)
}
