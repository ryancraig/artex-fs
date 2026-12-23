package db

import (
	"sort"
	"strconv"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// LLMUsage is one metered LLM call row.
type LLMUsage struct {
	TaskID        string `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	// IntentID is the intent of a worker call, and 0 for the other roles.
	IntentID     int64  `json:"intent_id,omitempty"`
	Worker       string `json:"worker"`
	Model        string `json:"model"`
	ProfileName  string `json:"profile_name"`
	LatencyMs    int    `json:"latency_ms"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
	CacheRead    int    `json:"cache_read"`
	CacheWrite   int    `json:"cache_write"`
	Status       string `json:"status"`
	// CostUSD is the list price of the call. It is 0 for a model with no known price.
	CostUSD float64 `json:"cost_usd"`
	// Only a declined call has a RefusalCategory and a RequestID.
	RefusalCategory string `json:"refusal_category,omitempty"`
	RequestID       string `json:"request_id,omitempty"`
}

const llmUsageSchema = `
CREATE TABLE IF NOT EXISTS llm_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     INTEGER,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    status         TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_task  ON llm_usage(task_id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_model ON llm_usage(task_id, model);
CREATE INDEX IF NOT EXISTS idx_llm_usage_exp   ON llm_usage(exploration_id);
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS refusal_category TEXT;
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS request_id TEXT;
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS intent_id BIGINT;
CREATE INDEX IF NOT EXISTS idx_llm_usage_intent ON llm_usage(task_id, intent_id);
`

// EnsureLLMUsageTable creates the llm_usage table when absent.
func (d *DB) EnsureLLMUsageTable() error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if err := coordinateWithSchemaMigration(d.reqCtx, tx); err != nil {
		return err
	}
	if _, err := execTx(d.reqCtx, tx, llmUsageSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertLLMUsage stores one LLM usage row.
func (d *DB) InsertLLMUsage(u *LLMUsage) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(u != nil, "u must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var expID, intentID any
	if u.ExplorationID > 0 {
		expID = u.ExplorationID
	}
	if u.IntentID > 0 {
		intentID = u.IntentID
	}
	_, err := d.execBG(`
INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, cost_usd, refusal_category, request_id, intent_id)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11,$12,NULLIF($13,''),NULLIF($14,''),$15)`,
		u.TaskID, expID, u.Worker, u.Model, u.ProfileName,
		u.LatencyMs, u.InputTokens, u.OutputTokens, u.CacheRead, u.CacheWrite, u.Status, u.CostUSD, u.RefusalCategory, u.RequestID, intentID)
	return err
}

// UsageTotal is the recorded model use of a task or of one intent. Tokens
// counts input, output and cache-write tokens. Cache reads count only in
// CostUSD. The input_tokens column is the total input, and it includes the
// cache reads and the cache writes. So Tokens is input_tokens less
// cache_read, plus output_tokens.
type UsageTotal struct {
	Tokens  int64
	CostUSD float64
}

// UsageTotals returns the recorded use of taskID and of intentID in it.
func (d *DB) UsageTotals(taskID string, intentID int64) (task, intent UsageTotal, err error) {
	assert.That(d != nil && d.DB != nil, "DB must not be nil")
	assert.That(taskID != "", "task ID must not be empty")
	err = d.queryRowBG(`
SELECT COALESCE(SUM(GREATEST(input_tokens - cache_read, 0) + output_tokens), 0),
       COALESCE(SUM(cost_usd), 0),
       COALESCE(SUM(GREATEST(input_tokens - cache_read, 0) + output_tokens) FILTER (WHERE intent_id = $2), 0),
       COALESCE(SUM(cost_usd) FILTER (WHERE intent_id = $2), 0)
FROM llm_usage WHERE task_id = $1`, taskID, intentID).Scan(&task.Tokens, &task.CostUSD, &intent.Tokens, &intent.CostUSD)
	return task, intent, err
}

// TokenByModel returns token totals for taskID grouped by model.
func (d *DB) TokenByModel(taskID string) (out []ModelTokenStat, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE COALESCE(task_id,'') = $1
GROUP BY model
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []ModelTokenStat{}
	for rows.Next() {
		var m ModelTokenStat
		if scanErr := rows.Scan(&m.Model, &m.Calls, &m.InputTokens, &m.OutputTokens,
			&m.CacheReadTokens, &m.CacheWriteTokens); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, m)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// ProfileUsage holds summed global token usage for one LLM profile.
type ProfileUsage struct {
	ProfileName      string `json:"profile_name"`
	Calls            int    `json:"calls"`
	Tasks            int    `json:"tasks"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

func (d *DB) queryLiveUsageByProfile() (out []ProfileUsage, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
GROUP BY profile_name
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []ProfileUsage{}
	for rows.Next() {
		var p ProfileUsage
		if scanErr := rows.Scan(&p.ProfileName, &p.Calls, &p.Tasks,
			&p.InputTokens, &p.OutputTokens, &p.CacheReadTokens, &p.CacheWriteTokens); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

func mergeArchivedProfileUsage(live []ProfileUsage, archived []taskArchiveAggregate) []ProfileUsage {
	byName := make(map[string]ProfileUsage, len(live))
	for _, current := range live {
		byName[current.ProfileName] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenProfiles {
			current := byName[cold.ProfileName]
			current.ProfileName = cold.ProfileName
			current.Calls += cold.Calls
			current.Tasks += cold.Tasks
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			current.CacheWriteTokens += cold.CacheWriteTokens
			byName[cold.ProfileName] = current
		}
	}
	out := make([]ProfileUsage, 0, len(byName))
	for _, current := range byName {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		left := out[i].InputTokens + out[i].OutputTokens
		right := out[j].InputTokens + out[j].OutputTokens
		if left != right {
			return left > right
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	assert.That(out != nil, "result collection must not be nil")
	return out
}

// UsageByProfile returns global token totals grouped by profile name.
func (d *DB) UsageByProfile() ([]ProfileUsage, error) {
	assert.That(d != nil, "DB must not be nil")
	live, err := d.queryLiveUsageByProfile()
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	return mergeArchivedProfileUsage(live, archived), nil
}

// ProfileDayUsage holds one UTC-day token total for one LLM profile.
type ProfileDayUsage struct {
	ProfileName     string `json:"profile_name"`
	Date            string `json:"date"`
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

func (d *DB) queryLiveUsageDaily(days int) (out []ProfileDayUsage, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT COALESCE(profile_name,'') AS profile_name,
       to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0)
FROM llm_usage
WHERE ts >= now() - ($1 * interval '1 day')
GROUP BY profile_name, day
ORDER BY day`, days)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []ProfileDayUsage{}
	for rows.Next() {
		var p ProfileDayUsage
		if scanErr := rows.Scan(&p.ProfileName, &p.Date, &p.InputTokens, &p.OutputTokens, &p.CacheReadTokens); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

func mergeArchivedDailyUsage(live []ProfileDayUsage, archived []taskArchiveAggregate, cutoff string) []ProfileDayUsage {
	byKey := make(map[string]ProfileDayUsage, len(live))
	for _, current := range live {
		byKey[current.ProfileName+"\x00"+current.Date] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenDaily {
			if cold.Date < cutoff {
				continue
			}
			key := cold.ProfileName + "\x00" + cold.Date
			current := byKey[key]
			current.ProfileName = cold.ProfileName
			current.Date = cold.Date
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			byKey[key] = current
		}
	}
	out := make([]ProfileDayUsage, 0, len(byKey))
	for _, current := range byKey {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	assert.That(out != nil, "result collection must not be nil")
	return out
}

// UsageDaily returns daily per-profile token totals for the past days.
func (d *DB) UsageDaily(days int) ([]ProfileDayUsage, error) {
	assert.That(d != nil, "DB must not be nil")
	if days <= 0 {
		days = 365
	}
	live, err := d.queryLiveUsageDaily(days)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	return mergeArchivedDailyUsage(live, archived, cutoff), nil
}

// JudgeDayUsage holds one UTC-day token total for the fallback judge.
type JudgeDayUsage struct {
	Date         string `json:"date"`
	Calls        int    `json:"calls"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
}

// JudgeUsage holds cumulative totals and daily series for the fallback judge.
type JudgeUsage struct {
	Calls            int             `json:"calls"`
	Repairs          int             `json:"repairs"` // calls that asked the model to correct its answer
	InputTokens      int             `json:"input_tokens"`
	OutputTokens     int             `json:"output_tokens"`
	CacheReadTokens  int             `json:"cache_read_tokens"`
	CacheWriteTokens int             `json:"cache_write_tokens"`
	Daily            []JudgeDayUsage `json:"daily"`
}

// JudgeUsageStats returns all-time totals and a recent daily series for the fallback judge.
func (d *DB) JudgeUsageStats(days int) (u JudgeUsage, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if days <= 0 {
		days = 30
	}
	err = d.queryRowBG(`
SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'repair'),
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE worker = 'judge'`).Scan(&u.Calls, &u.Repairs, &u.InputTokens, &u.OutputTokens,
		&u.CacheReadTokens, &u.CacheWriteTokens)
	if err != nil {
		return JudgeUsage{}, err
	}
	rows, err := d.queryBG(`
SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage
WHERE worker = 'judge' AND ts >= now() - ($1 * interval '1 day')
GROUP BY day
ORDER BY day`, days)
	if err != nil {
		return JudgeUsage{}, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	u.Daily = []JudgeDayUsage{}
	for rows.Next() {
		var day JudgeDayUsage
		if scanErr := rows.Scan(&day.Date, &day.Calls, &day.InputTokens, &day.OutputTokens); scanErr != nil {
			return JudgeUsage{}, scanErr
		}
		u.Daily = append(u.Daily, day)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return JudgeUsage{}, rowErr
	}
	return u, nil
}

// ParseExpID parses a non-negative exploration ID string, or returns 0.
func ParseExpID(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
