package db

import (
	"database/sql"
	"fmt"
	"strconv"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// CommandRecord is one paired tool_use and tool_result row from activity.
type CommandRecord struct {
	ID        int64     `json:"id"`
	ExpID     int64     `json:"exploration_id"`
	Worker    string    `json:"worker"`
	Tool      string    `json:"tool"`
	Command   string    `json:"command"`
	Output    string    `json:"output"`
	IsError   bool      `json:"is_error"`
	CreatedAt time.Time `json:"created_at"`
}

func commandFilter(expID *int64, q string) (where string, args []any) {
	where = `WHERE u.kind = 'tool_use'`
	args = []any{}
	if expID != nil {
		args = append(args, *expID)
		where += fmt.Sprintf(` AND u.exploration_id = $%d`, len(args))
	}
	if q != "" {
		args = append(args, "%"+q+"%")
		argIdx := len(args)
		where += fmt.Sprintf(` AND (u.tool ILIKE $%d OR u.detail ILIKE $%d)`, argIdx, argIdx)
	}
	return where, args
}

// ToolStat holds call and error totals for one tool.
type ToolStat struct {
	Tool   string `json:"tool"`
	Total  int    `json:"total"`
	Errors int    `json:"errors"`
}

// ToolStats returns call and error counts grouped by tool name.
func (d *DB) ToolStats(expID *int64, q string) (out []ToolStat, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	where, args := commandFilter(expID, q)
	rows, err := d.queryBG(`
SELECT COALESCE(NULLIF(u.tool,''),'-') AS tool, COUNT(*) AS total,
       COUNT(*) FILTER (WHERE COALESCE(r.is_error,false)) AS errors
FROM activity u
LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
`+where+`
GROUP BY 1
ORDER BY total DESC, tool ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []ToolStat{}
	for rows.Next() {
		var s ToolStat
		if scanErr := rows.Scan(&s.Tool, &s.Total, &s.Errors); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, s)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// ListCommands returns paginated tool_use and tool_result records with the total count.
func (d *DB) ListCommands(expID *int64, q string, page, size int) (out []CommandRecord, total int, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if size <= 0 {
		size = 50
	}
	assert.That(size > 0, "page size must be positive")
	if page < 0 {
		page = 0
	}
	offset := page * size
	where, args := commandFilter(expID, q)
	if countErr := d.queryRowBG(`SELECT COUNT(*) FROM activity u `+where, args...).Scan(&total); countErr != nil {
		return nil, 0, countErr
	}
	argN := len(args) + 1
	dataQ := `
SELECT u.id, u.exploration_id, COALESCE(u.worker,''), COALESCE(u.tool,''), COALESCE(u.detail,''),
       COALESCE(r.detail,''), COALESCE(r.is_error, false), u.created_at
FROM activity u
LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
` + where + `
ORDER BY u.id DESC
LIMIT $` + strconv.Itoa(argN) + ` OFFSET $` + strconv.Itoa(argN+1)
	args = append(args, size, offset)
	rows, err := d.queryBG(dataQ, args...)
	if err != nil {
		return nil, 0, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []CommandRecord{}
	for rows.Next() {
		var c CommandRecord
		if scanErr := rows.Scan(&c.ID, &c.ExpID, &c.Worker, &c.Tool, &c.Command, &c.Output, &c.IsError, &c.CreatedAt); scanErr != nil {
			return nil, 0, scanErr
		}
		out = append(out, c)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, total, rows.Err()
}

// LLMRecord is one recorded LLM API request and response.
type LLMRecord struct {
	ID           int64     `json:"id"`
	Ts           time.Time `json:"ts"`
	Model        string    `json:"model"`
	ProfileName  string    `json:"profile_name"`
	SessionID    string    `json:"session_id"`
	TaskID       string    `json:"task_id"`
	Worker       string    `json:"worker"`
	LatencyMs    int       `json:"latency_ms"`
	InputTokens  int       `json:"input_tokens"`
	OutputTokens int       `json:"output_tokens"`
	CacheRead    int       `json:"cache_read"`
	CacheWrite   int       `json:"cache_write"`
	Status       string    `json:"status"`
	Error        string    `json:"error,omitempty"`
	RequestBody  string    `json:"request_body,omitempty"`
	ResponseBody string    `json:"response_body,omitempty"`
	RawRequest   string    `json:"raw_request,omitempty"`
	RawResponse  string    `json:"raw_response,omitempty"`
}

const llmRecordsSchema = `
CREATE TABLE IF NOT EXISTS llm_records (
    id            BIGSERIAL PRIMARY KEY,
    ts            TIMESTAMPTZ DEFAULT now(),
    model         TEXT,
    profile_name  TEXT,
    session_id    TEXT,
    task_id       TEXT,
    worker        TEXT,
    latency_ms    INTEGER,
    input_tokens  INTEGER,
    output_tokens INTEGER,
    cache_read    INTEGER,
    cache_write   INTEGER,
    status        TEXT,
    error         TEXT,
    request_body  TEXT,
    response_body TEXT,
    raw_request   TEXT,
    raw_response  TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_records_ts ON llm_records(ts);
CREATE INDEX IF NOT EXISTS idx_llm_records_session ON llm_records(session_id);
`

const llmRecordsMigrate = `
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS task_id TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS worker TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS profile_name TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS raw_request TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS raw_response TEXT;
`

// EnsureLLMRecordsTable creates and migrates the llm_records table when absent.
func (d *DB) EnsureLLMRecordsTable() error {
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
	if _, err := execTx(d.reqCtx, tx, llmRecordsSchema); err != nil {
		return err
	}
	if _, err := execTx(d.reqCtx, tx, llmRecordsMigrate); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertLLMRecord stores one LLM call record.
func (d *DB) InsertLLMRecord(r *LLMRecord) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(r != nil, "LLM record must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`
INSERT INTO llm_records(model, profile_name, session_id, task_id, worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		r.Model, nullIfEmpty(r.ProfileName), r.SessionID, nullIfEmpty(r.TaskID), nullIfEmpty(r.Worker),
		r.LatencyMs, r.InputTokens, r.OutputTokens, r.CacheRead, r.CacheWrite,
		r.Status, nullIfEmpty(r.Error), nullIfEmpty(r.RequestBody), nullIfEmpty(r.ResponseBody),
		nullIfEmpty(r.RawRequest), nullIfEmpty(r.RawResponse))
	return err
}

func llmRecordFilter(model, session, task string) (where string, args []any) {
	where = `WHERE true`
	args = []any{}
	if model != "" {
		args = append(args, model)
		where += fmt.Sprintf(` AND model = $%d`, len(args))
	}
	if session != "" {
		args = append(args, "%"+session+"%")
		where += fmt.Sprintf(` AND session_id ILIKE $%d`, len(args))
	}
	if task != "" {
		args = append(args, task)
		where += fmt.Sprintf(` AND COALESCE(task_id,'') = $%d`, len(args))
	}
	return where, args
}

// ListLLMRecords returns paginated LLM records and the total match count.
func (d *DB) ListLLMRecords(model, session, task string, page, size int) (out []LLMRecord, total int, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if size <= 0 {
		size = 50
	}
	assert.That(size > 0, "page size must be positive")
	if page < 0 {
		page = 0
	}
	where, args := llmRecordFilter(model, session, task)
	if countErr := d.queryRowBG(`SELECT COUNT(*) FROM llm_records `+where, args...).Scan(&total); countErr != nil {
		return nil, 0, countErr
	}
	argN := len(args) + 1
	dataQ := `SELECT id, ts, COALESCE(model,''), COALESCE(profile_name,''), COALESCE(session_id,''), COALESCE(task_id,''), COALESCE(worker,''),
		COALESCE(latency_ms,0), COALESCE(input_tokens,0), COALESCE(output_tokens,0), COALESCE(cache_read,0), COALESCE(cache_write,0),
		COALESCE(status,''), COALESCE(error,'')
		FROM llm_records ` + where + ` ORDER BY id DESC LIMIT $` + strconv.Itoa(argN) + ` OFFSET $` + strconv.Itoa(argN+1)
	args = append(args, size, page*size)
	rows, err := d.queryBG(dataQ, args...)
	if err != nil {
		return nil, 0, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []LLMRecord{}
	for rows.Next() {
		var r LLMRecord
		if scanErr := rows.Scan(&r.ID, &r.Ts, &r.Model, &r.ProfileName, &r.SessionID, &r.TaskID, &r.Worker, &r.LatencyMs,
			&r.InputTokens, &r.OutputTokens, &r.CacheRead, &r.CacheWrite, &r.Status, &r.Error); scanErr != nil {
			return nil, 0, scanErr
		}
		out = append(out, r)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, total, rows.Err()
}

// ModelTokenStat holds summed token usage for one model in a task.
type ModelTokenStat struct {
	Model            string `json:"model"`
	Calls            int    `json:"calls"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// LLMTask holds one distinct task ID and its LLM record count.
type LLMTask struct {
	TaskID string `json:"task_id"`
	Count  int    `json:"count"`
}

// LLMTasks returns distinct non-empty task IDs with LLM record counts, newest first.
func (d *DB) LLMTasks() (out []LLMTask, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT task_id, COUNT(*) AS n FROM llm_records
WHERE COALESCE(task_id,'') <> '' GROUP BY task_id ORDER BY MAX(id) DESC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var t LLMTask
		if scanErr := rows.Scan(&t.TaskID, &t.Count); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, t)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return out, rows.Err()
}

// DeleteLLMRecords removes all LLM records for one task ID and returns the deleted count.
func (d *DB) DeleteLLMRecords(task string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`DELETE FROM llm_records WHERE COALESCE(task_id,'') = $1`, task)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// GetLLMRecord returns one LLM record with full request and response bodies.
func (d *DB) GetLLMRecord(id int64) (*LLMRecord, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var r LLMRecord
	var reqBody, respBody, rawReq, rawResp sql.NullString
	err := d.queryRowBG(`SELECT id, ts, COALESCE(model,''), COALESCE(profile_name,''), COALESCE(session_id,''), COALESCE(task_id,''), COALESCE(worker,''),
		COALESCE(latency_ms,0), COALESCE(input_tokens,0), COALESCE(output_tokens,0), COALESCE(cache_read,0), COALESCE(cache_write,0),
		COALESCE(status,''), COALESCE(error,''), request_body, response_body, raw_request, raw_response
		FROM llm_records WHERE id=$1`, id).
		Scan(&r.ID, &r.Ts, &r.Model, &r.ProfileName, &r.SessionID, &r.TaskID, &r.Worker, &r.LatencyMs,
			&r.InputTokens, &r.OutputTokens, &r.CacheRead, &r.CacheWrite, &r.Status, &r.Error,
			&reqBody, &respBody, &rawReq, &rawResp)
	if err != nil {
		return nil, err
	}
	r.RequestBody = reqBody.String
	r.ResponseBody = respBody.String
	r.RawRequest = rawReq.String
	r.RawResponse = rawResp.String
	return &r, nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
