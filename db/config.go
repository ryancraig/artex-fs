package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// LLMProfile configures one model endpoint and its rate and retry settings.
type LLMProfile struct {
	ID               int64         `json:"id"`
	Name             string        `json:"name"`
	Format           string        `json:"format"`
	BaseURL          string        `json:"base_url,omitempty"`
	Proxy            string        `json:"proxy,omitempty"`
	Model            string        `json:"model"`
	APIKey           string        `json:"-"`
	APIKeyHint       string        `json:"api_key_hint,omitempty"`
	RatePerSecond    float64       `json:"rate_per_second"`
	RatePerMinute    float64       `json:"rate_per_minute"`
	ContextWindowK   int           `json:"context_window_k"`
	ThinkingType     string        `json:"thinking_type"`
	ReasoningEffort  string        `json:"reasoning_effort"`
	IsDefault        bool          `json:"is_default"`
	Priority         int           `json:"priority"`
	PoolExclude      bool          `json:"pool_exclude"`
	Streaming        bool          `json:"streaming"`
	MaxTokens        int           `json:"max_tokens"`
	MaxTokensField   string        `json:"max_tokens_field"`
	SessionHeaderKey string        `json:"session_header_key"`
	Retry            RetryOverride `json:"retry"`
}

// RetryOverride overrides global connect, empty, and stream retry rules per profile.
type RetryOverride struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
}

const profileRetryCols = `COALESCE(retry_connect_attempts,0),COALESCE(retry_connect_interval_ms,0),COALESCE(retry_empty_attempts,0),COALESCE(retry_empty_interval_ms,0),COALESCE(retry_stream_attempts,0),COALESCE(retry_stream_interval_ms,0)`
const profileCols = `id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key_hint,''),rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),` + profileRetryCols
const profileColsKey = `id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key,''),rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),` + profileRetryCols

func scanProfile(sc interface{ Scan(...any) error }, into *string, p *LLMProfile) error {
	assert.That(sc != nil, "row scanner must not be nil")
	assert.That(into != nil, "into must not be nil")
	assert.That(p != nil, "p must not be nil")
	return sc.Scan(&p.ID, &p.Name, &p.Format, &p.BaseURL, &p.Proxy, &p.Model, into,
		&p.RatePerSecond, &p.RatePerMinute, &p.ContextWindowK, &p.ReasoningEffort, &p.IsDefault, &p.Priority, &p.PoolExclude, &p.ThinkingType, &p.Streaming,
		&p.MaxTokens, &p.MaxTokensField, &p.SessionHeaderKey,
		&p.Retry.Connect.Attempts, &p.Retry.Connect.IntervalMS,
		&p.Retry.Empty.Attempts, &p.Retry.Empty.IntervalMS,
		&p.Retry.Stream.Attempts, &p.Retry.Stream.IntervalMS)
}

// ProfileIDByName returns the ID of the LLM profile name, or 0 when no profile has that name.
func (d *DB) ProfileIDByName(name string) (int64, error) {
	assert.That(d != nil && d.DB != nil, "DB must not be nil")
	assert.That(name != "", "profile name must not be empty")
	var id int64
	err := d.queryRowBG(`SELECT id FROM llm_profiles WHERE name = $1`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// ListProfiles returns all configured LLM profiles without raw API keys.
func (d *DB) ListProfiles() (out []*LLMProfile, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + profileCols + ` FROM llm_profiles ORDER BY id`)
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
		var p LLMProfile
		if scanErr := scanProfile(rows, &p.APIKeyHint, &p); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, &p)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// ActiveProfile returns the default LLM profile with its API key, or nil when absent.
func (d *DB) ActiveProfile() (*LLMProfile, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var p LLMProfile
	err := scanProfile(d.queryRowBG(`SELECT `+profileColsKey+` FROM llm_profiles WHERE is_default LIMIT 1`), &p.APIKey, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// ProfileByID returns one LLM profile with its API key by ID, or nil when absent.
func (d *DB) ProfileByID(id int64) (*LLMProfile, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var p LLMProfile
	err := scanProfile(d.queryRowBG(`SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1`, id), &p.APIKey, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// PoolProfiles returns eligible failover LLM profiles ordered by default and priority.
func (d *DB) PoolProfiles() (out []*LLMProfile, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + profileColsKey + ` FROM llm_profiles
WHERE format <> 'jev' AND COALESCE(api_key,'') <> '' AND (is_default OR NOT pool_exclude)
ORDER BY is_default DESC, priority DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var p LLMProfile
		if scanErr := scanProfile(rows, &p.APIKey, &p); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, &p)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// SaveProfile inserts a new LLM profile or updates a current one.
func (d *DB) SaveProfile(p *LLMProfile) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(p != nil, "p must not be nil")
	if p.Format == "jev" && p.IsDefault {
		return 0, ErrJevProfileJudgeOnly
	}
	if p.Format == "jev" && p.ID != 0 {
		var active bool
		if err := d.queryRowBG(`SELECT is_default FROM llm_profiles WHERE id=$1`, p.ID).Scan(&active); err == nil && active {
			return 0, ErrJevProfileJudgeOnly
		}
	}
	hint := p.APIKeyHint
	if len(p.APIKey) >= 4 {
		hint = "…" + p.APIKey[len(p.APIKey)-4:]
	}
	r := p.Retry.Clamped()
	if p.ID == 0 {
		var id int64
		err := d.queryRowBG(`INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,rate_per_second,rate_per_minute,context_window_k,reasoning_effort,priority,pool_exclude,thinking_type,streaming,max_tokens,max_tokens_field,session_header_key,retry_connect_attempts,retry_connect_interval_ms,retry_empty_attempts,retry_empty_interval_ms,retry_stream_attempts,retry_stream_interval_ms)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24) RETURNING id`,
			p.Name, p.Format, p.BaseURL, p.Proxy, p.Model, p.APIKey, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS).Scan(&id)
		return id, err
	}
	if p.APIKey == "" {
		_, err := d.execBG(`UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,rate_per_second=$6,rate_per_minute=$7,context_window_k=$8,reasoning_effort=$9,priority=$10,pool_exclude=$11,thinking_type=$12,streaming=$13,max_tokens=$14,max_tokens_field=$15,session_header_key=$16,retry_connect_attempts=$17,retry_connect_interval_ms=$18,retry_empty_attempts=$19,retry_empty_interval_ms=$20,retry_stream_attempts=$21,retry_stream_interval_ms=$22 WHERE id=$23`,
			p.Name, p.Format, p.BaseURL, p.Proxy, p.Model, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.ID)
		return p.ID, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,api_key=$6,api_key_hint=$7,rate_per_second=$8,rate_per_minute=$9,context_window_k=$10,reasoning_effort=$11,priority=$12,pool_exclude=$13,thinking_type=$14,streaming=$15,max_tokens=$16,max_tokens_field=$17,session_header_key=$18,retry_connect_attempts=$19,retry_connect_interval_ms=$20,retry_empty_attempts=$21,retry_empty_interval_ms=$22,retry_stream_attempts=$23,retry_stream_interval_ms=$24 WHERE id=$25`,
		p.Name, p.Format, p.BaseURL, p.Proxy, p.Model, p.APIKey, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
		r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.ID)
	return p.ID, err
}

// Sentinel errors for LLM profile operations.
const (
	ErrActiveLLMProfileDelete      = sentinelError("cannot delete the active LLM profile; activate another profile first")
	ErrLLMProfileReferencesChanged = sentinelError("LLM profile references changed while deleting; retry the request")
	ErrLLMProfileNotFound          = sentinelError("LLM profile not found")
	ErrJevProfileJudgeOnly         = sentinelError("Jev System One profiles can only be used as the intercept verdict model, not for chat or tasks")
)

// DeleteProfile deletes a non-default LLM profile and updates task failover cursors.
func (d *DB) DeleteProfile(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.DeleteProfileContext(d.reqCtx, id)
}

// DeleteProfileContext deletes a non-default LLM profile with bounded lock-order retries.
func (d *DB) DeleteProfileContext(ctx context.Context, id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	const (
		maxAttempts = 8
		maxDuration = 15 * time.Second
	)
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		retry, err := d.deleteProfile(ctx, id)
		if err != nil || !retry {
			return err
		}
	}
	return fmt.Errorf("%w: profile %d", ErrLLMProfileReferencesChanged, id)
}

type affectedProfileTask struct {
	id        int64
	position  int
	wasActive bool
}

type lockedProfileRefs struct {
	tasks         map[int64]struct{}
	agents        map[int64]struct{}
	conversations map[int64]struct{}
}

func (d *DB) deleteProfile(ctx context.Context, id int64) (bool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	refs, err := lockAllProfileRefsTx(ctx, tx, id)
	if err != nil {
		return false, err
	}
	if checkErr := checkDeletableProfileTx(ctx, tx, id); checkErr != nil {
		return false, checkErr
	}
	changed, err := hasUncheckedProfileRefsTx(ctx, tx, id, refs)
	if err != nil || changed {
		return changed, err
	}
	affected, err := loadAffectedProfileTasksTx(ctx, tx, id)
	if err != nil {
		return false, err
	}
	if _, delErr := tx.ExecContext(ctx, `DELETE FROM llm_profiles WHERE id=$1`, id); delErr != nil {
		return false, delErr
	}
	if advErr := advanceAffectedProfileTasksTx(ctx, tx, affected); advErr != nil {
		return false, advErr
	}
	return false, tx.Commit()
}

func lockAllProfileRefsTx(ctx context.Context, tx *sql.Tx, id int64) (lockedProfileRefs, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var refs lockedProfileRefs
	var err error
	refs.tasks, err = lockProfileReferenceRows(ctx, tx, `SELECT t.id
FROM tasks t
WHERE t.llm_profile_id=$1
   OR t.active_llm_profile_id=$1
   OR EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=$1)
ORDER BY t.id FOR UPDATE OF t`, id)
	if err != nil {
		return refs, err
	}
	refs.agents, err = lockProfileReferenceRows(ctx, tx, `SELECT id FROM agents WHERE llm_profile_id=$1 ORDER BY id FOR UPDATE`, id)
	if err != nil {
		return refs, err
	}
	refs.conversations, err = lockProfileReferenceRows(ctx, tx, `SELECT id FROM conversations WHERE llm_profile_id=$1 ORDER BY id FOR UPDATE`, id)
	return refs, err
}

func checkDeletableProfileTx(ctx context.Context, tx *sql.Tx, id int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var isDefault bool
	if err := tx.QueryRowContext(ctx, `SELECT is_default FROM llm_profiles WHERE id=$1 FOR UPDATE`, id).Scan(&isDefault); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLLMProfileNotFound
		}
		return err
	}
	if isDefault {
		return ErrActiveLLMProfileDelete
	}
	return nil
}

func hasUncheckedProfileRefsTx(ctx context.Context, tx *sql.Tx, id int64, refs lockedProfileRefs) (changed bool, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, `SELECT ref_kind, ref_id FROM (
	SELECT 'task'::text AS ref_kind, t.id AS ref_id
FROM tasks t
WHERE t.llm_profile_id=$1
   OR t.active_llm_profile_id=$1
   OR EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=$1)
	UNION ALL
	SELECT 'agent', a.id FROM agents a WHERE a.llm_profile_id=$1
	UNION ALL
	SELECT 'conversation', c.id FROM conversations c WHERE c.llm_profile_id=$1
) refs ORDER BY ref_kind, ref_id`, id)
	if err != nil {
		return false, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var kind string
		var rowID int64
		if scanErr := rows.Scan(&kind, &rowID); scanErr != nil {
			return false, scanErr
		}
		locked := false
		switch kind {
		case "task":
			_, locked = refs.tasks[rowID]
		case "agent":
			_, locked = refs.agents[rowID]
		case "conversation":
			_, locked = refs.conversations[rowID]
		}
		if !locked {
			return true, nil
		}
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return false, rows.Err()
}

func loadAffectedProfileTasksTx(ctx context.Context, tx *sql.Tx, id int64) (affected []affectedProfileTask, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, `SELECT x.task_id, x.position, COALESCE(t.active_llm_profile_id=$1, false)
FROM task_llm_profiles x
JOIN tasks t ON t.id=x.task_id
WHERE x.profile_id=$1
ORDER BY x.task_id`, id)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var task affectedProfileTask
		if scanErr := rows.Scan(&task.id, &task.position, &task.wasActive); scanErr != nil {
			return nil, scanErr
		}
		affected = append(affected, task)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return affected, nil
}

func advanceAffectedProfileTasksTx(ctx context.Context, tx *sql.Tx, affected []affectedProfileTask) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	for _, task := range affected {
		if !task.wasActive {
			if _, err := tx.ExecContext(ctx, `UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id); err != nil {
				return err
			}
			continue
		}
		var next int64
		err := tx.QueryRowContext(ctx, `SELECT profile_id FROM task_llm_profiles
WHERE task_id=$1 AND position>$2 AND status='ready'
ORDER BY position LIMIT 1`, task.id, task.position).Scan(&next)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if errors.Is(err, sql.ErrNoRows) {
			if _, delErr := tx.ExecContext(ctx, `DELETE FROM task_llm_profiles WHERE task_id=$1`, task.id); delErr != nil {
				return delErr
			}
			if _, updErr := tx.ExecContext(ctx, `UPDATE tasks SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id); updErr != nil {
				return updErr
			}
			continue
		}
		if _, updErr := tx.ExecContext(ctx, `UPDATE tasks SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id, next); updErr != nil {
			return updErr
		}
	}
	return nil
}

func lockProfileReferenceRows(ctx context.Context, tx *sql.Tx, query string, profileID int64) (locked map[int64]struct{}, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, query, profileID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	locked = make(map[int64]struct{})
	for rows.Next() {
		var id int64
		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, scanErr
		}
		locked[id] = struct{}{}
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return locked, nil
}

// SetActiveProfile sets one non-Jev profile as the global default.
func (d *DB) SetActiveProfile(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var format string
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT format FROM llm_profiles WHERE id=$1 FOR KEY SHARE`, id).Scan(&format); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return ErrLLMProfileNotFound
		}
		return scanErr
	}
	if format == "jev" {
		return ErrJevProfileJudgeOnly
	}
	if _, updErr := execTx(d.reqCtx, tx, `UPDATE llm_profiles SET is_default=false WHERE is_default`); updErr != nil {
		return updErr
	}
	res, err := execTx(d.reqCtx, tx, `UPDATE llm_profiles SET is_default=true WHERE id=$1`, id)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrLLMProfileNotFound
	}
	return tx.Commit()
}

// Agent describes one built-in or custom agent configuration row.
type Agent struct {
	ID                        int64  `json:"id"`
	Key                       string `json:"key"`
	Name                      string `json:"name"`
	Description               string `json:"description"`
	Role                      string `json:"role"`
	Builtin                   bool   `json:"builtin"`
	Enabled                   bool   `json:"enabled"`
	LLMProfileID              *int64 `json:"llm_profile_id"`
	MaxTurns                  int    `json:"max_turns"`
	RunSecs                   int    `json:"run_seconds"`
	WebSearch                 bool   `json:"web_search"`
	InteractiveShell          bool   `json:"interactive_shell"`
	WrapupPrompt              string `json:"wrapup_prompt"`
	WrapupMaxTurns            int    `json:"wrapup_max_turns"`
	TaskTimeoutWrapupPrompt   string `json:"task_timeout_wrapup_prompt"`
	TaskTimeoutWrapupMaxTurns int    `json:"task_timeout_wrapup_max_turns"`
	TriggerRunMode            string `json:"trigger_run_mode"`
	TriggerMergeMode          string `json:"trigger_merge_mode"`
	TriggerMaxParallel        int    `json:"trigger_max_parallel"`
}

const agentCols = `id,key,name,COALESCE(description,''),role,builtin,enabled,COALESCE(max_turns,0),COALESCE(run_seconds,600),COALESCE(web_search,false),COALESCE(interactive_shell,false),COALESCE(wrapup_prompt,''),COALESCE(wrapup_max_turns,0),COALESCE(task_timeout_wrapup_prompt,''),COALESCE(task_timeout_wrapup_max_turns,0),COALESCE(trigger_run_mode,'serial'),COALESCE(trigger_merge_mode,'all'),COALESCE(trigger_max_parallel,5),llm_profile_id`

func scanAgent(sc interface{ Scan(...any) error }) (*Agent, error) {
	assert.That(sc != nil, "row scanner must not be nil")
	var a Agent
	var prof sql.NullInt64
	err := sc.Scan(&a.ID, &a.Key, &a.Name, &a.Description, &a.Role, &a.Builtin, &a.Enabled, &a.MaxTurns, &a.RunSecs, &a.WebSearch, &a.InteractiveShell, &a.WrapupPrompt, &a.WrapupMaxTurns, &a.TaskTimeoutWrapupPrompt, &a.TaskTimeoutWrapupMaxTurns, &a.TriggerRunMode, &a.TriggerMergeMode, &a.TriggerMaxParallel, &prof)
	if err == nil && prof.Valid {
		v := prof.Int64
		a.LLMProfileID = &v
	}
	return &a, err
}

// ListAgents returns all configured agents ordered by ID.
func (d *DB) ListAgents() (out []*Agent, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + agentCols + ` FROM agents ORDER BY id`)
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
		a, scanErr := scanAgent(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, a)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// GetAgentByKey returns one agent row by key, or nil when absent.
func (d *DB) GetAgentByKey(key string) (*Agent, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	a, err := scanAgent(d.queryRowBG(`SELECT `+agentCols+` FROM agents WHERE key=$1`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// AgentBindingCounts returns MCP, skill, and tool link counts per agent.
func (d *DB) AgentBindingCounts() (mcp, skill map[int64]int, tools map[string]int, err error) {
	assert.That(d != nil, "DB must not be nil")
	mcp, err = d.queryCountByInt64(`SELECT agent_id, count(DISTINCT resource_id) FROM agent_visibility WHERE resource_kind='mcp' AND enabled GROUP BY agent_id`)
	if err != nil {
		return nil, nil, nil, err
	}
	skill, err = d.queryCountByInt64(`SELECT agent_id, count(*) FROM agent_skill_visibility WHERE enabled GROUP BY agent_id`)
	if err != nil {
		return nil, nil, nil, err
	}
	tools, err = d.queryCountByString(`SELECT elem, count(*) FROM tools, jsonb_array_elements_text(agents) AS elem GROUP BY elem`)
	if err != nil {
		return nil, nil, nil, err
	}
	return mcp, skill, tools, nil
}

func (d *DB) queryCountByInt64(query string) (out map[int64]int, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(query)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if scanErr := rows.Scan(&id, &n); scanErr != nil {
			return nil, scanErr
		}
		out[id] = n
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func (d *DB) queryCountByString(query string) (out map[string]int, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(query)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if scanErr := rows.Scan(&k, &n); scanErr != nil {
			return nil, scanErr
		}
		out[k] = n
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// CreateAgent inserts a new custom agent with role assistant.
func (d *DB) CreateAgent(key, name, description string) (*Agent, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	return scanAgent(d.queryRowBG(`
INSERT INTO agents(key, name, description, role, builtin, enabled)
VALUES ($1, $2, NULLIF($3,''), 'assistant', false, true)
RETURNING `+agentCols, key, name, description))
}

// UpdateAgentMeta updates a custom agent name and description.
func (d *DB) UpdateAgentMeta(key, name, description string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE agents SET name=$2, description=NULLIF($3,'') WHERE key=$1 AND builtin=false`, key, name, description)
	return err
}

// DeleteAgent deletes a custom agent by key.
func (d *DB) DeleteAgent(key string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM agents WHERE key=$1 AND builtin=false`, key)
	return err
}

// SetAgentMaxTurns updates the per-run turn limit for an agent.
func (d *DB) SetAgentMaxTurns(key string, maxTurns int) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if maxTurns < 0 {
		maxTurns = 0
	}
	_, err := d.execBG(`UPDATE agents SET max_turns=$1 WHERE key=$2`, maxTurns, key)
	return err
}

// SetAgentLLMProfile binds an agent to one LLM profile or clears the link.
func (d *DB) SetAgentLLMProfile(key string, id *int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var agentID int64
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT id FROM agents WHERE key=$1 FOR UPDATE`, key).Scan(&agentID); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return tx.Commit()
		}
		return scanErr
	}
	if lockErr := lockLLMProfileForReference(d.reqCtx, tx, id); lockErr != nil {
		return lockErr
	}
	if id != nil {
		var format string
		if fmtErr := queryRowTx(d.reqCtx, tx, `SELECT format FROM llm_profiles WHERE id=$1`, *id).Scan(&format); fmtErr != nil {
			return fmtErr
		}
		if format == "jev" {
			return ErrJevProfileJudgeOnly
		}
	}
	if _, updErr := execTx(d.reqCtx, tx, `UPDATE agents SET llm_profile_id=$1 WHERE id=$2`, id, agentID); updErr != nil {
		return updErr
	}
	return tx.Commit()
}

func lockLLMProfileForReference(ctx context.Context, tx *sql.Tx, profileID *int64) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	if profileID == nil {
		return nil
	}
	var lockedID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM llm_profiles WHERE id=$1 FOR KEY SHARE`, *profileID).Scan(&lockedID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLLMProfileNotFound
		}
		return err
	}
	return nil
}

// SetAgentWebSearch toggles web search for one agent.
func (d *DB) SetAgentWebSearch(key string, on bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE agents SET web_search=$1 WHERE key=$2`, on, key)
	return err
}

// SetAgentInteractiveShell toggles interactive PTY shell tools for one agent.
func (d *DB) SetAgentInteractiveShell(key string, on bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE agents SET interactive_shell=$1 WHERE key=$2`, on, key)
	return err
}

// SetAgentWrapupPrompt updates the wrap-up prompt template for one agent.
func (d *DB) SetAgentWrapupPrompt(key, prompt string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE agents SET wrapup_prompt=$1 WHERE key=$2`, prompt, key)
	return err
}

// SetAgentWrapupMaxTurns updates the wrap-up turn budget for one agent.
func (d *DB) SetAgentWrapupMaxTurns(key string, n int) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE agents SET wrapup_max_turns=$1 WHERE key=$2`, n, key)
	return err
}

// SetAgentTaskTimeoutWrapup updates the task-timeout wrap-up prompt and turn budget.
func (d *DB) SetAgentTaskTimeoutWrapup(key, prompt string, maxTurns int) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE agents SET task_timeout_wrapup_prompt=$1, task_timeout_wrapup_max_turns=$2 WHERE key=$3`, prompt, maxTurns, key)
	return err
}

// SetAgentRunSeconds updates the per-run wall-clock budget in seconds for one agent.
func (d *DB) SetAgentRunSeconds(key string, runSecs int) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if runSecs < 0 {
		runSecs = 0
	}
	_, err := d.execBG(`UPDATE agents SET run_seconds=$1 WHERE key=$2`, runSecs, key)
	return err
}

// SetAgentTriggerBehavior updates the trigger run mode, merge mode, and concurrency cap.
func (d *DB) SetAgentTriggerBehavior(key, runMode, mergeMode string, maxParallel int) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	switch runMode {
	case "serial", "parallel":
	default:
		runMode = "serial"
	}
	switch mergeMode {
	case "by_task", "all", "none":
	default:
		mergeMode = "by_task"
	}
	if maxParallel < 0 {
		maxParallel = 0
	}
	_, err := d.execBG(`UPDATE agents SET trigger_run_mode=$1, trigger_merge_mode=$2, trigger_max_parallel=$3 WHERE key=$4`,
		runMode, mergeMode, maxParallel, key)
	return err
}

// PromptVar describes one variable available to an agent prompt template.
type PromptVar struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Example     string `json:"example"`
	Source      string `json:"source"`
}

// PromptVars returns all prompt variables registered for an agent.
func (d *DB) PromptVars(agentID int64) (out []PromptVar, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT var_name,COALESCE(description,''),COALESCE(example,''),source FROM agent_prompt_vars WHERE agent_id=$1 ORDER BY var_name`, agentID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []PromptVar{}
	for rows.Next() {
		var v PromptVar
		if scanErr := rows.Scan(&v.Name, &v.Description, &v.Example, &v.Source); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, v)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// CurrentPrompt returns the active prompt template text for an agent, or empty if unset.
func (d *DB) CurrentPrompt(agentID int64) (string, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var tmpl sql.NullString
	err := d.queryRowBG(`SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`, agentID).Scan(&tmpl)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return tmpl.String, err
}

// SeedPromptIfEmpty inserts the default prompt version when an agent has none.
func (d *DB) SeedPromptIfEmpty(agentID int64, tmpl string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var cur sql.NullInt64
	if err := d.queryRowBG(`SELECT current_prompt_id FROM agents WHERE id=$1`, agentID).Scan(&cur); err != nil {
		return err
	}
	if cur.Valid {
		return nil
	}
	_, err := d.SavePrompt(agentID, tmpl, "Built-in default", "system")
	return err
}

// ResetPromptToDefault appends the default prompt template as the new active version.
func (d *DB) ResetPromptToDefault(agentID int64, tmpl string) (int, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.SavePrompt(agentID, tmpl, "Restored to built-in default", "system")
}

// SavePrompt inserts a new prompt version and activates it for an agent.
func (d *DB) SavePrompt(agentID int64, template, note, by string) (int, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var ver int
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT COALESCE(max(version),0)+1 FROM agent_prompts WHERE agent_id=$1`, agentID).Scan(&ver); scanErr != nil {
		return 0, scanErr
	}
	var pid int64
	if insErr := queryRowTx(d.reqCtx, tx, `INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by) VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')) RETURNING id`,
		agentID, ver, template, note, by).Scan(&pid); insErr != nil {
		return 0, insErr
	}
	if _, updErr := execTx(d.reqCtx, tx, `UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID); updErr != nil {
		return 0, updErr
	}
	return ver, tx.Commit()
}

// PromptVersion is one historical prompt version for an agent.
type PromptVersion struct {
	Version   int       `json:"version"`
	Template  string    `json:"template_text"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"ts"`
}

// ListPromptVersions returns prompt versions for an agent ordered newest first.
func (d *DB) ListPromptVersions(agentID int64) (out []PromptVersion, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT version,template_text,COALESCE(note,''),created_at FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC`, agentID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []PromptVersion{}
	for rows.Next() {
		var v PromptVersion
		if scanErr := rows.Scan(&v.Version, &v.Template, &v.Note, &v.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, v)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// MCPServer configures one external MCP server endpoint and its cached tool names.
type MCPServer struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Transport string          `json:"transport"`
	Command   string          `json:"command,omitempty"`
	Args      json.RawMessage `json:"args"`
	Env       json.RawMessage `json:"env"`
	URL       string          `json:"url,omitempty"`
	Enabled   bool            `json:"enabled"`
	Insecure  bool            `json:"insecure"`
	Tools     []string        `json:"tools,omitempty"`
}

// ListMCP returns all configured MCP servers and their cached tool names.
func (d *DB) ListMCP() ([]*MCPServer, error) {
	assert.That(d != nil, "DB must not be nil")
	out, err := d.queryMCPServers()
	if err != nil {
		return nil, err
	}
	for _, m := range out {
		tools, toolErr := d.MCPToolNames(m.ID)
		if toolErr != nil {
			log.Printf("[config] load MCP tools for server %d failed: %v", m.ID, toolErr)
			continue
		}
		m.Tools = tools
	}
	return out, nil
}

func (d *DB) queryMCPServers() (out []*MCPServer, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT id,name,transport,COALESCE(command,''),args,env,COALESCE(url,''),enabled,insecure FROM mcp_servers ORDER BY id`)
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
		var m MCPServer
		var args, env []byte
		if scanErr := rows.Scan(&m.ID, &m.Name, &m.Transport, &m.Command, &args, &env, &m.URL, &m.Enabled, &m.Insecure); scanErr != nil {
			return nil, scanErr
		}
		m.Args, m.Env = json.RawMessage(args), json.RawMessage(env)
		out = append(out, &m)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// MCPToolNames returns cached tool names for one MCP server.
func (d *DB) MCPToolNames(serverID int64) (out []string, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`, serverID)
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
		var n string
		if scanErr := rows.Scan(&n); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, n)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// MCPTool holds one cached tool name and description for an MCP server.
type MCPTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// MCPToolsDetailed returns cached tool names and descriptions for one MCP server.
func (d *DB) MCPToolsDetailed(serverID int64) (out []MCPTool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT tool_name, COALESCE(description,'') FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`, serverID)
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
		var t MCPTool
		if scanErr := rows.Scan(&t.Name, &t.Description); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, t)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// SaveMCPTools replaces the cached tool list for one MCP server.
func (d *DB) SaveMCPTools(serverID int64, tools []MCPTool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM mcp_tools_cache WHERE server_id=$1`, serverID); delErr != nil {
		return delErr
	}
	for _, t := range tools {
		if _, insErr := execTx(d.reqCtx, tx, `INSERT INTO mcp_tools_cache(server_id, tool_name, description) VALUES ($1,$2,$3)
ON CONFLICT (server_id, tool_name) DO UPDATE SET description=EXCLUDED.description`, serverID, t.Name, t.Description); insErr != nil {
			return insErr
		}
	}
	return tx.Commit()
}

// SaveMCP inserts or updates one MCP server configuration row.
func (d *DB) SaveMCP(m *MCPServer) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(m != nil, "m must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	args, env := string(m.Args), string(m.Env)
	if args == "" {
		args = "[]"
	}
	if env == "" {
		env = "{}"
	}
	if m.ID == 0 {
		var id int64
		err := d.queryRowBG(`INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure) VALUES ($1,$2,NULLIF($3,''),$4,$5,NULLIF($6,''),$7,$8) RETURNING id`,
			m.Name, m.Transport, m.Command, args, env, m.URL, m.Enabled, m.Insecure).Scan(&id)
		return id, err
	}
	_, err := d.execBG(`UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args=$4,env=$5,url=NULLIF($6,''),enabled=$7,insecure=$8 WHERE id=$9`,
		m.Name, m.Transport, m.Command, args, env, m.URL, m.Enabled, m.Insecure, m.ID)
	return m.ID, err
}

// DeleteMCP deletes one MCP server and its agent visibility links.
func (d *DB) DeleteMCP(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, id); delErr != nil {
		return delErr
	}
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM mcp_servers WHERE id=$1`, id); delErr != nil {
		return delErr
	}
	return tx.Commit()
}

// AgentSkillNames returns skill names visible to one agent.
func (d *DB) AgentSkillNames(agentID int64) (out []string, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name`, agentID)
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
		var name string
		if scanErr := rows.Scan(&name); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, name)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// SkillAgents returns agent IDs that can access a skill.
func (d *DB) SkillAgents(skillName string) ([]int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT agent_id FROM agent_skill_visibility WHERE skill_name=$1 AND enabled`, skillName)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return scanInt64Column(rows)
}

// SetAgentSkillVisibility replaces the visible skill list for one agent.
func (d *DB) SetAgentSkillVisibility(agentID int64, names []string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM agent_skill_visibility WHERE agent_id=$1`, agentID); delErr != nil {
		return delErr
	}
	for _, name := range names {
		if _, insErr := execTx(d.reqCtx, tx, `INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`, agentID, name); insErr != nil {
			return insErr
		}
	}
	return tx.Commit()
}

// ToggleSkillVisibility enables or disables one skill for one agent.
func (d *DB) ToggleSkillVisibility(agentID int64, skillName string, on bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if on {
		_, err := d.execBG(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`, agentID, skillName)
		return err
	}
	_, err := d.execBG(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, agentID, skillName)
	return err
}

// DeleteSkillVisibility deletes all visibility rows for one skill.
func (d *DB) DeleteSkillVisibility(skillName string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM agent_skill_visibility WHERE skill_name=$1`, skillName)
	return err
}

// AgentVisible returns resource IDs of kind visible to one agent.
func (d *DB) AgentVisible(agentID int64, kind string) ([]int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND enabled`, agentID, kind)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return scanInt64Column(rows)
}

// ResourceAgents returns agent IDs that can access one resource.
func (d *DB) ResourceAgents(kind string, resourceID int64) ([]int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT agent_id FROM agent_visibility WHERE resource_kind=$1 AND resource_id=$2 AND enabled`, kind, resourceID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return scanInt64Column(rows)
}

// SetAgentVisibilityKind replaces visible resource IDs of kind for one agent.
func (d *DB) SetAgentVisibilityKind(agentID int64, kind string, resourceIDs []int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2`, agentID, kind); delErr != nil {
		return delErr
	}
	for _, rid := range resourceIDs {
		if _, insErr := execTx(d.reqCtx, tx, `INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`, agentID, kind, rid); insErr != nil {
			return insErr
		}
	}
	return tx.Commit()
}

// ToggleVisibility enables or disables one agent resource link.
func (d *DB) ToggleVisibility(agentID int64, kind string, resourceID int64, on bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if on {
		_, err := d.execBG(`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`, agentID, kind, resourceID)
		return err
	}
	_, err := d.execBG(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND resource_id=$3`, agentID, kind, resourceID)
	return err
}
