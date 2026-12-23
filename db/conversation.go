package db

import (
	"database/sql"
	"errors"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// ConvTokenSummary holds summed result-row token totals for one conversation.
type ConvTokenSummary struct {
	LLMProfileID     *int64 `json:"llm_profile_id"`
	CreatedAt        string `json:"created_at"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// ConversationTokenSummaries returns one summed token row per conversation.
func (d *DB) ConversationTokenSummaries() (out []ConvTokenSummary, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT c.llm_profile_id, c.created_at::text,
       COALESCE(sum(ca.input_tokens),0), COALESCE(sum(ca.output_tokens),0),
       COALESCE(sum(ca.cache_read_tokens),0), COALESCE(sum(ca.cache_write_tokens),0)
FROM conversations c
LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
GROUP BY c.id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []ConvTokenSummary{}
	for rows.Next() {
		var s ConvTokenSummary
		var pid sql.NullInt64
		if scanErr := rows.Scan(&pid, &s.CreatedAt, &s.InputTokens, &s.OutputTokens, &s.CacheReadTokens, &s.CacheWriteTokens); scanErr != nil {
			return nil, scanErr
		}
		if pid.Valid {
			v := pid.Int64
			s.LLMProfileID = &v
		}
		out = append(out, s)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// Conversation is one chat thread bound to an agent key.
type Conversation struct {
	ID           int64      `json:"id"`
	AgentKey     string     `json:"agent_key"`
	Title        string     `json:"title"`
	LLMProfileID *int64     `json:"llm_profile_id,omitempty"`
	Pinned       bool       `json:"pinned"`
	PinnedAt     *time.Time `json:"pinned_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// ConversationPatch holds optional title and pin updates for a conversation.
type ConversationPatch struct {
	Title  *string
	Pinned *bool
}

const convCols = `id, agent_key, title, llm_profile_id, pinned_at, created_at, updated_at`

func scanConv(row interface{ Scan(...any) error }) (Conversation, error) {
	assert.That(row != nil, "row scanner must not be nil")
	var c Conversation
	var pinnedAt sql.NullTime
	err := row.Scan(&c.ID, &c.AgentKey, &c.Title, &c.LLMProfileID, &pinnedAt, &c.CreatedAt, &c.UpdatedAt)
	if pinnedAt.Valid {
		c.Pinned = true
		c.PinnedAt = &pinnedAt.Time
	}
	return c, err
}

// CreateConversation creates a new conversation row for agentKey.
func (d *DB) CreateConversation(agentKey, title string, llmProfileID *int64) (*Conversation, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)

	c, err := scanConv(d.txQueryRow(tx, `
INSERT INTO conversations(agent_key, title, llm_profile_id) VALUES ($1, $2, NULL)
RETURNING `+convCols, agentKey, title))
	if err != nil {
		return nil, err
	}
	if lockErr := lockLLMProfileForReference(d.reqCtx, tx, llmProfileID); lockErr != nil {
		return nil, lockErr
	}
	if llmProfileID != nil {
		c, err = scanConv(d.txQueryRow(tx, `UPDATE conversations SET llm_profile_id=$2
WHERE id=$1 RETURNING `+convCols, c.ID, llmProfileID))
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConversationProfile sets or clears the LLM profile override on one conversation.
func (d *DB) UpdateConversationProfile(id int64, llmProfileID *int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)

	var lockedID int64
	if err := d.txQueryRow(tx, `SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&lockedID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return tx.Commit()
		}
		return err
	}
	if err := lockLLMProfileForReference(d.reqCtx, tx, llmProfileID); err != nil {
		return err
	}
	if _, err := d.txExec(tx, `UPDATE conversations SET llm_profile_id=$2 WHERE id=$1`, id, llmProfileID); err != nil {
		return err
	}
	return tx.Commit()
}

// ListConversations returns all conversations with pinned threads first, then newest updated.
func (d *DB) ListConversations() (out []*Conversation, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + convCols + ` FROM conversations
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []*Conversation{}
	for rows.Next() {
		c, scanErr := scanConv(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, &c)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// GetConversation returns one conversation by ID, or nil if absent.
func (d *DB) GetConversation(id int64) (*Conversation, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	c, err := scanConv(d.queryRowBG(`SELECT `+convCols+` FROM conversations WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConversation applies title and pin fields from patch and returns the updated row.
func (d *DB) UpdateConversation(id int64, patch ConversationPatch) (*Conversation, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	c, err := scanConv(d.queryRowBG(`UPDATE conversations SET
	title = CASE WHEN $2::boolean THEN $3 ELSE title END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END
WHERE id=$1
RETURNING `+convCols, id, patch.Title != nil, patch.Title, patch.Pinned))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// RenameConversation updates the title of one conversation.
func (d *DB) RenameConversation(id int64, title string) error {
	assert.That(d != nil, "DB must not be nil")
	_, err := d.UpdateConversation(id, ConversationPatch{Title: &title})
	return err
}

// RenameConversationIfTitle updates a conversation title only if it still matches an initial placeholder.
func (d *DB) RenameConversationIfTitle(id int64, title, initial string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE conversations SET title=$2
WHERE id=$1 AND title IN ('', 'New conversation', '新对话', $3)`, id, title, initial)
	return err
}

// TouchConversation sets updated_at to the current time for one conversation.
func (d *DB) TouchConversation(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE conversations SET updated_at=now() WHERE id=$1`, id)
	return err
}

// DeleteConversation deletes one conversation by ID.
func (d *DB) DeleteConversation(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM conversations WHERE id=$1`, id)
	return err
}

// DeleteConversations deletes conversations in ids and returns the deleted IDs.
func (d *DB) DeleteConversations(ids []int64) (deleted []int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	if len(ids) == 0 {
		return []int64{}, nil
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`DELETE FROM conversations WHERE id=ANY($1::bigint[]) RETURNING id`, ids)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	deleted, err = scanInt64Column(rows)
	if err != nil {
		return nil, err
	}
	if deleted == nil {
		deleted = []int64{}
	}
	return deleted, nil
}

// AppendConvActivity inserts one conversation activity step and returns its ID.
func (d *DB) AppendConvActivity(convID int64, a Activity) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var id int64
	err := d.queryRowBG(`
INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),$9,$10,$11,$12)
RETURNING id`, convID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError,
		utf8Clean(a.Summary), utf8Clean(a.Detail), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens).Scan(&id)
	return id, err
}

const convActivitySummaryCols = `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`

func scanConvActivityRows(rows *sql.Rows, sinceID int64) ([]Activity, int64, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := []Activity{}
	cursor := sinceID
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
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

// ConvActivityList returns conversation steps after sinceID and the new cursor.
func (d *DB) ConvActivityList(convID, sinceID int64, limit int) (out []Activity, cursor int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if limit <= 0 {
		limit = 500
	}
	assert.That(limit > 0, "query limit must be positive")
	rows, err := d.queryBG(`SELECT `+convActivitySummaryCols+`
FROM conversation_activities WHERE conversation_id=$1 AND id>$2 ORDER BY id LIMIT $3`, convID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanConvActivityRows(rows, sinceID)
}

// ConvActivityPage returns one reverse-paginated slice of conversation steps in oldest-first order.
func (d *DB) ConvActivityPage(convID, before int64, limit int) (out []Activity, hasMore bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if limit <= 0 {
		limit = 200
	}
	assert.That(limit > 0, "query limit must be positive")
	rows, err := d.queryBG(`SELECT `+convActivitySummaryCols+`
FROM conversation_activities
WHERE conversation_id=$1 AND ($2 <= 0 OR id < $2)
ORDER BY id DESC LIMIT $3`, convID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	desc, _, err := scanConvActivityRows(rows, 0)
	if err != nil {
		return nil, false, err
	}
	out, hasMore = reverseActivities(desc, limit)
	return out, hasMore, nil
}

// ConvActivityDetail returns the full detail text for one conversation activity step.
func (d *DB) ConvActivityDetail(convID, id int64) (string, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var s sql.NullString
	err := d.queryRowBG(`SELECT detail FROM conversation_activities WHERE id=$1 AND conversation_id=$2`, id, convID).Scan(&s)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return s.String, err
}
