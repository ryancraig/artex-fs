package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// FindingRetestAgentKey identifies the retest agent in conversations.
const FindingRetestAgentKey = "retester"

// ErrRetestNotRunning reports that a retest run is not active.
const ErrRetestNotRunning = sentinelError("this retest has ended or has not started; start a new retest from the finding detail page")

// FindingRetest holds one historical or active finding retest record.
type FindingRetest struct {
	ID             int64           `json:"id"`
	FindingID      int64           `json:"finding_id"`
	ConversationID *int64          `json:"conversation_id"`
	Status         string          `json:"status"`
	Verdict        string          `json:"verdict"`
	Notes          string          `json:"notes"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	Summary        string          `json:"summary"`
	Evidence       string          `json:"evidence"`
	Error          string          `json:"error"`
	CreatedAt      time.Time       `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
}

const retestCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at`

// ActiveFindingRetest is the compact status payload for active retests.
type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

// ListActiveFindingRetests returns all pending and active finding retests.
func (d *DB) ListActiveFindingRetests(ctx context.Context) (items []ActiveFindingRetest, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	items = []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if scanErr := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(items != nil, "result items must not be nil")
	return items, nil
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	assert.That(row != nil, "row scanner must not be nil")
	r := &FindingRetest{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateFindingRetest snapshots one finding, creates its retest conversation, and saves the initial prompt.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	title, snapshot, err := loadRetestSnapshotTx(ctx, tx, findingID)
	if err != nil {
		return nil, nil, false, err
	}
	active, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil || active != nil {
		return active, nil, false, err
	}
	r, conv, err := insertFindingRetestTx(ctx, tx, findingID, title, notes, snapshot)
	if err != nil {
		return nil, nil, false, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, nil, false, commitErr
	}
	assert.That(r != nil, "r must not be nil")
	assert.That(conv != nil, "conv must not be nil")
	return r, conv, true, nil
}

func loadRetestSnapshotTx(ctx context.Context, tx *sql.Tx, findingID int64) (title string, snapshot []byte, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &snapshot)
	if err != nil {
		return "", nil, err
	}
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	assert.That(title != "", "retest title must not be empty")
	return title, snapshot, nil
}

func insertFindingRetestTx(ctx context.Context, tx *sql.Tx, findingID int64, title, notes string, snapshot []byte) (*FindingRetest, *Conversation, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title) VALUES ($1,$2) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("Retest #%d · %s", findingID, title)))
	if err != nil {
		return nil, nil, err
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, nil, err
	}
	msg := r.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("Please retest finding #%d", findingID), msg)
	if err != nil {
		return nil, nil, err
	}
	assert.That(r != nil, "r must not be nil")
	assert.That(r.ID > 0, "precondition failed: r.ID > 0")
	return r, &c, nil
}

// InitialMessage builds the user prompt for a finding retest run.
func (r *FindingRetest) InitialMessage() string {
	assert.That(r != nil, "finding retest must not be nil")
	msg := fmt.Sprintf("Please retest finding #%d. First call get_finding_retest_context to read the original evidence and constraints linked to this conversation, then perform targeted verification, and finally call record_finding_retest_result to save the verdict.", r.FindingID)
	if r.Notes != "" {
		msg += "\n\nAdditional notes for this retest:\n" + r.Notes
	}
	assert.That(msg != "", "initial retest message must not be empty")
	return msg
}

// ListFindingRetests returns all retests for one finding ordered newest first.
func (d *DB) ListFindingRetests(findingID int64) (out []*FindingRetest, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []*FindingRetest{}
	for rows.Next() {
		r, scanErr := scanRetest(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// FindingRetestForConversation returns the retest row and snapshot for one conversation.
func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot)
	return r, err
}

// FailPendingRetestForConversation marks an unfinished conversation retest as failed.
func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

// StartFindingRetest moves one pending retest to the active state.
func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingRetestResult records the retest verdict for an active conversation.
func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if verdict != "reproduced" && verdict != "fixed" && verdict != "inconclusive" {
		return errors.New("verdict must be reproduced / fixed / inconclusive")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary and evidence must not be empty; if it cannot be confirmed, describe what was actually checked and what blocked it")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("retest verdict too long (summary ≤ 16KB, evidence ≤ 128KB)")
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4
	WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrRetestNotRunning
	}
	return nil
}

// FinishFindingRetest finalizes a retest and marks the finding fixed on a fixed verdict.
func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	assert.That(d != nil, "DB must not be nil")
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var findingID int64
	err = d.txQueryRow(tx, `SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var finalStatus, verdict string
	err = d.txQueryRow(tx, `UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'The agent did not save a retest verdict; review the conversation and retest again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict`, id, status, reason).Scan(&finalStatus, &verdict)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if finalStatus == "completed" && verdict == "fixed" {
		assert.That(d.reqCtx != nil, "DB request context must not be nil")
		if _, _, _, _, statusErr := SetFindingStatusTx(d.reqCtx, tx, findingID, FindingFixed); statusErr != nil {
			return statusErr
		}
	}
	return tx.Commit()
}

// RecoverFindingRetests stops any pending or active retests left open across restart.
func (d *DB) RecoverFindingRetests() error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE finding_retests SET status='stopped', error='Service restarted and the retest was interrupted; please start it again', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}
