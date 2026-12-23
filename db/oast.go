package db

import (
	"database/sql"
	"errors"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

const oastSchema = `
CREATE TABLE IF NOT EXISTS oast_tokens (
    token       TEXT PRIMARY KEY,
    task_id     BIGINT NOT NULL DEFAULT 0,
    label       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oast_tokens_task ON oast_tokens(task_id);

CREATE TABLE IF NOT EXISTS oast_interactions (
    id          BIGSERIAL PRIMARY KEY,
    token       TEXT NOT NULL,
    task_id     BIGINT NOT NULL DEFAULT 0,
    proto       TEXT NOT NULL DEFAULT 'http',
    method      TEXT NOT NULL DEFAULT '',
    host        TEXT NOT NULL DEFAULT '',
    path        TEXT NOT NULL DEFAULT '',
    peer        TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL DEFAULT '',
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_token ON oast_interactions(token, id);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_task ON oast_interactions(task_id, id);
`

// OASTToken is one created callback token.
type OASTToken struct {
	Token     string    `json:"token"`
	TaskID    int64     `json:"task_id"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// OASTInteraction is one callback received by the OAST listener.
type OASTInteraction struct {
	ID        int64     `json:"id"`
	Token     string    `json:"token"`
	TaskID    int64     `json:"task_id"`
	Proto     string    `json:"proto"`
	Method    string    `json:"method"`
	Host      string    `json:"host"`
	Path      string    `json:"path"`
	Peer      string    `json:"peer"`
	UserAgent string    `json:"user_agent"`
	Body      string    `json:"body"`
	Received  time.Time `json:"received_at"`
}

// EnsureOASTTables creates the OAST tables when absent.
func (d *DB) EnsureOASTTables() error {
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
	if _, err := execTx(d.reqCtx, tx, oastSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertOASTToken stores a new callback token row.
func (d *DB) InsertOASTToken(token string, taskID int64, label string, expiresAt time.Time) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`
INSERT INTO oast_tokens(token, task_id, label, expires_at)
VALUES($1,$2,$3,$4)`, token, taskID, label, expiresAt)
	return err
}

// LookupOASTToken returns the token row and true, or false if the token is unknown.
func (d *DB) LookupOASTToken(token string) (OASTToken, bool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var t OASTToken
	err := d.queryRowBG(`
SELECT token, task_id, label, created_at, expires_at
FROM oast_tokens WHERE token=$1`, token).
		Scan(&t.Token, &t.TaskID, &t.Label, &t.CreatedAt, &t.ExpiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return OASTToken{}, false, nil
		}
		return OASTToken{}, false, err
	}
	return t, true, nil
}

// InsertOASTInteraction inserts one OAST callback row and returns its ID.
func (d *DB) InsertOASTInteraction(in OASTInteraction) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var id int64
	err := d.queryRowBG(`
INSERT INTO oast_interactions(token, task_id, proto, method, host, path, peer, user_agent, body)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING id`,
		in.Token, in.TaskID, in.Proto, in.Method, in.Host, in.Path, in.Peer, in.UserAgent, in.Body).Scan(&id)
	return id, err
}

// ListOASTInteractions returns callbacks for token after afterID, up to limit.
func (d *DB) ListOASTInteractions(token string, afterID int64, limit int) (out []OASTInteraction, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := d.queryBG(`
SELECT id, token, task_id, proto, method, host, path, peer, user_agent, body, received_at
FROM oast_interactions
WHERE token=$1 AND id>$2
ORDER BY id
LIMIT $3`, token, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []OASTInteraction{}
	for rows.Next() {
		var in OASTInteraction
		if scanErr := rows.Scan(&in.ID, &in.Token, &in.TaskID, &in.Proto, &in.Method, &in.Host,
			&in.Path, &in.Peer, &in.UserAgent, &in.Body, &in.Received); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, in)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}
