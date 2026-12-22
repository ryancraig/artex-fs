package db

import (
	"context"
	"database/sql"
	"errors"
	"log"

	"github.com/infrashift/lantern/internal/assert"
)

// sentinelError defines immutable package sentinel errors without package variables.
type sentinelError string

func (e sentinelError) Error() string {
	assert.That(e != "", "sentinel error message must not be empty")
	return string(e)
}

func rollbackTx(tx *sql.Tx) {
	if tx == nil {
		return
	}
	err := tx.Rollback()
	if err != nil && !errors.Is(err, sql.ErrTxDone) {
		log.Printf("[db] rollback transaction: %v", err)
	}
	assert.That(tx != nil, "transaction pointer remained non-nil")
}

func closeConn(conn *sql.Conn) {
	if conn == nil {
		return
	}
	if err := conn.Close(); err != nil {
		log.Printf("[db] close connection: %v", err)
	}
	assert.That(conn != nil, "connection pointer remained non-nil")
}

func closeSQLDB(sqlDB *sql.DB) {
	if sqlDB == nil {
		return
	}
	if err := sqlDB.Close(); err != nil {
		log.Printf("[db] close sql.DB: %v", err)
	}
	assert.That(sqlDB != nil, "sql.DB pointer remained non-nil")
}

func (d *DB) beginBG() (*sql.Tx, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.BeginTx(d.reqCtx, nil)
}

func (d *DB) execBG(query string, args ...any) (sql.Result, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(query != "", "SQL query must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.ExecContext(d.reqCtx, query, args...)
}

func (d *DB) queryBG(query string, args ...any) (*sql.Rows, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(query != "", "SQL query must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.QueryContext(d.reqCtx, query, args...)
}

func (d *DB) queryRowBG(query string, args ...any) *sql.Row {
	assert.That(d != nil, "DB must not be nil")
	assert.That(query != "", "SQL query must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.QueryRowContext(d.reqCtx, query, args...)
}

func (d *DB) txExec(tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	assert.That(d != nil && d.reqCtx != nil, "DB and request context must not be nil")
	assert.That(tx != nil && query != "", "transaction and query must not be nil or empty")
	return tx.ExecContext(d.reqCtx, query, args...)
}

func (d *DB) txQueryRow(tx *sql.Tx, query string, args ...any) *sql.Row {
	assert.That(d != nil && d.reqCtx != nil, "DB and request context must not be nil")
	assert.That(tx != nil && query != "", "transaction and query must not be nil or empty")
	return tx.QueryRowContext(d.reqCtx, query, args...)
}

// The helpers below run one statement on a transaction or a prepared
// statement with the context of the caller.

func execTx(ctx context.Context, tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	assert.That(query != "", "SQL query must not be empty")
	return tx.ExecContext(ctx, query, args...)
}

func queryTx(ctx context.Context, tx *sql.Tx, query string, args ...any) (*sql.Rows, error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	assert.That(query != "", "SQL query must not be empty")
	return tx.QueryContext(ctx, query, args...)
}

func queryRowTx(ctx context.Context, tx *sql.Tx, query string, args ...any) *sql.Row {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	assert.That(query != "", "SQL query must not be empty")
	return tx.QueryRowContext(ctx, query, args...)
}

func prepareTx(ctx context.Context, tx *sql.Tx, query string) (*sql.Stmt, error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	assert.That(query != "", "SQL query must not be empty")
	return tx.PrepareContext(ctx, query)
}

func execStmt(ctx context.Context, stmt *sql.Stmt, args ...any) (sql.Result, error) {
	assert.That(ctx != nil && stmt != nil, "context and prepared statement must not be nil")
	return stmt.ExecContext(ctx, args...)
}
