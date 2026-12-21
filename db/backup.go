package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/infrashift/lantern/internal/assert"
)

// BackupTable describes one table name, COPY column order, and row count.
type BackupTable struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
	Rows    int64    `json:"rows"`
}

// TableOpener opens one table COPY stream during a restore.
type TableOpener interface {
	Open() (io.ReadCloser, error)
}

// TableCopier writes one table COPY stream to w and returns the row count.
type TableCopier interface {
	CopyTo(w io.Writer) (int64, error)
}

// TableDumpEmitter receives each backed-up table and its COPY stream copier.
type TableDumpEmitter interface {
	EmitTable(table BackupTable, copier TableCopier) error
}

// RestoreTable holds table metadata and a stream opener for restore.
type RestoreTable struct {
	BackupTable
	Opener TableOpener
}

// PathPrefixMove rewrites stored archive paths from one data directory to another.
type PathPrefixMove struct{ From, FromSeparator, To, ToSeparator string }

func isBackupSkippedTable(name string) bool {
	skipped := name == "server_logs"
	assert.That(!skipped || name == "server_logs", "skipped table invariant")
	return skipped
}

const tableColumnsSQL = `
SELECT c.relname::text, array_agg(a.attname::text ORDER BY a.attnum)
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
WHERE n.nspname = current_schema() AND c.relkind = 'r'
GROUP BY c.relname
ORDER BY c.relname`

func ident(name string) string {
	assert.That(name != "", "SQL identifier must not be empty")
	out := pgx.Identifier{name}.Sanitize()
	assert.That(out != "", "sanitized SQL identifier must not be empty")
	return out
}

func columnList(columns []string) string {
	quoted := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = ident(column)
	}
	assert.That(len(quoted) == len(columns), "quoted column count mismatch")
	return strings.Join(quoted, ", ")
}

type pgxConnAction interface {
	Run(conn *pgx.Conn) error
}

func (d *DB) withPgx(ctx context.Context, action pgxConnAction) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(action != nil, "action must not be nil")
	conn, err := d.Conn(ctx)
	if err != nil {
		return err
	}
	defer closeConn(conn)
	return conn.Raw(func(driverConn any) error {
		native, ok := driverConn.(*stdlib.Conn)
		if !ok {
			return fmt.Errorf("unexpected driver connection %T", driverConn)
		}
		return action.Run(native.Conn())
	})
}

func rollbackPgxTx(ctx context.Context, tx pgx.Tx) {
	assert.That(ctx != nil, "context must not be nil")
	if tx == nil {
		return
	}
	err := tx.Rollback(ctx)
	if err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		log.Printf("[db] rollback pgx transaction: %v", err)
	}
	assert.That(tx != nil, "pgx transaction remained non-nil")
}

func queryTables(ctx context.Context, tx pgx.Tx) ([]BackupTable, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "pgx transaction must not be nil")
	rows, err := tx.Query(ctx, tableColumnsSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tables []BackupTable
	for rows.Next() {
		var table BackupTable
		if scanErr := rows.Scan(&table.Name, &table.Columns); scanErr != nil {
			return nil, scanErr
		}
		if !isBackupSkippedTable(table.Name) {
			tables = append(tables, table)
		}
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return tables, rows.Err()
}

// CountActiveTasks returns the count of non-deleted, active, unpaused tasks.
func (d *DB) CountActiveTasks(ctx context.Context) (int, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var count int
	err := d.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM tasks
WHERE deleted_at IS NULL
  AND paused = false
  AND status NOT IN ('done', 'failed', 'timeout')`).Scan(&count)
	return count, err
}

type pgxTableCopier struct {
	ctx       context.Context
	tx        pgx.Tx
	statement string
}

func (c pgxTableCopier) CopyTo(w io.Writer) (int64, error) {
	assert.That(c.tx != nil, "pgx transaction must not be nil")
	assert.That(w != nil, "w must not be nil")
	assert.That(c.statement != "", "precondition failed: c.statement != ''")
	tag, err := c.tx.Conn().PgConn().CopyTo(c.ctx, w, c.statement)
	return tag.RowsAffected(), err
}

type dumpTablesAction struct {
	ctx     context.Context
	emitter TableDumpEmitter
}

func (a dumpTablesAction) Run(conn *pgx.Conn) error {
	assert.That(conn != nil, "pgx connection must not be nil")
	assert.That(a.emitter != nil, "table dump emitter must not be nil")
	tx, err := conn.BeginTx(a.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackPgxTx(a.ctx, tx)
	tables, err := queryTables(a.ctx, tx)
	if err != nil {
		return err
	}
	for _, table := range tables {
		statement := fmt.Sprintf("COPY %s (%s) TO STDOUT", ident(table.Name), columnList(table.Columns))
		copier := pgxTableCopier{ctx: a.ctx, tx: tx, statement: statement}
		if emitErr := a.emitter.EmitTable(table, copier); emitErr != nil {
			return fmt.Errorf("back up table %s: %w", table.Name, emitErr)
		}
	}
	return nil
}

// DumpTables exports all application tables from one read-only snapshot.
func (d *DB) DumpTables(ctx context.Context, emitter TableDumpEmitter) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(emitter != nil, "emitter must not be nil")
	return d.withPgx(ctx, dumpTablesAction{ctx: ctx, emitter: emitter})
}

type checkRestoreAction struct {
	ctx    context.Context
	tables []BackupTable
}

func (a checkRestoreAction) Run(conn *pgx.Conn) error {
	assert.That(conn != nil, "pgx connection must not be nil")
	assert.That(a.ctx != nil, "context must not be nil")
	tx, err := conn.BeginTx(a.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackPgxTx(a.ctx, tx)
	current, err := queryTables(a.ctx, tx)
	if err != nil {
		return err
	}
	return checkRestoreTables(current, a.tables)
}

// CheckRestoreTables verifies that every backup table and column exists in the schema.
func (d *DB) CheckRestoreTables(ctx context.Context, tables []BackupTable) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	return d.withPgx(ctx, checkRestoreAction{ctx: ctx, tables: tables})
}

func checkRestoreTables(current, tables []BackupTable) error {
	known := make(map[string]map[string]bool, len(current))
	for _, table := range current {
		columns := make(map[string]bool, len(table.Columns))
		for _, column := range table.Columns {
			columns[column] = true
		}
		known[table.Name] = columns
	}
	seen := make(map[string]bool, len(tables))
	for _, table := range tables {
		if seen[table.Name] {
			return fmt.Errorf("table %s is duplicated in the backup", table.Name)
		}
		seen[table.Name] = true
		columns, ok := known[table.Name]
		if !ok {
			return fmt.Errorf("backup contains table %s, which does not exist in the current version", table.Name)
		}
		for _, column := range table.Columns {
			if !columns[column] {
				return fmt.Errorf("backup table %s contains column %s, which does not exist in the current version", table.Name, column)
			}
		}
	}
	assert.That(len(seen) == len(tables), "validated table count mismatch")
	return nil
}

type foreignKey struct{ table, name, definition string }

type restoreTablesAction struct {
	ctx    context.Context
	tables []RestoreTable
	move   PathPrefixMove
}

func (a restoreTablesAction) Run(conn *pgx.Conn) error {
	assert.That(conn != nil, "pgx connection must not be nil")
	assert.That(a.ctx != nil, "context must not be nil")
	tx, err := conn.Begin(a.ctx)
	if err != nil {
		return err
	}
	defer rollbackPgxTx(a.ctx, tx)
	names, keys, err := prepareRestoreTx(a.ctx, tx, a.tables)
	if err != nil {
		return err
	}
	if err := loadRestoredData(a.ctx, tx, a.tables, a.move); err != nil {
		return err
	}
	if err := finalizeRestoreTx(a.ctx, tx, names, keys); err != nil {
		return err
	}
	return tx.Commit(a.ctx)
}

// RestoreTables replaces all application table contents in one transaction.
func (d *DB) RestoreTables(ctx context.Context, tables []RestoreTable, move PathPrefixMove) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	return d.withPgx(ctx, restoreTablesAction{ctx: ctx, tables: tables, move: move})
}

func prepareRestoreTx(ctx context.Context, tx pgx.Tx, tables []RestoreTable) ([]string, []foreignKey, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "pgx transaction must not be nil")
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return nil, nil, fmt.Errorf("coordinate with schema migration: %w", err)
	}
	current, err := queryTables(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	backup := make([]BackupTable, len(tables))
	for i, table := range tables {
		backup[i] = table.BackupTable
	}
	if checkErr := checkRestoreTables(current, backup); checkErr != nil {
		return nil, nil, checkErr
	}
	names := make([]string, len(current))
	for i, table := range current {
		names[i] = ident(table.Name)
	}
	keys, err := listForeignKeys(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	if err := dropForeignKeysAndDisableTriggers(ctx, tx, names, keys); err != nil {
		return nil, nil, err
	}
	if len(names) > 0 {
		if _, err := tx.Exec(ctx, "TRUNCATE "+strings.Join(names, ", ")); err != nil {
			return nil, nil, fmt.Errorf("clear current data: %w", err)
		}
	}
	return names, keys, nil
}

func dropForeignKeysAndDisableTriggers(ctx context.Context, tx pgx.Tx, names []string, keys []foreignKey) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "pgx transaction must not be nil")
	for _, key := range keys {
		if _, err := tx.Exec(ctx, fmt.Sprintf("ALTER TABLE %s DROP CONSTRAINT %s", key.table, ident(key.name))); err != nil {
			return fmt.Errorf("temporarily drop foreign key %s: %w", key.name, err)
		}
	}
	for _, name := range names {
		if _, err := tx.Exec(ctx, "ALTER TABLE "+name+" DISABLE TRIGGER USER"); err != nil {
			return fmt.Errorf("disable trigger %s: %w", name, err)
		}
	}
	return nil
}

func loadRestoredData(ctx context.Context, tx pgx.Tx, tables []RestoreTable, move PathPrefixMove) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "pgx transaction must not be nil")
	for _, table := range tables {
		if err := copyIn(ctx, tx, table); err != nil {
			return fmt.Errorf("restore table %s: %w", table.Name, err)
		}
	}
	if move.From != "" && (move.From != move.To || move.FromSeparator != move.ToSeparator) {
		from := strings.TrimSuffix(move.From, move.FromSeparator) + move.FromSeparator
		to := strings.TrimSuffix(move.To, move.ToSeparator) + move.ToSeparator
		if _, err := tx.Exec(ctx, `
UPDATE task_archives SET archive_path = $2 || replace(substr(archive_path, length($1) + 1), $3, $4)
WHERE left(archive_path, length($1)) = $1`, from, to, move.FromSeparator, move.ToSeparator); err != nil {
			return fmt.Errorf("rewrite archive package paths: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `
UPDATE tasks
SET paused = true,
    pause_reason = CASE WHEN COALESCE(pause_reason, '') = '' THEN 'paused_by_user' ELSE pause_reason END,
    queued = false,
    queued_at = NULL,
    schedule_paused = false,
    schedule_manual_until = NULL,
    active_run_seconds = active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
    run_segment_started_at = NULL
WHERE deleted_at IS NULL
  AND paused = false
  AND status NOT IN ('done', 'failed', 'timeout')`); err != nil {
		return fmt.Errorf("pause unfinished tasks after restore: %w", err)
	}
	return nil
}

func finalizeRestoreTx(ctx context.Context, tx pgx.Tx, names []string, keys []foreignKey) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "pgx transaction must not be nil")
	for _, key := range keys {
		if _, err := tx.Exec(ctx, fmt.Sprintf("ALTER TABLE %s ADD CONSTRAINT %s %s", key.table, ident(key.name), key.definition)); err != nil {
			return fmt.Errorf("restore foreign key %s: %w", key.name, err)
		}
	}
	for _, name := range names {
		if _, err := tx.Exec(ctx, "ALTER TABLE "+name+" ENABLE TRIGGER USER"); err != nil {
			return fmt.Errorf("restore trigger %s: %w", name, err)
		}
	}
	return resetSequences(ctx, tx)
}

func listForeignKeys(ctx context.Context, tx pgx.Tx) ([]foreignKey, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "pgx transaction must not be nil")
	rows, err := tx.Query(ctx, `
SELECT conrelid::regclass::text, conname::text, pg_get_constraintdef(oid)
FROM pg_constraint
WHERE contype = 'f' AND connamespace = current_schema()::regnamespace
ORDER BY 1, 2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []foreignKey
	for rows.Next() {
		var key foreignKey
		if scanErr := rows.Scan(&key.table, &key.name, &key.definition); scanErr != nil {
			return nil, scanErr
		}
		keys = append(keys, key)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return keys, rows.Err()
}

func copyIn(ctx context.Context, tx pgx.Tx, table RestoreTable) (err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(table.Opener != nil, "table.Opener must not be nil")
	data, err := table.Opener.Open()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := data.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	statement := fmt.Sprintf("COPY %s (%s) FROM STDIN", ident(table.Name), columnList(table.Columns))
	tag, err := tx.Conn().PgConn().CopyFrom(ctx, data, statement)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != table.Rows {
		return fmt.Errorf("wrote %d rows, but the backup manifest records %d rows", tag.RowsAffected(), table.Rows)
	}
	return nil
}

func resetSequences(ctx context.Context, tx pgx.Tx) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "pgx transaction must not be nil")
	rows, err := tx.Query(ctx, `
SELECT c.relname::text, a.attname::text, s.seq
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
CROSS JOIN LATERAL (SELECT pg_get_serial_sequence(format('%I.%I', n.nspname, c.relname), a.attname) AS seq) s
WHERE n.nspname = current_schema() AND c.relkind = 'r' AND s.seq IS NOT NULL`)
	if err != nil {
		return err
	}
	type serial struct{ table, column, sequence string }
	var serials []serial
	for rows.Next() {
		var item serial
		if scanErr := rows.Scan(&item.table, &item.column, &item.sequence); scanErr != nil {
			rows.Close()
			return scanErr
		}
		serials = append(serials, item)
	}
	rows.Close()
	if rowErr := rows.Err(); rowErr != nil {
		return rowErr
	}
	for _, item := range serials {
		statement := fmt.Sprintf("SELECT setval($1, COALESCE((SELECT max(%s) FROM %s), 0) + 1, false)", ident(item.column), ident(item.table))
		if _, execErr := tx.Exec(ctx, statement, item.sequence); execErr != nil {
			return fmt.Errorf("reset sequence %s: %w", item.sequence, execErr)
		}
	}
	return nil
}
