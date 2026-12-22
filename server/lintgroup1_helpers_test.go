package server

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/infrashift/lantern/db"
)

// The helpers in this file serve the test files of lint group 1. They check
// each error, as the gates require (ADR-0006).

// g1Execer is a database handle that runs a statement with a context.
type g1Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// g1CleanupExec runs a cleanup statement and reports an error. The test
// framework cancels the test context before it runs the cleanup functions, so
// this helper uses the background context.
func g1CleanupExec(t testing.TB, d g1Execer, query string, args ...any) {
	t.Helper()
	_, err := d.ExecContext(context.Background(), query, args...)
	checkCleanup(t, query, err)
}

// g1MustExec runs a setup statement, or stops the test.
func g1MustExec(t testing.TB, d g1Execer, query string, args ...any) {
	t.Helper()
	if _, err := d.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

// g1CleanupDeleteTask deletes a task of m in a cleanup function and reports
// an error. It uses the background context, because the test framework
// cancels the test context before it runs the cleanup functions.
func g1CleanupDeleteTask(t testing.TB, m *Manager, id string) {
	t.Helper()
	_, err := m.DeleteTask(context.Background(), id, DeleteTaskOptions{})
	checkCleanup(t, "delete task "+id, err)
}

// g1CleanupDeleteFinding deletes a finding in a cleanup step and reports an
// error.
func g1CleanupDeleteFinding(t testing.TB, pg *db.DB, id int64) {
	t.Helper()
	_, err := pg.DeleteFinding(id)
	checkCleanup(t, "delete finding", err)
}

// g1MustSetBool sets a boolean setting, or stops the test.
func g1MustSetBool(t testing.TB, pg *db.DB, key string, val bool) {
	t.Helper()
	if err := pg.SetBool(key, val); err != nil {
		t.Fatalf("set %s: %v", key, err)
	}
}

// g1MustGetIntelligence reads an intelligence item, or stops the test.
func g1MustGetIntelligence(t testing.TB, pg *db.DB, id int64) *db.Intelligence {
	t.Helper()
	got, err := pg.GetIntelligence(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// g1CleanupDeleteProfile deletes an LLM profile in a cleanup step and reports
// an error. A test can delete the profile itself, so if the profile does not
// exist, that is not an error here.
func g1CleanupDeleteProfile(t testing.TB, pg *db.DB, id int64) {
	t.Helper()
	if err := pg.DeleteProfile(id); err != nil && !errors.Is(err, db.ErrLLMProfileNotFound) {
		t.Errorf("cleanup: delete profile %d: %v", id, err)
	}
}
