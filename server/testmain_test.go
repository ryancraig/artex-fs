package server

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/infrashift/lantern/db"
)

// testMainLockID is the PostgreSQL advisory lock of the server test suite.
const testMainLockID = 7337741002

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite. This prevents cross-package DELETE cleanup races with the
// db/agent packages when you run `go test ./...`.
func TestMain(m *testing.M) {
	// Most tests need a scope, but do not test it. The scope tests set their own.
	if err := os.Setenv("LANTERN_SCOPE_POLICY", filepath.Join("testdata", "scope.json")); err != nil {
		panic(err)
	}
	os.Exit(runLockedServerTests(m))
}

// runLockedServerTests runs the tests of m and returns their exit code. When
// the database is available, the advisory lock stays held while the tests run.
func runLockedServerTests(m *testing.M) int {
	dsn, _, err := db.DSN()
	if err != nil {
		return m.Run()
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		return m.Run()
	}
	defer reportTestMainCleanup("close lock connection", conn.Close)
	ctx := context.Background()
	if conn.PingContext(ctx) != nil {
		return m.Run()
	}
	if _, lockErr := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, testMainLockID); lockErr != nil {
		return m.Run()
	}
	defer reportTestMainCleanup("release advisory lock", func() error {
		_, unlockErr := conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, testMainLockID)
		return unlockErr
	})
	return m.Run()
}

// reportTestMainCleanup runs the cleanup step fn. TestMain has no test value,
// so a failed step goes to the standard error output. The exit code stays.
func reportTestMainCleanup(what string, fn func() error) {
	if err := fn(); err != nil {
		fmt.Fprintf(os.Stderr, "server TestMain: %s: %v\n", what, err)
	}
}
