package db

import (
	"context"
	"database/sql"
	"log"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func runTestSuiteWithLock(m *testing.M) int {
	dsn, _, err := DSN()
	if err != nil {
		return m.Run()
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		return m.Run()
	}
	defer closeSQLDB(conn)
	ctx := context.Background()
	if err := conn.PingContext(ctx); err != nil {
		return m.Run()
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(7337741002)`); err != nil {
		return m.Run()
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(7337741002)`); unlockErr != nil {
			log.Printf("[db-test] unlock advisory lock: %v", unlockErr)
		}
	}()
	return m.Run()
}

// TestMain holds a shared PostgreSQL advisory lock across package test suites.
func TestMain(m *testing.M) {
	os.Exit(runTestSuiteWithLock(m))
}
