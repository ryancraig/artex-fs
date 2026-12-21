package agent

import (
	"context"
	"database/sql"
	"log"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/infrashift/lantern/db"
)

// TestMain acquires PostgreSQL advisory lock 7337741002 for the agent test suite.
// This lock prevents DELETE cleanup races against the db and server packages.
func TestMain(m *testing.M) {
	os.Exit(runAgentTestMain(m))
}

func runAgentTestMain(m *testing.M) int {
	dsn, _, err := db.DSN()
	if err != nil {
		return m.Run()
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		return m.Run()
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			log.Printf("close agent test lock conn: %v", closeErr)
		}
	}()
	ctx := context.Background()
	if pingErr := conn.PingContext(ctx); pingErr != nil {
		return m.Run()
	}
	if _, lockErr := conn.ExecContext(ctx, `SELECT pg_advisory_lock(7337741002)`); lockErr != nil {
		return m.Run()
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(7337741002)`); unlockErr != nil {
			log.Printf("unlock agent test advisory lock: %v", unlockErr)
		}
	}()
	return m.Run()
}
