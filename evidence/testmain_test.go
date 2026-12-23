package evidence

import (
	"context"
	"os"
	"testing"

	"github.com/infrashift/lantern/db"
)

// TestMain initializes a fresh database and holds the shared suite lock.
func TestMain(m *testing.M) {
	if os.Getenv("LANTERN_PG_DSN") == "" {
		os.Exit(m.Run())
	}
	os.Exit(runEvidenceSuite(m))
}

func runEvidenceSuite(m *testing.M) int {
	ctx := context.Background()
	pg, err := db.Open(os.Getenv("LANTERN_PG_DSN"))
	if err != nil {
		panic(err)
	}
	defer func() {
		if cerr := pg.Close(); cerr != nil {
			_ = cerr
		}
	}()
	conn, err := pg.Conn(ctx)
	if err != nil {
		panic(err)
	}
	defer func() {
		if cerr := conn.Close(); cerr != nil {
			_ = cerr
		}
	}()
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock(7337741002)`); err != nil {
		panic(err)
	}
	defer func() {
		if _, uerr := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(7337741002)`); uerr != nil {
			_ = uerr
		}
	}()
	return m.Run()
}
