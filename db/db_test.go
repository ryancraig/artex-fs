package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type deadlockExecer struct {
	failCount int
	attempts  int
}

func (e *deadlockExecer) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	e.attempts++
	if e.attempts <= e.failCount {
		return nil, &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
	}
	return nil, nil
}

type fixedErrorExecer struct {
	err      error
	attempts int
}

func (e *fixedErrorExecer) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	e.attempts++
	return nil, e.err
}

type recordingSleeper struct {
	t      *testing.T
	fail   bool
	delays []time.Duration
}

func (s *recordingSleeper) Sleep(delay time.Duration) {
	if s.fail {
		s.t.Fatal("non-deadlock error must not be retried")
	}
	s.delays = append(s.delays, delay)
}

func TestApplySchemaRetriesOnlyDeadlocks(t *testing.T) {
	execer := &deadlockExecer{failCount: 2}
	sleeper := &recordingSleeper{t: t}
	err := applySchemaWithRetry(t.Context(), execer, sleeper)
	if err != nil {
		t.Fatal(err)
	}
	if execer.attempts != 3 {
		t.Fatalf("schema attempts=%d, want 3", execer.attempts)
	}
	wantDelays := schemaDeadlockRetryDelays()
	if len(sleeper.delays) != 2 || sleeper.delays[0] != wantDelays[0] || sleeper.delays[1] != wantDelays[1] {
		t.Fatalf("schema retry delays=%v", sleeper.delays)
	}

	nonRetryable := errors.New("permission denied")
	errExecer := &fixedErrorExecer{err: nonRetryable}
	err = applySchemaWithRetry(t.Context(), errExecer, &recordingSleeper{t: t, fail: true})
	if !errors.Is(err, nonRetryable) || errExecer.attempts != 1 {
		t.Fatalf("non-retryable result: attempts=%d err=%v", errExecer.attempts, err)
	}
}

func testDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	return dsn
}

// TestOpenSeed opens PostgreSQL, applies the schema, and verifies seeded agents.
func TestOpenSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer func() {
		if closeErr := d.Close(); closeErr != nil {
			t.Errorf("close db: %v", closeErr)
		}
	}()

	defs := builtinAgentDefs()
	wantAgents := len(defs)
	var agents int
	if scanErr := d.QueryRowContext(t.Context(), `SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); scanErr != nil {
		t.Fatal(scanErr)
	}
	if agents != wantAgents {
		t.Fatalf("want %d builtin agents, got %d", wantAgents, agents)
	}

	wantPlannerVars := 0
	for _, a := range defs {
		if a.key == "planner" {
			wantPlannerVars = len(a.vars)
			break
		}
	}
	var plannerVars int
	if scanErr := d.QueryRowContext(t.Context(), `
SELECT count(*) FROM agent_prompt_vars v
JOIN agents a ON a.id = v.agent_id
WHERE a.key = 'planner'`).Scan(&plannerVars); scanErr != nil {
		t.Fatal(scanErr)
	}
	if plannerVars < wantPlannerVars {
		t.Fatalf("want at least %d planner vars, got %d", wantPlannerVars, plannerVars)
	}

	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := d2.Close(); closeErr != nil {
			t.Errorf("close db2: %v", closeErr)
		}
	}()
	if err := d2.QueryRowContext(t.Context(), `SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("after re-open want %d agents, got %d", wantAgents, agents)
	}
}
