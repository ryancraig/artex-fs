package db

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func createTestPendingIntercept(t *testing.T, d *DB, audit *InterceptAudit) int64 {
	t.Helper()
	id, err := d.CreateInterceptPending(0, 0, "approval-detail-test", "test", "Write", []byte(`{"path":"report.md"}`), "[Model] please confirm", audit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(d, `DELETE FROM intercept_pending WHERE id=$1`, id) })
	return id
}

func mustGetInterceptDetail(t *testing.T, d *DB, id int64) *InterceptDetail {
	t.Helper()
	got, err := d.GetInterceptDetail(id)
	if err != nil || got == nil {
		t.Fatalf("get detail %d: got=%+v err=%v", id, got, err)
	}
	return got
}

func runInterceptLegacyAndLazyTest(t *testing.T, d *DB) {
	id := createTestPendingIntercept(t, d, nil)
	got := mustGetInterceptDetail(t, d, id)
	if got.Audit != nil {
		t.Fatalf("legacy audit present: %+v", got)
	}
	createTestPendingIntercept(t, d, &InterceptAudit{UserMessage: "snapshot-only-marker", InitialAction: "ask"})
	items, err := d.ListTaskIntercepts("approval-detail-test")
	if err != nil {
		t.Fatal(err)
	}
	raw := mustMarshalJSON(t, items)
	if strings.Contains(string(raw), "snapshot-only-marker") || strings.Contains(string(raw), `"audit"`) {
		t.Fatal("snapshot leaked into list response")
	}
	missing, err := d.GetInterceptDetail(-1)
	if err != nil || missing != nil {
		t.Fatal("missing record not reported")
	}
}

func runInterceptDecisionRaceTest(t *testing.T, d *DB) {
	id := createTestPendingIntercept(t, d, &InterceptAudit{RunID: "run", ToolUseID: "call", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started"})
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			ok, resolveErr := d.ResolveIntercept(id, "allowed", "allow", "manually approved", "manual")
			if resolveErr != nil {
				t.Error(resolveErr)
			}
			if ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d decisions won", wins.Load())
	}
	if ok, err := d.ResolveIntercept(id, "timeout", "deny", "late timeout"); err != nil || ok {
		t.Fatal("timeout overwrote decision")
	}
	if err := d.CompleteIntercept(id, "different-run", "call", "succeeded", "WRONG", false); err != nil {
		t.Fatal(err)
	}
	got := mustGetInterceptDetail(t, d, id)
	if got.Audit.Output != "" || got.DecisionSource != "manual" {
		t.Fatalf("manual decision source or cross-run result wrong: %+v", got)
	}
	if _, err := d.execBG(`UPDATE intercept_pending SET decision_source='' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if fallback := mustGetInterceptDetail(t, d, id); fallback.DecisionSource != "manual" {
		t.Fatalf("legacy manual source fallback lost: %+v", fallback)
	}
	if err := d.CompleteIntercept(id, "run", "call", "failed", "permission denied", true); err != nil {
		t.Fatal(err)
	}
	got = mustGetInterceptDetail(t, d, id)
	if got.Status != "allowed" || got.Audit.InitialAction != "ask" || got.Audit.ExecutionStatus != "failed" || !got.Audit.OutputTruncated {
		t.Fatalf("wrong details: %+v", got)
	}
	if err := d.CompleteIntercept(id, "run", "call", "succeeded", "late duplicate", false); err != nil {
		t.Fatal(err)
	}
	if got = mustGetInterceptDetail(t, d, id); got.Audit.Output != "permission denied" {
		t.Fatal("duplicate result rewrote output")
	}
}

func runInterceptDeniedAndTimeoutTest(t *testing.T, d *DB) {
	id := createTestPendingIntercept(t, d, &InterceptAudit{RunID: "run", ToolUseID: "call", ExecutionStatus: "not_started"})
	if _, err := d.ResolveIntercept(id, "denied", "deny", "manually denied"); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteIntercept(id, "run", "call", "failed", "Blocked by hook", false); err != nil {
		t.Fatal(err)
	}
	got := mustGetInterceptDetail(t, d, id)
	if got.Audit.ExecutionStatus != "not_executed" || got.Audit.Output != "" {
		t.Fatal("denial presented as executed")
	}
	id = createTestPendingIntercept(t, d, &InterceptAudit{RunID: "run2", ToolUseID: "call2", Correlation: "exact", InitialAction: "ask"})
	if _, err := d.ResolveIntercept(id, "timeout", "allow", "allowed on timeout"); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteIntercept(id, "run2", "call2", "succeeded", "ok", false); err != nil {
		t.Fatal(err)
	}
	got = mustGetInterceptDetail(t, d, id)
	if got.Status != "timeout" || got.Audit.EffectiveAction != "allow" || got.Audit.ExecutionStatus != "succeeded" {
		t.Fatal("timeout action lost")
	}
}

func assertInterceptArchiveRoundTrip(t *testing.T, d *DB, legacy bool) {
	t.Helper()
	id := createTestPendingIntercept(t, d, &InterceptAudit{InitialAction: "ask", ExecutionStatus: "not_started"})
	var raw []byte
	if err := d.queryRowBG(`SELECT row_to_json(ip) FROM intercept_pending ip WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	if legacy {
		delete(row, "audit")
		delete(row, "decision_source")
	}
	archived := mustMarshalJSON(t, []map[string]any{row})
	tx, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	if _, err = execTx(context.Background(), tx, `DELETE FROM intercept_pending WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err = restoreInterceptRows(context.Background(), tx, archived); err != nil {
		t.Fatalf("legacy=%t: %v", legacy, err)
	}
	var status, source string
	var auditJSON []byte
	if err = queryRowTx(context.Background(), tx, `SELECT status, decision_source, audit FROM intercept_pending WHERE id=$1`, id).Scan(&status, &source, &auditJSON); err != nil {
		t.Fatal(err)
	}
	if status != "timeout" || source != "model" {
		t.Fatalf("restored %s/%s", status, source)
	}
	if legacy && len(auditJSON) > 0 {
		t.Fatal("fabricated legacy audit")
	}
	if !legacy {
		var a InterceptAudit
		if err = json.Unmarshal(auditJSON, &a); err != nil {
			t.Fatal(err)
		}
		if a.InitialAction != "ask" || a.EffectiveAction != "deny" || a.ExecutionStatus != "not_executed" {
			t.Fatalf("restored audit: %+v", a)
		}
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
}

func TestInterceptDetails(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDBForTest(d) })
	t.Run("legacy and lazy payload", func(t *testing.T) { runInterceptLegacyAndLazyTest(t, d) })
	t.Run("decision race and exact output", func(t *testing.T) { runInterceptDecisionRaceTest(t, d) })
	t.Run("denied output and timeout allow", func(t *testing.T) { runInterceptDeniedAndTimeoutTest(t, d) })
	t.Run("archive compatibility", func(t *testing.T) {
		assertInterceptArchiveRoundTrip(t, d, true)
		assertInterceptArchiveRoundTrip(t, d, false)
	})
}
