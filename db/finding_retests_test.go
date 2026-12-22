package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func retestDB(t *testing.T) (store *DB, findingID int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "retest-test", "test finding", "high", "original summary", "original evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		cleanupDeleteFinding(d, fid)
		closeDBForTest(d)
	})
	return d, fid
}

func assertConcurrentRetestDeduplication(t *testing.T, d *DB, fid int64) {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	ids := make([]int64, 0, 8)
	for range 8 {
		wg.Go(func() {
			r, c, created, err := d.CreateFindingRetest(t.Context(), fid, RetestInput{Notes: "  fixed version v2  "})
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			ids = append(ids, r.ID)
			if created {
				createdCount++
				if c == nil {
					t.Error("created without conversation")
				}
			}
		})
	}
	wg.Wait()
	if createdCount != 1 || len(ids) != 8 {
		t.Fatalf("created=%d ids=%v", createdCount, ids)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatal("duplicate active retests", ids)
		}
	}
}

func assertRetestLifecycleRules(t *testing.T, d *DB, r *FindingRetest) {
	t.Helper()
	ctx := t.Context()
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, RetestResult{Verdict: "fixed", Summary: "summary", Evidence: "proof", ProofTrafficIDs: testProof}); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("pending accepted result", err)
	}
	if ok, startErr := d.StartFindingRetest(ctx, r.ID); startErr != nil || !ok {
		t.Fatalf("start=%t %v", ok, startErr)
	}
	if err := d.RecordFindingRetestResult(ctx, 0, RetestResult{Verdict: "fixed", Summary: "summary", Evidence: "proof", ProofTrafficIDs: testProof}); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("unscoped write accepted", err)
	}
	for range 2 {
		if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, RetestResult{Verdict: "fixed", Summary: "fix verified", Evidence: "the normal control works; the original trigger condition no longer fires", ProofTrafficIDs: testProof}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, RetestResult{Verdict: "reproduced", Summary: "different", Evidence: "proof", ProofTrafficIDs: testProof}); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("overwrote staged result", err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, RetestResult{Verdict: "fixed", Summary: "summary", Evidence: "proof", ProofTrafficIDs: testProof}); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("overwrote sealed result", err)
	}
}

func TestRetestAtomicDeduplicationAndHistory(t *testing.T) {
	d, fid := retestDB(t)
	assertConcurrentRetestDeduplication(t, d, fid)

	rows, err := d.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 {
		t.Fatalf("history=%v err=%v", rows, err)
	}
	r := rows[0]
	if r.Snapshot != nil {
		t.Fatal("history leaks large snapshot")
	}
	ctx := t.Context()
	full, err := d.FindingRetestForConversation(ctx, *r.ConversationID)
	if err != nil || !strings.Contains(string(full.Snapshot), "original evidence") {
		t.Fatalf("snapshot=%+v err=%v", full, err)
	}
	var messages int
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND kind='user'`, *r.ConversationID), &messages)
	if messages != 1 {
		t.Fatalf("messages=%d", messages)
	}
	cleanupExec(d, `UPDATE findings SET evidence='changed evidence' WHERE id=$1`, fid)
	full, err = d.FindingRetestForConversation(ctx, *r.ConversationID)
	if err != nil || strings.Contains(string(full.Snapshot), "changed evidence") {
		t.Fatal("snapshot changed", err)
	}
	assertRetestLifecycleRules(t, d, r)

	f := mustGetFinding(t, d, fid)
	if f.Status != FindingFixed || f.Evidence != "changed evidence" || f.Report != "" {
		t.Fatal("fixed retest did not update only triage", f)
	}
	next, _, created, err := d.CreateFindingRetest(ctx, fid, RetestInput{Notes: "second"})
	if err != nil || !created || next.ID == r.ID {
		t.Fatalf("new history=%+v created=%t err=%v", next, created, err)
	}
	if err = d.FinishFindingRetest(next.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	rows, err = d.ListFindingRetests(fid)
	if err != nil || len(rows) != 2 || rows[0].Status != "failed" || rows[0].Error == "" || rows[1].Verdict != "fixed" {
		t.Fatalf("missing verdict rows=%+v err=%v", rows, err)
	}
}

func TestRetestDeletionAndRestart(t *testing.T) {
	d, fid := retestDB(t)
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, RetestInput{Notes: "delete"})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.DeleteConversation(c.ID); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || rows[0].ConversationID != nil || rows[0].Status != "stopped" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	next, c2, created, err := d.CreateFindingRetest(t.Context(), fid, RetestInput{Notes: "restart"})
	if err != nil || !created {
		t.Fatal("deleted session blocks retry", err)
	}
	if ok, startErr := d.StartFindingRetest(t.Context(), next.ID); startErr != nil || !ok {
		t.Fatal(startErr)
	}
	if err = d.RecoverFindingRetests(); err != nil {
		t.Fatal(err)
	}
	if err = d.FinishFindingRetest(next.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	full, err := d.FindingRetestForConversation(t.Context(), c2.ID)
	if err != nil || full.Status != "stopped" || full.FinishedAt == nil {
		t.Fatalf("restart result overwritten: %+v err=%v", full, err)
	}
	if _, err = d.DeleteFinding(fid); err != nil {
		t.Fatal(err)
	}
	var count int
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM finding_retests WHERE id IN ($1,$2)`, r.ID, next.ID), &count)
	if count != 0 {
		t.Fatal("finding deletion did not cascade")
	}
	cleanupDeleteConversation(d, c2.ID)
}

// testProof is a proof traffic ID for verdicts in tests.
var testProof = []string{"1700000000-0001"}

func TestRetestValidationAndRollback(t *testing.T) {
	d, fid := retestDB(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := d.CreateFindingRetest(ctx, fid, RetestInput{Notes: ""}); err == nil {
		t.Fatal("cancelled creation succeeded")
	}
	for _, args := range [][3]string{{"unknown", "summary", "proof"}, {"fixed", " ", "proof"}, {"fixed", "summary", ""}, {"fixed", strings.Repeat("x", 16001), "proof"}} {
		if err := d.RecordFindingRetestResult(t.Context(), 0, RetestResult{Verdict: args[0], Summary: args[1], Evidence: args[2], ProofTrafficIDs: testProof}); err == nil {
			t.Fatal("bad result accepted", args[0])
		}
	}
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, RetestInput{Notes: "snapshot"})
	if err != nil {
		t.Fatal(err)
	}
	full, err := d.FindingRetestForConversation(t.Context(), c.ID)
	var snap map[string]json.RawMessage
	if err != nil || json.Unmarshal(full.Snapshot, &snap) != nil || len(snap["finding"]) == 0 {
		t.Fatal("invalid snapshot", err)
	}
	if r.Notes != "snapshot" {
		t.Fatal("notes lost")
	}
}

func runRetestTriageCase(t *testing.T, verdict, terminal, want string) {
	d, fid := retestDB(t)
	if _, err := d.SetFindingStatus(fid, FindingInProgress); err != nil {
		t.Fatal(err)
	}
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, RetestInput{Notes: "check triage"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if verdict != "" {
		if err = d.RecordFindingRetestResult(t.Context(), c.ID, RetestResult{Verdict: verdict, Summary: "summary", Evidence: "proof", ProofTrafficIDs: testProof}); err != nil {
			t.Fatal(err)
		}
	}
	if f := mustGetFinding(t, d, fid); f.Status != FindingInProgress {
		t.Fatal("staged verdict changed triage", f)
	}
	if err = d.FinishFindingRetest(r.ID, terminal, ""); err != nil {
		t.Fatal(err)
	}
	if f := mustGetFinding(t, d, fid); f.Status != want || f.Evidence != "original evidence" {
		t.Fatalf("finding=%+v want=%s", f, want)
	}
	// A replayed FinishFindingRetest call does not overwrite a later user triage change.
	if _, err = d.SetFindingStatus(fid, FindingIgnored); err != nil {
		t.Fatal(err)
	}
	if err = d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if f := mustGetFinding(t, d, fid); f.Status != FindingIgnored {
		t.Fatal("replayed completion overwrote triage", f)
	}
}

func TestRetestFixedTriageOnlyAfterSuccessfulCompletion(t *testing.T) {
	for _, tc := range []struct{ verdict, terminal, want string }{
		{"fixed", "completed", FindingFixed},
		{"fixed", "failed", FindingInProgress},
		{"fixed", "stopped", FindingInProgress},
		{"reproduced", "completed", FindingInProgress},
		{"inconclusive", "completed", FindingInProgress},
		{"", "completed", FindingInProgress},
	} {
		t.Run(tc.verdict+"/"+tc.terminal, func(t *testing.T) {
			runRetestTriageCase(t, tc.verdict, tc.terminal, tc.want)
		})
	}
}
