package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestRetestFixedNeedsProof checks that a fixed verdict needs proof traffic,
// and that the store keeps the proof, the tested version and the batch.
func TestRetestFixedNeedsProof(t *testing.T) {
	d, fid := retestDB(t)
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, RetestInput{TestedVersion: " v2.4.1 ", BatchID: "batch-0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	if r.TestedVersion != "v2.4.1" || r.BatchID != "batch-0123456789abcdef" {
		t.Fatalf("version %q batch %q", r.TestedVersion, r.BatchID)
	}
	if ok, startErr := d.StartFindingRetest(t.Context(), r.ID); startErr != nil || !ok {
		t.Fatalf("start=%t %v", ok, startErr)
	}
	noProof := RetestResult{Verdict: "fixed", Summary: "gone", Evidence: "the trigger fails"}
	if err = d.RecordFindingRetestResult(t.Context(), c.ID, noProof); err == nil || !strings.Contains(err.Error(), "needs proof") {
		t.Fatalf("fixed without proof: %v", err)
	}
	tooMany := noProof
	for i := range maxRetestProof + 1 {
		tooMany.ProofTrafficIDs = append(tooMany.ProofTrafficIDs, fmt.Sprintf("1700000000-%04d", i))
	}
	if err = d.RecordFindingRetestResult(t.Context(), c.ID, tooMany); err == nil {
		t.Fatal("more than the proof limit accepted")
	}
	withProof := noProof
	withProof.ProofTrafficIDs = []string{" 1700000000-0001 ", "1700000000-0001", "1700000000-0002"}
	if err = d.RecordFindingRetestResult(t.Context(), c.ID, withProof); err != nil {
		t.Fatal(err)
	}
	if err = d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	latest, err := d.LatestFindingRetests(t.Context(), []int64{fid, fid + 1_000_000})
	if err != nil {
		t.Fatal(err)
	}
	got := latest[fid]
	if got == nil || !got.Verified() || strings.Join(got.ProofTrafficIDs, ",") != "1700000000-0001,1700000000-0002" {
		t.Fatalf("latest retest %+v", got)
	}
	if len(latest) != 1 {
		t.Fatalf("a finding without a retest is in the map: %v", latest)
	}
}

// TestRetestReproducedWithoutProofIsNotVerified checks that the store keeps a
// verdict with no proof traffic, but does not call it verified.
func TestRetestReproducedWithoutProofIsNotVerified(t *testing.T) {
	d, fid := retestDB(t)
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, RetestInput{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if err = d.RecordFindingRetestResult(t.Context(), c.ID, RetestResult{Verdict: "reproduced", Summary: "still there", Evidence: "seen by hand"}); err != nil {
		t.Fatal(err)
	}
	if err = d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	latest, err := d.LatestFindingRetests(t.Context(), []int64{fid})
	if err != nil || latest[fid] == nil || latest[fid].Verified() {
		t.Fatalf("latest %+v err %v", latest[fid], err)
	}
}

// TestOpenTaskFindingsAndTaskRetests checks the queries of a batch retest.
func TestOpenTaskFindingsAndTaskRetests(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer closeDBForTest(d)
	task, err := d.CreateTask(fmt.Sprintf("retest-batch-%d", time.Now().UnixNano()), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)
	ids := make([]int64, 3)
	for i := range ids {
		if ids[i], err = d.AddFinding(task.ID, 0, "sqli", fmt.Sprintf("finding %d", i), "high", "summary", "evidence", "worker", nil); err != nil {
			t.Fatal(err)
		}
		id := ids[i]
		t.Cleanup(func() { cleanupDeleteFinding(d, id) })
	}
	if _, err = d.SetFindingStatus(ids[1], FindingFixed); err != nil {
		t.Fatal(err)
	}
	open, err := d.OpenTaskFindingIDs(t.Context(), task.ID)
	if err != nil || len(open) != 2 || open[0] != ids[0] || open[1] != ids[2] {
		t.Fatalf("open findings %v err %v", open, err)
	}
	for _, fid := range []int64{ids[2], ids[0]} {
		r, _, _, createErr := d.CreateFindingRetest(t.Context(), fid, RetestInput{BatchID: "batch-1"})
		if createErr != nil {
			t.Fatal(createErr)
		}
		conv := *r.ConversationID
		t.Cleanup(func() { cleanupExec(d, `DELETE FROM conversations WHERE id=$1`, conv) })
	}
	rows, err := d.TaskRetests(t.Context(), task.ID)
	if err != nil || len(rows) != 2 || rows[0].FindingID != ids[0] || rows[1].FindingID != ids[2] || rows[0].BatchID != "batch-1" {
		t.Fatalf("task retests %+v err %v", rows, err)
	}
}
