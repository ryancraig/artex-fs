package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/evidence"
)

type failingFindingRecorder struct{}

func (failingFindingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("fixture persistence failed")
}

func TestReportFindingOptionalTrafficWithoutCapture(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	task, err := d.CreateTask("TCP evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := &findingNoticeCounter{}
	ts.notifyFinding = notices
	for _, refs := range []string{"", `,"traffic_refs":[]`, `,"traffic_refs":null`} {
		res, callErr := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TCP","severity":"low","summary":"verified TCP fixture","location":{"weakness":"CWE-200","target":"fixture.invalid"},"evidence":"command output proves the finding"`+refs+`}`), nil)
		if callErr != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
			t.Fatalf("optional traffic rejected: %v %s", callErr, res.Flatten())
		}
		var out db.RecordedFinding
		if unmarshalErr := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); unmarshalErr != nil {
			t.Fatal(unmarshalErr)
		}
		f, getErr := d.GetFinding(out.FindingID)
		if getErr != nil || f == nil || len(out.Traffic.Bindings) != 0 || f.Evidence != "command output proves the finding" {
			t.Fatalf("lost non-HTTP evidence: %+v %v", f, getErr)
		}
	}
	if notices.count != 3 {
		t.Fatalf("successful reports notified %d times", notices.count)
	}
}

func TestReportFindingAtomicContract(t *testing.T) {
	on := true
	ctx := WithRuntimeHooks(t.Context(), &testRuntimeHooks{trafficBinding: &on})
	d := testDB(t)
	mustCloseDB(t, d)
	task, err := d.CreateTask("report contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	notices := &findingNoticeCounter{}
	ts.notifyFinding = notices
	call := func(body string) string {
		t.Helper()
		res, callErr := ts.addFinding().Call(ctx, json.RawMessage(body), nil)
		if callErr != nil {
			t.Fatal(callErr)
		}
		return res.Flatten()
	}
	ts.SetFindingRecorder(failingFindingRecorder{})
	if got := call(`{"vulnclass":"TEST","summary":"fail","location":{"weakness":"CWE-200","target":"fixture.invalid"},"severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "persistence failed") {
		t.Fatal(got)
	}
	if notices.count != 0 || ts.writes.Findings != 0 {
		t.Fatal("notified before commit")
	}
	ts.SetFindingRecorder(nil)
	got := call(`{"vulnclass":"TEST","summary":"legacy report","location":{"weakness":"CWE-200","target":"fixture.invalid"},"severity":"low"}`)
	lines := strings.SplitN(got, "\n", 2)
	if len(lines) != 2 {
		t.Fatal(got)
	}
	var out db.RecordedFinding
	if err = json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatal(err)
	}
	if lines[0] != fmt.Sprintf("finding recorded: %d", out.NodeID) || out.FindingID <= 0 || notices.count != 1 {
		t.Fatal(got)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || f == nil || f.NodeID == nil || *f.NodeID != out.NodeID {
		t.Fatalf("wrong finding/node mapping: %+v %v", f, err)
	}
	if got = call(`{"vulnclass":"TEST","summary":"no storage","location":{"weakness":"CWE-200","target":"fixture.invalid"},"severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "not recorded") {
		t.Fatal(got)
	}
	if notices.count != 1 {
		t.Fatal("failed tool triggered reporter")
	}
}

func TestReportFindingUsesTheLocationForDuplicates(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	task, err := d.CreateTask("location", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	call := func(words, path string) string {
		t.Helper()
		body := fmt.Sprintf(`{"vulnclass":%q,"summary":%q,"severity":"high","evidence":"response","location":{"weakness":"CWE-639","target":"example.com","method":"GET","path":%q}}`, words, words, path)
		res, callErr := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if callErr != nil {
			t.Fatal(callErr)
		}
		return res.Flatten()
	}
	if got := call("IDOR", "/orders/1"); !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatal(got)
	}
	if got := call("Broken access control", "/orders/2"); !strings.HasPrefix(got, "duplicate finding skipped") {
		t.Fatalf("new words made a second finding: %s", got)
	}
	if got := call("IDOR", "/invoices/1"); !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("a different path is a different finding: %s", got)
	}
	found, err := ts.ts.ListFindingCandidates(10)
	if err != nil || len(found) != 2 || found[1].Location.Path != "/orders/1" {
		t.Fatalf("stored findings: %+v %v", found, err)
	}
}

func TestSeriousFindingNeedsProof(t *testing.T) {
	a := reportFindingArgs{Severity: "critical", Evidence: " "}
	if !a.needsProof(nil) || a.needsProof([]db.TrafficRef{{TrafficID: "1"}}) {
		t.Fatal("a critical finding must have evidence or traffic")
	}
	a.Severity = "medium"
	if a.needsProof(nil) {
		t.Fatal("a medium finding can have no proof")
	}
}
