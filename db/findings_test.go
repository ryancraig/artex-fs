package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDeleteFinding verifies that DeleteFinding removes both the finding row and its exploration node.
func TestDeleteFinding(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	tk, err := d.CreateTask("delete finding test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, tk.ID)

	// seed a finding node in the task's exploration graph, then a findings row on it
	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "XSS", "Reflected XSS", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	n, err := d.DeleteFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("DeleteFinding rows: want 1, got %d", n)
	}
	if f, getErr := d.GetFinding(fid); getErr != nil || f != nil {
		t.Fatalf("finding row should be gone, got %+v err=%v", f, getErr)
	}
	var cnt int
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, nodeID), &cnt)
	if cnt != 0 {
		t.Fatalf("originating finding node should be deleted, still %d", cnt)
	}

	// DeleteFinding returns 0 rows and nil error for an absent finding.
	if n, err := d.DeleteFinding(fid); err != nil || n != 0 {
		t.Fatalf("re-delete: want (0,nil), got (%d,%v)", n, err)
	}
}

func seedTestFindingsForPagination(t *testing.T, d *DB, vc string) []int64 {
	t.Helper()
	seed := []struct {
		sev, status, name string
	}{
		{"critical", "pending", "critical finding title"},
		{"high", "resolved", ""},
		{"high", "resolved", ""},
		{"high", "pending", ""},
		{"low", "resolved", ""},
		{"low", "resolved", ""},
	}
	var ids []int64
	for i, s := range seed {
		id, err := d.AddFinding(0, 0, vc, s.name, s.sev, "summary", "poc", "tester", nil)
		if err != nil {
			t.Fatalf("AddFinding[%d]: %v", i, err)
		}
		if _, err = d.SetFindingStatus(id, s.status); err != nil {
			t.Fatalf("SetFindingStatus[%d]: %v", i, err)
		}
		ids = append(ids, id)
	}
	return ids
}

func assertFindingsQueryAndSeverityUpdate(t *testing.T, d *DB, vc string, ids []int64) {
	t.Helper()
	one := mustGetFinding(t, d, ids[0])
	if one.ID != ids[0] || one.Severity != "critical" || one.Name != "critical finding title" || one.Report != "" {
		t.Fatalf("GetFinding mismatch: %+v", one)
	}
	if _, err := d.execBG(`UPDATE findings SET report=$1 WHERE id=$2`, "# Report\nbody text", ids[0]); err != nil {
		t.Fatal(err)
	}
	if one = mustGetFinding(t, d, ids[0]); one.Report != "# Report\nbody text" {
		t.Fatalf("report not read back: %q", one.Report)
	}
	for _, test := range []struct {
		name  string
		query string
		want  int
	}{
		{name: "name", query: "critical finding title", want: 1},
		{name: "summary", query: "summary", want: 6},
		{name: "evidence", query: "poc", want: 6},
		{name: "report", query: "body text", want: 1},
		{name: "case insensitive vulnclass", query: strings.ToUpper(vc), want: 6},
	} {
		t.Run("query_"+test.name, func(t *testing.T) {
			matches, searchTotal, searchErr := d.ListFindingsPage(FindingFilter{VulnClass: vc, Query: test.query}, 1, 20)
			if searchErr != nil || searchTotal != test.want || len(matches) != test.want {
				t.Fatalf("query %q: len=%d total=%d err=%v, want %d", test.query, len(matches), searchTotal, searchErr, test.want)
			}
		})
	}
	if _, err := d.execBG(`UPDATE findings SET name=$1 WHERE id=$2`, "literal %_ marker", ids[1]); err != nil {
		t.Fatal(err)
	}
	matches, searchTotal, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Query: "%_"}, 1, 20)
	if err != nil || searchTotal != 1 || len(matches) != 1 || matches[0].ID != ids[1] {
		t.Fatalf("query wildcards must be literal: matches=%+v total=%d err=%v", matches, searchTotal, err)
	}
	if miss, getErr := d.GetFinding(-1); getErr != nil || miss != nil {
		t.Fatalf("GetFinding(-1): want nil,nil got %+v,%v", miss, getErr)
	}
	if n, sevErr := d.SetFindingSeverity(ids[0], "high"); sevErr != nil || n != 1 {
		t.Fatalf("SetFindingSeverity: want 1,nil got %d,%v", n, sevErr)
	}
	if one = mustGetFinding(t, d, ids[0]); one.Severity != "high" {
		t.Fatalf("severity not updated: %q", one.Severity)
	}
	if n, sevErr := d.SetFindingSeverity(-1, "low"); sevErr != nil || n != 0 {
		t.Fatalf("SetFindingSeverity(-1): want 0,nil got %d,%v", n, sevErr)
	}
}

// TestFindingsPageAndStats tests ListFindingsPage and FindingStats with an isolated class.
func TestFindingsPageAndStats(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	const vc = "__test_vc_pagination__"
	cleanup := func() { cleanupExec(d, `DELETE FROM findings WHERE vulnclass=$1`, vc) }
	cleanup()
	defer cleanup()

	ids := seedTestFindingsForPagination(t, d, vc)

	p1, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Sort: "severity"}, 1, 2)
	if err != nil || total != 6 || len(p1) != 2 {
		t.Fatalf("page1: len=%d total=%d err=%v", len(p1), total, err)
	}
	if p1[0].Severity != "critical" || p1[0].Name != "critical finding title" || p1[1].Severity != "high" {
		t.Fatalf("severity sort mismatch: %+v", p1)
	}

	pend, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Status: FindingPending}, 1, 50)
	if err != nil || total != 2 || len(pend) != 2 {
		t.Fatalf("pending filter: want 2/2, got %d/%d err=%v", total, len(pend), err)
	}
	if _, total, err = d.ListFindingsPage(FindingFilter{VulnClass: vc, Severity: "high"}, 1, 50); err != nil || total != 3 {
		t.Fatalf("high filter: want 3, got %d err=%v", total, err)
	}

	st, err := d.FindingStats()
	if err != nil || st.Critical < 1 || st.Total < 6 || st.High < 3 || st.Low < 2 || st.Pending < 2 || !slices.Contains(st.VulnClasses, vc) {
		t.Fatalf("stats mismatch: %+v err=%v", st, err)
	}
	assertFindingsQueryAndSeverityUpdate(t, d, vc, ids)
}

func assertStableFindingOrderPages(t *testing.T, d *DB, vc, sort string, want []int64) {
	t.Helper()
	var got []int64
	for page := 1; page <= 3; page++ {
		items, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Sort: sort}, page, 3)
		if err != nil || total != len(want) {
			t.Fatalf("page %d total=%d err=%v, want %d", page, total, err, len(want))
		}
		for _, item := range items {
			got = append(got, item.ID)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("same-timestamp pagination was unstable: got=%v want=%v", got, want)
	}
}

func TestListFindingsPageUsesStableIDTieBreaker(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	vc := fmt.Sprintf("__test_finding_stable_page_%d__", time.Now().UnixNano())
	defer cleanupExec(d, `DELETE FROM findings WHERE vulnclass=$1`, vc)
	ids := make([]int64, 0, 7)
	for i := 0; i < 7; i++ {
		id, addErr := d.AddFinding(0, 0, vc, "", SeverityHigh, fmt.Sprintf("finding %d", i), "", "test", nil)
		if addErr != nil {
			t.Fatalf("AddFinding[%d]: %v", i, addErr)
		}
		ids = append(ids, id)
	}
	sharedCreatedAt := time.Date(2026, time.August, 21, 8, 30, 0, 0, time.UTC)
	if _, err = d.execBG(`UPDATE findings SET created_at=$1 WHERE vulnclass=$2`, sharedCreatedAt, vc); err != nil {
		t.Fatal(err)
	}

	want := make([]int64, len(ids))
	for i := range ids {
		want[i] = ids[len(ids)-1-i]
	}
	for _, sort := range []string{"time", "severity"} {
		t.Run(sort, func(t *testing.T) {
			assertStableFindingOrderPages(t, d, vc, sort, want)
		})
	}
}

func findFindingGroupForTask(items []FindingGroup, taskID int64) *FindingGroup {
	for i := range items {
		if items[i].TaskID != nil && *items[i].TaskID == taskID {
			return &items[i]
		}
	}
	return nil
}

func assertFindingGroupTaskStatusTransitions(t *testing.T, d *DB, vc string, taskID int64) {
	t.Helper()
	assertStatus := func(want string) {
		t.Helper()
		groups, _, _, err := d.ListFindingGroups(FindingFilter{VulnClass: vc}, 1, 10)
		if err != nil {
			t.Fatal(err)
		}
		if group := findFindingGroupForTask(groups, taskID); group == nil || group.TaskStatus != want {
			t.Fatalf("task group status want %q, got %+v", want, groups)
		}
	}
	if err := d.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	assertStatus("paused")
	if err := d.SetPaused(taskID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.Enqueue(taskID, "resume"); err != nil {
		t.Fatal(err)
	}
	assertStatus("queued")
	if err := d.SetStatus(taskID, "done"); err != nil {
		t.Fatal(err)
	}
	assertStatus("done")
}

func assertFindingGroupBuckets(t *testing.T, d *DB, vc string, taskAID int64) {
	t.Helper()
	page, groupTotal, findingTotal, err := d.ListFindingGroups(FindingFilter{VulnClass: vc, Sort: "severity"}, 1, 1)
	if err != nil || len(page) != 1 || groupTotal != 2 || findingTotal != 4 {
		t.Fatalf("page totals: items=%d groups=%d findings=%d err=%v", len(page), groupTotal, findingTotal, err)
	}
	groups, _, _, err := d.ListFindingGroups(FindingFilter{VulnClass: vc}, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	var live, unassigned *FindingGroup
	for i := range groups {
		if groups[i].TaskID == nil {
			unassigned = &groups[i]
		} else if *groups[i].TaskID == taskAID {
			live = &groups[i]
		}
	}
	if live == nil || live.Count != 2 || live.Critical != 1 || live.High != 1 || live.TaskDescription != "group A" {
		t.Fatalf("live group mismatch: %+v", live)
	}
	if unassigned == nil || unassigned.Count != 2 || unassigned.Medium != 1 || unassigned.Low != 1 {
		t.Fatalf("unassigned group mismatch: %+v", unassigned)
	}
}

func TestFindingGroupsAndUnassignedPaging(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	vc := fmt.Sprintf("__test_finding_groups_%d__", time.Now().UnixNano())
	defer cleanupExec(d, `DELETE FROM findings WHERE vulnclass=$1`, vc)

	taskA, err := d.CreateTask("group A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, taskA.ID)
	taskB, err := d.CreateTask("group B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, taskB.ID)

	seed := []struct {
		taskID   int64
		severity string
		status   string
	}{
		{taskA.ID, SeverityCritical, FindingPending},
		{taskA.ID, SeverityHigh, FindingResolved},
		{taskB.ID, SeverityLow, FindingPending},
		{0, SeverityMedium, FindingPending},
	}
	for i, item := range seed {
		id, addErr := d.AddFinding(item.taskID, 0, vc, "", item.severity, fmt.Sprintf("summary %d", i), "", "test", nil)
		if addErr != nil {
			t.Fatalf("AddFinding[%d]: %v", i, addErr)
		}
		if _, setErr := d.SetFindingStatus(id, item.status); setErr != nil {
			t.Fatalf("SetFindingStatus[%d]: %v", i, setErr)
		}
	}
	matchedGroups, matchedGroupTotal, matchedFindingTotal, err := d.ListFindingGroups(
		FindingFilter{VulnClass: vc, Query: "summary 0"}, 1, 10,
	)
	if err != nil || matchedGroupTotal != 1 || matchedFindingTotal != 1 || len(matchedGroups) != 1 ||
		matchedGroups[0].TaskID == nil || *matchedGroups[0].TaskID != taskA.ID {
		t.Fatalf("query-filtered groups: %+v groups=%d findings=%d err=%v", matchedGroups, matchedGroupTotal, matchedFindingTotal, err)
	}
	if err = d.DeleteTask(taskB.ID); err != nil {
		t.Fatal(err)
	}
	assertFindingGroupBuckets(t, d, vc, taskA.ID)
	assertFindingGroupTaskStatusTransitions(t, d, vc, taskA.ID)

	orphans, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, TaskID: FindingUnassignedTask}, 1, 10)
	if err != nil || total != 2 || len(orphans) != 2 {
		t.Fatalf("unassigned page: len=%d total=%d err=%v", len(orphans), total, err)
	}
	maxPage := int(^uint(0) >> 1)
	if farFindings, farTotal, farErr := d.ListFindingsPage(FindingFilter{VulnClass: vc}, maxPage, 200); farErr != nil || farTotal != len(seed) || len(farFindings) != 0 {
		t.Fatalf("far finding page: len=%d total=%d err=%v", len(farFindings), farTotal, farErr)
	}
	if farGroups, farGroupTotal, farFindingTotal, farErr := d.ListFindingGroups(FindingFilter{VulnClass: vc}, maxPage, 100); farErr != nil || farGroupTotal != 2 || farFindingTotal != len(seed) || len(farGroups) != 0 {
		t.Fatalf("far group page: len=%d groups=%d findings=%d err=%v", len(farGroups), farGroupTotal, farFindingTotal, farErr)
	}
	filtered, filteredGroups, filteredFindings, err := d.ListFindingGroups(FindingFilter{VulnClass: vc, Status: FindingResolved}, 1, 10)
	if err != nil || filteredGroups != 1 || filteredFindings != 1 || len(filtered) != 1 || filtered[0].High != 1 {
		t.Fatalf("filtered groups: %+v groups=%d findings=%d err=%v", filtered, filteredGroups, filteredFindings, err)
	}
}

func assertFollowUpRollbackAndMissingOrigin(t *testing.T, d *DB, store *ExplorationStore, expID, findingID, findingNodeID int64, auditInput Activity) {
	t.Helper()
	var nodesBefore, activitiesBefore int
	mustScan(t, d.queryRowBG(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1`, expID), &nodesBefore)
	mustScan(t, d.queryRowBG(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, expID), &activitiesBefore)
	if _, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "must roll back", Activity{
		Worker: "system", Kind: "text", Summary: "invalid audit", Metadata: json.RawMessage(`{`),
	}); err == nil {
		t.Fatal("invalid activity metadata should fail the transaction")
	}
	var nodesAfter, activitiesAfter int
	mustScan(t, d.queryRowBG(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1`, expID), &nodesAfter)
	mustScan(t, d.queryRowBG(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, expID), &activitiesAfter)
	if nodesAfter != nodesBefore || activitiesAfter != activitiesBefore {
		t.Fatalf("activity failure did not roll back graph: nodes %d->%d activities %d->%d",
			nodesBefore, nodesAfter, activitiesBefore, activitiesAfter)
	}
	if _, err := d.execBG(`DELETE FROM exploration_nodes WHERE id=$1`, findingNodeID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "should fail", auditInput); !errors.Is(err, ErrFindingOriginUnavailable) {
		t.Fatalf("missing source node: want ErrFindingOriginUnavailable, got %v", err)
	}
}

func TestAddFindingFollowUpIntent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	task, err := d.CreateTask("finding follow-up", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("follow-up-%d.example.test", time.Now().UnixNano()),
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM assets WHERE id=$1`, assetID)

	store := d.Exploration(task.ExplorationID)
	findingNodeID, err := store.AddNode(KindFinding, map[string]any{"summary": "source"}, 5, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, findingNodeID, "test", "source", SeverityHigh, "source", "", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}

	auditInput := Activity{Worker: "system", Kind: "text", Summary: "Manually submitted finding follow-up exploitation intent", Detail: "verify exploitability and build an evidence chain"}
	intentID, audit, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "verify exploitability and build an evidence chain", auditInput)
	if err != nil {
		t.Fatal(err)
	}
	secondID, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "go deeper via another path", Activity{
		Worker: "system", Kind: "text", Summary: "Manually submitted finding follow-up exploitation intent", Detail: "go deeper via another path",
	})
	if err != nil || secondID == intentID {
		t.Fatalf("repeated follow-up submissions: secondID=%d err=%v", secondID, err)
	}
	expectedAuditSummary := fmt.Sprintf("%s #%d", auditInput.Summary, intentID)
	if audit.ID <= 0 || audit.NodeID == nil || *audit.NodeID != intentID || audit.CreatedAt.IsZero() || audit.Summary != expectedAuditSummary {
		t.Fatalf("persisted audit mismatch: %+v", audit)
	}
	node, err := store.GetNode(intentID)
	if err != nil || node == nil || node.Kind != KindIntent || node.Priority != 10 || node.State != "open" || node.Origin != "human" {
		t.Fatalf("follow-up intent metadata: %+v err=%v", node, err)
	}
	var anchorCount, edgeCount, persistedAuditCount int
	mustScan(t, d.queryRowBG(`SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, intentID, assetID), &anchorCount)
	mustScan(t, d.queryRowBG(`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`,
		task.ExplorationID, findingNodeID, RelDerivedFrom, intentID), &edgeCount)
	mustScan(t, d.queryRowBG(`SELECT COUNT(*) FROM activity WHERE id=$1 AND exploration_id=$2 AND node_id=$3 AND worker='system' AND summary=$4`,
		audit.ID, task.ExplorationID, intentID, expectedAuditSummary), &persistedAuditCount)
	if anchorCount != 1 || edgeCount != 1 || persistedAuditCount != 1 {
		t.Fatalf("follow-up lineage: anchors=%d edges=%d audit=%d", anchorCount, edgeCount, persistedAuditCount)
	}
	assertFollowUpRollbackAndMissingOrigin(t, d, store, task.ExplorationID, findingID, findingNodeID, auditInput)
}

func assertFindingMissing(t *testing.T, d *DB, id int64, label string) {
	t.Helper()
	got, err := d.GetFinding(id)
	if err != nil || got != nil {
		t.Fatalf("%s should be deleted: got=%+v err=%v", label, got, err)
	}
}

func assertDeleteFindingsOperations(t *testing.T, d *DB, marker string, tkID, node1, node2, intentNode, f1, f2, fKeep, fOrphan int64) {
	t.Helper()
	n, err := d.DeleteFindings(context.Background(), FindingFilter{}, []int64{f1, f1, 999999999})
	if err != nil || n != 1 {
		t.Fatalf("DeleteFindings(ids): n=%d err=%v", n, err)
	}
	assertFindingMissing(t, d, f1, "f1")
	var cnt int
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, node1), &cnt)
	if cnt != 0 {
		t.Fatalf("node1 should be deleted, got %d", cnt)
	}
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, intentNode), &cnt)
	if cnt != 1 {
		t.Fatalf("intent node should remain, got %d", cnt)
	}

	n, err = d.DeleteFindings(context.Background(), FindingFilter{VulnClass: marker, Status: FindingFalsePositive}, nil)
	if err != nil || n != 1 {
		t.Fatalf("DeleteFindings(filtered): n=%d err=%v", n, err)
	}
	assertFindingMissing(t, d, f2, "f2")
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, node2), &cnt)
	if cnt != 0 {
		t.Fatalf("node2 should be deleted, got %d", cnt)
	}

	n, err = d.DeleteFindings(context.Background(), FindingFilter{VulnClass: marker, TaskID: FindingUnassignedTask}, nil)
	if err != nil || n != 1 {
		t.Fatalf("DeleteFindings(unassigned): n=%d err=%v", n, err)
	}
	assertFindingMissing(t, d, fOrphan, "fOrphan")
	_ = mustGetFinding(t, d, fKeep)

	if _, err = d.execBG(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, tkID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.DeleteFindings(context.Background(), FindingFilter{}, []int64{fKeep}); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("soft-deleted task: want ErrTaskArchiveState, got %v", err)
	}
	_ = mustGetFinding(t, d, fKeep)
	if _, err = d.execBG(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, tkID); err != nil {
		t.Fatal(err)
	}
}

// TestDeleteFindings tests bulk delete by IDs, by filter, and archive rollback.
func TestDeleteFindings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	marker := fmt.Sprintf("__bulk_delete_%d__", time.Now().UnixNano())
	tk, err := d.CreateTask("bulk cleanup test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM findings WHERE vulnclass=$1`, marker)
		cleanupDeleteTask(d, tk.ID)
	})

	es := d.Exploration(tk.ExplorationID)
	node1, err := es.AddNode(KindFinding, map[string]any{"summary": "f1", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	node2, err := es.AddNode(KindFinding, map[string]any{"summary": "f2", "severity": "low"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	keepNode, err := es.AddNode(KindFinding, map[string]any{"summary": "keep", "severity": "medium"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentNode, err := es.AddNode(KindIntent, map[string]any{"summary": "intent"}, 5, "open", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f1, err := d.AddFinding(tk.ID, node1, marker, "f1", SeverityHigh, "sum1", "poc1", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := d.AddFinding(tk.ID, node2, marker, "f2", SeverityLow, "sum2", "poc2", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fKeep, err := d.AddFinding(tk.ID, keepNode, marker, "keep", SeverityMedium, "sum3", "poc3", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fOrphan, err := d.AddFinding(0, 0, marker, "orphan", SeverityLow, "orphan-sum", "poc4", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.SetFindingStatus(f2, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	assertDeleteFindingsOperations(t, d, marker, tk.ID, node1, node2, intentNode, f1, f2, fKeep, fOrphan)
}

func assertFindingRemarkBounds(t *testing.T, d *DB, fid int64, prevRemark string) {
	t.Helper()
	tooLong := strings.Repeat("备", MaxFindingRemarkRunes+1)
	if _, err := d.SetFindingRemark(fid, tooLong); err == nil {
		t.Fatal("expected over-limit remark to fail")
	}
	if afterErr := mustGetFinding(t, d, fid); afterErr.Remark != prevRemark {
		t.Fatalf("remark mutated on error: %q", afterErr.Remark)
	}
	if n, err := d.SetFindingRemark(fid, "   "); err != nil || n != 1 {
		t.Fatalf("clear remark: n=%d err=%v", n, err)
	}
	if cleared := mustGetFinding(t, d, fid); cleared.Remark != "" {
		t.Fatalf("expected empty remark, got %q", cleared.Remark)
	}
	if n, err := d.SetFindingRemark(-1, "x"); err != nil || n != 0 {
		t.Fatalf("SetFindingRemark(-1): n=%d err=%v", n, err)
	}
}

func TestFindingRemarkAndManualEdit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	vc := fmt.Sprintf("__test_finding_remark_%d__", time.Now().UnixNano())
	tk, err := d.CreateTask("remark test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM findings WHERE vulnclass=$1`, vc)
		cleanupDeleteTask(d, tk.ID)
	})

	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{
		"vulnclass": vc, "name": "old title", "severity": SeverityMedium, "summary": "old summary", "evidence": "old proof",
	}, 5, "confirmed", "tester", nil)
	if err != nil {
		t.Fatalf("AddNode: %v", err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, vc, "old title", SeverityMedium, "old summary", "old proof", "tester", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}

	if n, setErr := d.SetFindingRemark(fid, "  manually reviewed, needs the intranet Cookie  "); setErr != nil || n != 1 {
		t.Fatalf("SetFindingRemark: n=%d err=%v", n, setErr)
	}
	if n, setErr := d.SetFindingSummary(fid, "updated summary"); setErr != nil || n != 1 {
		t.Fatalf("SetFindingSummary: n=%d err=%v", n, setErr)
	}
	if n, setErr := d.SetFindingEvidence(fid, "GET /admin HTTP/1.1"); setErr != nil || n != 1 {
		t.Fatalf("SetFindingEvidence: n=%d err=%v", n, setErr)
	}
	if n, setErr := d.SetFindingReport(fid, "## Manual report\nconfirmed"); setErr != nil || n != 1 {
		t.Fatalf("SetFindingReport: n=%d err=%v", n, setErr)
	}

	got := mustGetFinding(t, d, fid)
	if got.Remark != "manually reviewed, needs the intranet Cookie" || got.Summary != "updated summary" || got.Evidence != "GET /admin HTTP/1.1" || got.Report != "## Manual report\nconfirmed" {
		t.Fatalf("unexpected updated finding: %+v", got)
	}
	matches, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Query: "intranet Cookie"}, 1, 20)
	if err != nil || total != 1 || len(matches) != 1 || matches[0].ID != fid || matches[0].Remark != got.Remark {
		t.Fatalf("search by remark failed: matches=%+v total=%d err=%v", matches, total, err)
	}
	meta, err := d.FindingMetaByNodeID(tk.ID)
	if err != nil {
		t.Fatalf("FindingMetaByNodeID: %v", err)
	}
	if m := meta[nodeID]; m.Remark != got.Remark || m.Evidence != "GET /admin HTTP/1.1" {
		t.Fatalf("FindingMetaByNodeID mismatch: %+v", m)
	}
	assertFindingRemarkBounds(t, d, fid, got.Remark)
}
