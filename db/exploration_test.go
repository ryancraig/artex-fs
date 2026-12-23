package db

import (
	"fmt"
	"testing"
)

func assertExplorationLineageAndActivity(t *testing.T, es *ExplorationStore, i2, find, goal int64) {
	t.Helper()
	lnNodes, lnEdges, err := es.FindingLineage(find)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]bool{}
	for _, n := range lnNodes {
		got[n.ID] = true
	}
	if len(lnNodes) != 2 || !got[find] || !got[i2] || got[goal] {
		t.Fatalf("lineage nodes: want {i2,find}, got %+v", lnNodes)
	}
	if len(lnEdges) != 1 || lnEdges[0].From != i2 || lnEdges[0].To != find || lnEdges[0].Rel != "yields" {
		t.Fatalf("lineage edges: want i2-yields->find, got %+v", lnEdges)
	}

	id1, err := es.AppendActivity(Activity{Worker: "worker-1", Kind: "tool_use", Tool: "Bash", Summary: "ran curl", Detail: "full output"})
	if err != nil {
		t.Fatal(err)
	}
	items, cursor, err := es.ActivityList(nil, 0, 100)
	if err != nil || len(items) != 1 || cursor != id1 {
		t.Fatalf("activity list: items=%d cursor=%d err=%v", len(items), cursor, err)
	}
	det, err := es.ActivityDetail(id1)
	if err != nil || det != "full output" {
		t.Fatalf("detail want 'full output', got %q err=%v", det, err)
	}
	items2, _, err := es.ActivityList(nil, cursor, 100)
	if err != nil || len(items2) != 0 {
		t.Fatalf("incremental poll should be empty, got %d err=%v", len(items2), err)
	}
	st, err := es.Stats()
	if err != nil || st["intent"] != 2 || st["goal"] != 1 || st["finding"] != 1 {
		t.Fatalf("stats: %+v err=%v", st, err)
	}
}

func TestExplorationFlow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	expID, err := d.CreateExploration("test", "take over the test target")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goal, err := es.AddGoal(map[string]any{"text": "getadmin", "vulnclass": "authz"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = es.AddIntent(map[string]any{"summary": "enumerate endpoints"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	i2, err := es.AddIntent(map[string]any{"summary": "test idor"}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	fr, err := es.Frontier(10)
	if err != nil || len(fr) != 2 || fr[0].ID != i2 {
		t.Fatalf("frontier order wrong: %+v err=%v", fr, err)
	}
	if ok, claimErr := es.ClaimIntent(i2, "worker-1"); claimErr != nil || !ok {
		t.Fatalf("claim i2: ok=%v err=%v", ok, claimErr)
	}
	if ok2, claimErr := es.ClaimIntent(i2, "worker-2"); claimErr != nil || ok2 {
		t.Fatalf("double-claim should fail: ok=%v err=%v", ok2, claimErr)
	}

	find, err := es.AddNode("finding", map[string]any{"vulnclass": "idor", "severity": "high"}, 9, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = es.Link(i2, "yields", find); err != nil {
		t.Fatal(err)
	}
	if err = es.Link(find, "proves", goal); err != nil {
		t.Fatal(err)
	}
	if err = es.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}
	assertExplorationLineageAndActivity(t, es, i2, find, goal)
}

func assertIntentPauseResumeCycle(t *testing.T, es *ExplorationStore, intentID int64) {
	t.Helper()
	if claimed, err := es.ClaimIntent(intentID, "worker-control-test"); err != nil || !claimed {
		t.Fatalf("initial claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}
	frontier, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range frontier {
		if node.ID == intentID {
			t.Fatalf("paused intent %d must not enter frontier", intentID)
		}
	}
	if claimed, claimErr := es.ClaimIntent(intentID, "worker-while-paused"); claimErr != nil || claimed {
		t.Fatalf("paused intent claim: claimed=%v err=%v", claimed, claimErr)
	}
	if err = es.SetIntentState(intentID, "open"); err != nil {
		t.Fatal(err)
	}
	if claimed, claimErr := es.ClaimIntent(intentID, "worker-after-resume"); claimErr != nil || !claimed {
		t.Fatalf("resumed intent claim: claimed=%v err=%v", claimed, claimErr)
	}
	if err = es.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}
}

func assertIntentCancelCleanupResult(t *testing.T, d *DB, es *ExplorationStore, removed, kept []int64, checks []struct {
	query string
	want  int
	args  []any
}) {
	t.Helper()
	for _, nodeID := range removed {
		node, err := es.GetNode(nodeID)
		if err != nil || node != nil {
			t.Fatalf("node %d survived intent cancellation: node=%v err=%v", nodeID, node, err)
		}
	}
	for _, nodeID := range kept {
		node, err := es.GetNode(nodeID)
		if err != nil || node == nil {
			t.Fatalf("unrelated node %d removed: node=%v err=%v", nodeID, node, err)
		}
	}
	for _, c := range checks {
		var got int
		mustScan(t, d.queryRowBG(c.query, c.args...), &got)
		if got != c.want {
			t.Fatalf("query count=%d, want %d: %s", got, c.want, c.query)
		}
	}
}

func TestIntentPauseResumeAndCancelCleanup(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	expID, err := d.CreateExploration("test", "worker control cleanup")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("cancel-intent-%d.invalid", expID),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, assetID)

	otherIntent, err := es.AddIntent(map[string]any{"summary": "keep intent"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := es.AddIntent(map[string]any{"summary": "cancel intent"}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	assertIntentPauseResumeCycle(t, es, intentID)

	directFact, err := es.AddNode("fact", map[string]any{"summary": "remove fact"}, 0, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	directFinding, err := es.AddNode("finding", map[string]any{"summary": "remove finding"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	keptFact, err := es.AddNode("fact", map[string]any{"summary": "keep fact"}, 0, "confirmed", "other-worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = es.Link(intentID, RelYields, directFact); err != nil {
		t.Fatal(err)
	}
	if err = es.Link(intentID, RelYields, directFinding); err != nil {
		t.Fatal(err)
	}
	findingRowID, err := es.AddStandaloneFinding(0, directFinding, "test", "cancelled finding", SeverityHigh, "summary", "evidence", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := es.AppendActivity(Activity{NodeID: &intentID, Worker: "worker", Kind: "result", Summary: "remove activity"})
	if err != nil {
		t.Fatal(err)
	}
	keptActivityID, err := es.AppendActivity(Activity{NodeID: &otherIntent, Worker: "other-worker", Kind: "result", Summary: "keep activity"})
	if err != nil {
		t.Fatal(err)
	}

	cleanup, err := es.CancelIntent(intentID)
	if err != nil || cleanup.Intents != 1 || cleanup.Facts != 1 || cleanup.Findings != 1 || cleanup.Activities != 1 {
		t.Fatalf("unexpected cleanup counts: %+v err=%v", cleanup, err)
	}
	assertIntentCancelCleanupResult(t, d, es, []int64{intentID, directFact, directFinding}, []int64{otherIntent, keptFact}, []struct {
		query string
		want  int
		args  []any
	}{
		{`SELECT COUNT(*) FROM findings WHERE id=$1`, 0, []any{findingRowID}},
		{`SELECT COUNT(*) FROM activity WHERE id=$1`, 0, []any{activityID}},
		{`SELECT COUNT(*) FROM activity WHERE id=$1`, 1, []any{keptActivityID}},
		{`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND (src_id=$2 OR dst_id=$2)`, 0, []any{expID, intentID}},
		{`SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$1`, 0, []any{directFact}},
		{`SELECT COUNT(*) FROM assets WHERE id=$1`, 1, []any{assetID}},
	})
}

// TestNodesPageQueryMatchesID verifies node search by bare id, #id, payload, and origin.
func TestNodesPageQueryMatchesID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	expID, err := d.CreateExploration("test", "id search")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	target, err := es.AddNode("fact", map[string]any{"summary": "needle-alpha"}, 0, "confirmed", "worker-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := es.AddNode("fact", map[string]any{"summary": "unrelated-beta"}, 0, "confirmed", "worker-b", nil)
	if err != nil {
		t.Fatal(err)
	}

	onlyTarget := func(label, q string) {
		t.Helper()
		nodes, total, err := es.NodesPage(NodeFilter{Query: q}, 1, 50)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if total != 1 || len(nodes) != 1 || nodes[0].ID != target {
			t.Fatalf("%s: q=%q total=%d nodes=%+v, want single node %d", label, q, total, nodes, target)
		}
	}

	onlyTarget("bare id", fmt.Sprint(target))
	onlyTarget("hash id", "#"+fmt.Sprint(target))
	onlyTarget("payload still works", "needle-alpha")

	// An unmatched numeric id returns zero rows.
	if nodes, total, err := es.NodesPage(NodeFilter{Query: fmt.Sprint(target + other + 1000)}, 1, 50); err != nil {
		t.Fatal(err)
	} else if total != 0 || len(nodes) != 0 {
		t.Fatalf("non-existent id: total=%d nodes=%+v, want empty", total, nodes)
	}
}
