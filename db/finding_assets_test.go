package db

import (
	"log"
	"strconv"
	"strings"
	"testing"
)

func cleanupTreeFixtures(d *DB, taskID int64, rootDomains ...string) {
	cleanupExec(d, `DELETE FROM assets WHERE root_domain = ANY($1::text[])`, rootDomains)
	if _, err := d.DeleteFindingsByTask(taskID); err != nil {
		log.Printf("[db-test] cleanup findings for task %d: %v", taskID, err)
	}
}

func seedTreeAsset(t *testing.T, d *DB, kind string, cols map[string]any) int64 {
	t.Helper()
	names := []string{"type"}
	values := []any{kind}
	ph := []string{"$1"}
	for k, v := range cols {
		values = append(values, v)
		names = append(names, k)
		ph = append(ph, "$"+strconv.Itoa(len(values)))
	}
	q := "INSERT INTO assets(" + strings.Join(names, ",") + ") VALUES (" +
		strings.Join(ph, ",") + ") RETURNING id"
	var id int64
	if err := d.queryRowBG(q, values...).Scan(&id); err != nil {
		t.Fatalf("seed %s asset: %v", kind, err)
	}
	return id
}

func nodeByKey(tree *FindingAssetTree, key string) *FindingAssetNode {
	for i := range tree.Nodes {
		if tree.Nodes[i].Key == key {
			return &tree.Nodes[i]
		}
	}
	return nil
}

func assertFindingTreeShape(t *testing.T, tree *FindingAssetTree, rootID, subID, svcID, epID int64, sub string) {
	t.Helper()
	rootNode := nodeByKey(tree, assetKey(rootID))
	subNode := nodeByKey(tree, assetKey(subID))
	svcNode := nodeByKey(tree, assetKey(svcID))
	epNode := nodeByKey(tree, assetKey(epID))
	for name, n := range map[string]*FindingAssetNode{
		"root": rootNode, "subdomain": subNode, "service": svcNode, "endpoint": epNode,
	} {
		if n == nil {
			t.Fatalf("%s node missing from tree", name)
		}
	}
	if epNode.Parent != svcNode.Key || svcNode.Parent != subNode.Key || subNode.Parent != rootNode.Key || rootNode.Parent != "" {
		t.Errorf("unexpected parent chain: ep=%s svc=%s sub=%s root=%s", epNode.Parent, svcNode.Parent, subNode.Parent, rootNode.Parent)
	}
	if rootNode.Total != 2 || rootNode.High != 1 || rootNode.Low != 1 || rootNode.Self != 0 {
		t.Errorf("root counts mismatch: %+v", rootNode)
	}
	if svcNode.Total != 2 || svcNode.Self != 1 || epNode.Total != 1 || epNode.Self != 1 {
		t.Errorf("svc/ep counts mismatch: svc=%+v ep=%+v", svcNode, epNode)
	}
	for _, n := range tree.Nodes {
		if n.Label == "http://"+sub+":8080" {
			t.Errorf("asset without findings should be hidden: %+v", n)
		}
	}
	none := nodeByKey(tree, FindingUnassignedAsset)
	if none == nil || none.Total != 1 || none.Medium != 1 {
		t.Fatalf("unassigned bucket: want 1 medium, got %+v", none)
	}
}

// TestBuildFindingAssetTree verifies asset tree ancestry, totals, and unassigned counts.
func TestBuildFindingAssetTree(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	tk, err := d.CreateTask("asset tree test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, tk.ID)

	const root = "tree-test.example"
	const sub = "api.tree-test.example"
	defer cleanupTreeFixtures(d, tk.ID, root)
	rootID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": root, "root_domain": root})
	subID := seedTreeAsset(t, d, "subdomain", map[string]any{"domain": sub, "root_domain": root})
	svcID := seedTreeAsset(t, d, "service", map[string]any{
		"domain": sub, "root_domain": root, "url": "https://" + sub, "port": 443, "service_type": "http",
	})
	epID := seedTreeAsset(t, d, "endpoint", map[string]any{
		"domain": sub, "root_domain": root, "url": "https://" + sub + "/admin", "port": 443, "method": "GET",
	})
	seedTreeAsset(t, d, "service", map[string]any{
		"domain": sub, "root_domain": root, "url": "http://" + sub + ":8080", "port": 8080, "service_type": "http",
	})

	if _, err = d.AddFinding(tk.ID, 0, "XSS", "Reflected XSS", "high", "s", "e", "w", []int64{epID}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.AddFinding(tk.ID, 0, "Info", "Information disclosure", "low", "s", "e", "w", []int64{svcID}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.AddFinding(tk.ID, 0, "Misc", "orphan", "medium", "s", "e", "w", []int64{999000111}); err != nil {
		t.Fatal(err)
	}

	tree, err := d.BuildFindingAssetTree(FindingFilter{TaskID: strconv.FormatInt(tk.ID, 10)})
	if err != nil {
		t.Fatal(err)
	}
	if tree.FindingTotal != 3 {
		t.Fatalf("finding_total: want 3, got %d", tree.FindingTotal)
	}
	assertFindingTreeShape(t, tree, rootID, subID, svcID, epID, sub)
}

// TestFindingAssetScopeFilter checks subtree and unassigned asset scope filters.
func TestFindingAssetScopeFilter(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	tk, err := d.CreateTask("asset filter test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, tk.ID)

	const root = "scope-test.example"
	const sub = "api.scope-test.example"
	const other = "other-scope-test.example"
	defer cleanupTreeFixtures(d, tk.ID, root, other)
	rootID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": root, "root_domain": root})
	subID := seedTreeAsset(t, d, "subdomain", map[string]any{"domain": sub, "root_domain": root})
	otherID := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": other, "root_domain": other})

	if _, err = d.AddFinding(tk.ID, 0, "A", "on the subdomain", "high", "s", "e", "w", []int64{subID}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.AddFinding(tk.ID, 0, "B", "on another root domain", "high", "s", "e", "w", []int64{otherID}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.AddFinding(tk.ID, 0, "C", "without assets", "high", "s", "e", "w", nil); err != nil {
		t.Fatal(err)
	}
	if _, err = d.AddFinding(tk.ID, 0, "D", "asset deleted", "high", "s", "e", "w", []int64{999000333}); err != nil {
		t.Fatal(err)
	}

	base := FindingFilter{TaskID: strconv.FormatInt(tk.ID, 10)}
	cases := []struct {
		name  string
		scope string
		want  int
	}{
		{"whole subtree", assetKey(rootID), 1},
		{"leaf node", assetKey(subID), 1},
		{"another tree", assetKey(otherID), 1},
		{"unlinked", FindingUnassignedAsset, 2},
		{"nonexistent node", "a:999000222", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			f.AssetScope = tc.scope
			items, total, listErr := d.ListFindingsPage(f, 1, 50)
			if listErr != nil {
				t.Fatal(listErr)
			}
			if total != tc.want || len(items) != tc.want {
				t.Fatalf("scope %s: want %d findings, got total=%d items=%d", tc.scope, tc.want, total, len(items))
			}
		})
	}
	if _, total, listErr := d.ListFindingsPage(base, 1, 50); listErr != nil || total != 4 {
		t.Fatalf("unscoped: want 4, got %d (%v)", total, listErr)
	}
	tree, err := d.BuildFindingAssetTree(base)
	if err != nil {
		t.Fatal(err)
	}
	none := nodeByKey(tree, FindingUnassignedAsset)
	if none == nil || none.Total != 2 {
		t.Fatalf("unassigned bucket count: want 2, got %+v", none)
	}
}
