package db

import "testing"

func collectActivitySessionPages(t *testing.T, es *ExplorationStore, f ActivitySessionFilter, pageSize int) []Activity {
	t.Helper()
	var all []Activity
	before := int64(0)
	seen := map[int64]bool{}
	for {
		items, hasMore, err := es.ActivityPage(f, before, pageSize)
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i < len(items); i++ {
			if items[i-1].ID >= items[i].ID {
				t.Fatalf("page not ascending: %d >= %d", items[i-1].ID, items[i].ID)
			}
		}
		for _, a := range items {
			if seen[a.ID] {
				t.Fatalf("duplicate id %d across pages", a.ID)
			}
			seen[a.ID] = true
		}
		all = append([]Activity{}, append(items, all...)...)
		if !hasMore || len(items) == 0 {
			break
		}
		before = items[0].ID
	}
	return all
}

func appendActivityBatch(t *testing.T, es *ExplorationStore, n int, a Activity) {
	t.Helper()
	for range n {
		if _, err := es.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}
}

// TestActivityPageSessions verifies reverse page reads and session filters.
func TestActivityPageSessions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	expID, err := d.CreateExploration("test", "paging history")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	intentA, err := es.AddIntent(map[string]any{"summary": "intent A"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentB, err := es.AddIntent(map[string]any{"summary": "intent B"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for range 25 {
		appendActivityBatch(t, es, 1, Activity{Worker: "mainagent", Kind: "text", Summary: "m"})
		appendActivityBatch(t, es, 1, Activity{Worker: "planner", Kind: "text", Summary: "p"})
		appendActivityBatch(t, es, 1, Activity{NodeID: &intentA, Worker: "work#1", Kind: "text", Summary: "a"})
	}
	appendActivityBatch(t, es, 5, Activity{NodeID: &intentA, Worker: "work#1", Kind: "text", Summary: "a2"})
	appendActivityBatch(t, es, 5, Activity{NodeID: &intentB, Worker: "work#2", Kind: "text", Summary: "b"})

	snap, err := es.ActivityMaxID()
	if err != nil {
		t.Fatal(err)
	}
	if got := collectActivitySessionPages(t, es, ActivitySessionFilter{Worker: "mainagent"}, 10); len(got) != 25 {
		t.Fatalf("main count = %d, want 25", len(got))
	}
	if got := collectActivitySessionPages(t, es, ActivitySessionFilter{Worker: "planner"}, 7); len(got) != 25 {
		t.Fatalf("plan count = %d, want 25", len(got))
	}
	wa := collectActivitySessionPages(t, es, ActivitySessionFilter{NodeID: &intentA}, 8)
	if len(wa) != 30 {
		t.Fatalf("workerA count = %d, want 30", len(wa))
	}
	if wb := collectActivitySessionPages(t, es, ActivitySessionFilter{NodeID: &intentB}, 8); len(wb) != 5 {
		t.Fatalf("workerB count = %d, want 5", len(wb))
	}
	for i := 1; i < len(wa); i++ {
		if wa[i-1].ID >= wa[i].ID {
			t.Fatalf("reconstructed session not ascending at %d", i)
		}
	}
	latest, hasMore, err := es.ActivityPage(ActivitySessionFilter{NodeID: &intentA}, 0, 10)
	if err != nil || !hasMore || latest[len(latest)-1].ID != wa[len(wa)-1].ID {
		t.Fatalf("latest page check failed: hasMore=%v err=%v", hasMore, err)
	}
	if snap < wa[len(wa)-1].ID {
		t.Fatalf("snapshot %d < workerA max %d", snap, wa[len(wa)-1].ID)
	}
}

// TestListByKindPage verifies cursor page reads across intent nodes.
func TestListByKindPage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	expID, err := d.CreateExploration("test", "intent paging")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	const total = 25
	for range total {
		if _, err = es.AddIntent(map[string]any{"summary": "i"}, 1, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[int64]bool{}
	before := int64(0)
	pages := 0
	for {
		items, hasMore, pageErr := es.ListByKindPage(KindIntent, before, 10)
		if pageErr != nil {
			t.Fatal(pageErr)
		}
		pages++
		for _, n := range items {
			if seen[n.ID] {
				t.Fatalf("dup intent %d across pages", n.ID)
			}
			seen[n.ID] = true
		}
		if len(items) == 0 || !hasMore {
			break
		}
		before = items[len(items)-1].ID
	}
	if len(seen) != total || pages < 3 {
		t.Fatalf("paged intents=%d pages=%d, want total=%d pages>=3", len(seen), pages, total)
	}
}
