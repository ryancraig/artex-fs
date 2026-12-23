package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func testIntelligenceInput() IntelligenceInput {
	return IntelligenceInput{Kind: "credential", Title: "test database account", Content: `{"username":"qa","password":"local-fixture-secret"}`, Evidence: "local test config file /tmp/fixture", Confidence: "observed"}
}

func TestIntelligenceValidation(t *testing.T) {
	for _, change := range []func(*IntelligenceInput){
		func(i *IntelligenceInput) { i.Kind = "other" }, func(i *IntelligenceInput) { i.Evidence = "" }, func(i *IntelligenceInput) { i.Status = "confirmed" },
		func(i *IntelligenceInput) { i.Confidence = "inferred"; i.Status = "verified" }, func(i *IntelligenceInput) { i.AssetIDs = []int64{-1} },
		func(i *IntelligenceInput) { i.Content = strings.Repeat("x", 32769) },
	} {
		in := testIntelligenceInput()
		change(&in)
		if _, err := NormalizeIntelligence(in); !errors.Is(err, ErrIntelligenceInvalid) {
			t.Fatalf("accepted invalid input: %v", err)
		}
	}
	in := testIntelligenceInput()
	in.AssetIDs = []int64{2, 1, 2}
	got, err := NormalizeIntelligence(in)
	if err != nil || got.Status != "unverified" || len(got.AssetIDs) != 2 {
		t.Fatalf("normalization failed: %+v %v", got, err)
	}
}

func assertIntelligenceTriageAndInheritance(t *testing.T, d *DB, firstID, secondID, node, itemID int64, in IntelligenceInput) {
	t.Helper()
	if err := d.UpdateIntelligenceStatus(t.Context(), secondID, itemID, "verified"); !errors.Is(err, ErrIntelligenceNotFound) {
		t.Fatalf("cross-task mutation accepted: %v", err)
	}
	if err := d.UpdateIntelligenceStatus(t.Context(), firstID, itemID, "verified"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordIntelligence(t.Context(), firstID, node, "qa", in); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetIntelligence(t.Context(), itemID)
	if err != nil || got.Status != "verified" {
		t.Fatal("duplicate reset triage")
	}
	page, err := d.ListIntelligence(t.Context(), IntelligenceFilter{TaskID: secondID})
	if err != nil || page.Total != 0 {
		t.Fatal("unrelated task sees intelligence")
	}
	if _, err = d.execBG(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, secondID, firstID); err != nil {
		t.Fatal(err)
	}
	page, err = d.ListIntelligence(t.Context(), IntelligenceFilter{TaskID: secondID})
	if err != nil || page.Total != 1 || !page.Items[0].Inherited {
		t.Fatalf("inheritance failed: %+v %v", page, err)
	}
	if err = d.DeleteTask(secondID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RecordIntelligence(t.Context(), secondID, 0, "qa", in); !errors.Is(err, ErrIntelligenceNotFound) {
		t.Fatalf("deleted task accepted: %v", err)
	}
}

func TestIntelligenceProvenanceDedupAndDirectContent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDBForTest(d)
	first, err := d.CreateTask("intelligence source", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, first.ID)
	second, err := d.CreateTask("intelligence unrelated", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, second.ID)
	node, err := d.Exploration(first.ExplorationID).AddIntent(map[string]any{"summary": "read fixture"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	in := testIntelligenceInput()
	item, err := d.RecordIntelligence(t.Context(), first.ID, node, "worker-qa", in)
	if err != nil {
		t.Fatal(err)
	}
	in.Content = `{ "password":"local-fixture-secret", "username":"qa" }`
	in.Title = "different title"
	again, err := d.RecordIntelligence(t.Context(), first.ID, node, "worker-qa", in)
	if err != nil || again.ID != item.ID {
		t.Fatalf("dedup failed: %+v %v", again, err)
	}
	if _, err = d.RecordIntelligence(t.Context(), second.ID, node, "qa", in); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("cross-task node accepted: %v", err)
	}
	page, err := d.ListIntelligence(t.Context(), IntelligenceFilter{TaskID: first.ID})
	if err != nil {
		t.Fatal(err)
	}
	raw := mustMarshalJSON(t, page)
	if page.Total != 1 || !strings.Contains(string(raw), "local-fixture-secret") || !strings.Contains(string(raw), "/tmp/fixture") {
		t.Fatal("list omitted recorded content or evidence")
	}
	assertIntelligenceTriageAndInheritance(t, d, first.ID, second.ID, node, item.ID, in)
}

func TestIntelligenceArchiveAssetRemapPreservesManualTriage(t *testing.T) {
	row := map[string]any{"kind": "credential", "title": "manual validation", "content": "fixture", "evidence": "fixture", "confidence": "inferred", "status": "verified", "asset_ids": []int64{10, 20}}
	raw := mustMarshalJSON(t, []any{row})
	tables, err := remapArchiveAssetReferences(map[string]json.RawMessage{"task_intelligence": raw}, map[int64]int64{10: 30})
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err = json.Unmarshal(tables["task_intelligence"], &rows); err != nil {
		t.Fatal(err)
	}
	expected := intelligenceFingerprint(IntelligenceInput{Content: "fixture", AssetIDs: []int64{20, 30}})
	if len(rows) != 1 || rows[0]["fingerprint"] != expected || rows[0]["status"] != "verified" {
		t.Fatal("remap lost dedup or manual triage")
	}
}

func TestIntelligenceSensitiveDataListIncludesContent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDBForTest(d)
	task, err := d.CreateTask("direct sensitive data display", "local fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)
	in := IntelligenceInput{Kind: "sensitive_data", Title: "fixture dataset", Content: "qa@example.invalid", Evidence: "/tmp/qa-users.json", Confidence: "observed"}
	_, err = d.RecordIntelligence(t.Context(), task.ID, 0, "qa", in)
	if err != nil {
		t.Fatal(err)
	}
	page, err := d.ListIntelligence(t.Context(), IntelligenceFilter{TaskID: task.ID, Kind: "sensitive_data"})
	if err != nil || page.Total != 1 || page.Items[0].Content != in.Content || page.Items[0].Evidence != in.Evidence {
		t.Fatalf("missing sensitive data content: %+v %v", page, err)
	}
}

func assertAmbiguousAndOrphanSourceSessions(t *testing.T, d *DB, store *ExplorationStore, taskID, fact int64) {
	t.Helper()
	other, err := store.AddIntent(map[string]any{"summary": "other worker"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Link(other, RelYields, fact); err != nil {
		t.Fatal(err)
	}
	page, err := d.ListIntelligence(t.Context(), IntelligenceFilter{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range page.Items {
		if *item.NodeID == fact && item.SourceSession != "" {
			t.Fatalf("ambiguous fact has exact session: %+v", item)
		}
	}
	in := testIntelligenceInput()
	in.Content = "orphan fixture"
	item, err := d.RecordIntelligence(t.Context(), taskID, 0, "work#3", in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.GetIntelligence(t.Context(), item.ID)
	if err != nil || got.SourceSession != "" {
		t.Fatalf("guessed session: %+v %v", got, err)
	}
	assetID, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{URL: fmt.Sprintf("https://navigation-%d.example.invalid", taskID), TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM assets WHERE id=$1`, assetID)
	assets, err := d.Assets().QueryDSL(fmt.Sprintf("id==%d", assetID), "", 0, 1, 0)
	if err != nil || len(assets) != 1 || assets[0].ID != assetID {
		t.Fatalf("asset ID lookup failed: %+v %v", assets, err)
	}
}

func TestIntelligenceSourceSessionUsesGraphProvenance(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDBForTest(d)
	task, err := d.CreateTask("source navigation", "local fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "origin worker"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	fact, err := store.AddNode("fact", map[string]any{"summary": "reported observation"}, 0, "confirmed", "qa", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Link(intent, RelYields, fact); err != nil {
		t.Fatal(err)
	}
	for _, node := range []int64{intent, fact} {
		in := testIntelligenceInput()
		in.Content = fmt.Sprintf("fixture node %d", node)
		item, recErr := d.RecordIntelligence(t.Context(), task.ID, node, "work#3", in)
		if recErr != nil {
			t.Fatal(recErr)
		}
		got, getErr := d.GetIntelligence(t.Context(), item.ID)
		if getErr != nil || got.SourceSession != fmt.Sprintf("intent:%d", intent) {
			t.Fatalf("wrong source: %+v %v", got, getErr)
		}
	}
	page, err := d.ListIntelligence(t.Context(), IntelligenceFilter{TaskID: task.ID})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("list: %+v %v", page, err)
	}
	for _, item := range page.Items {
		if item.SourceSession != fmt.Sprintf("intent:%d", intent) {
			t.Fatalf("list source: %+v", item)
		}
	}
	assertAmbiguousAndOrphanSourceSessions(t, d, store, task.ID, fact)
}
