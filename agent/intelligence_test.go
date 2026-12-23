package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
)

func verifyDisabledIntelligenceTools(ctx context.Context, t *testing.T, ts *ToolSet) {
	t.Helper()
	tools, def, cleanup := AugmentTools(ctx, "worker", ts.WorkerTools())
	cleanup.Cleanup()
	if def.IntelligenceGuidance != "" {
		t.Fatal("disabled prompt overhead")
	}
	for _, tool := range tools {
		if tool.Name() == "record_intelligence" {
			t.Fatal("disabled tool exposed")
		}
		if tool.Name() == "record_fact" && strings.Contains(string(mustMarshalJSON(t, tool.InputSchema())), "intelligence") {
			t.Fatal("disabled schema overhead")
		}
	}
}

func TestIntelligenceGateRemovesTokenOverheadAndRejectsLiveWrites(t *testing.T) {
	enabled := false
	rec := &intelTestRecorder{expectTaskID: 42, expectNodeID: 7, expectWorker: "qa", returnID: 123}
	hooks := &testRuntimeHooks{intelEnabled: &enabled, intelRecorder: rec}
	ts := NewToolSet(nil, "qa")
	ts.SetTaskID(42)
	ts.SetOwnerNode(7)
	ctx := WithRuntimeHooks(WithRunInfo(context.Background(), RunInfo{TaskID: 42, IntentID: 7}), hooks)
	verifyDisabledIntelligenceTools(ctx, t, ts)

	enabled = true
	tools, def, cleanup := AugmentTools(ctx, "worker", ts.WorkerTools())
	cleanup.Cleanup()
	if def.IntelligenceGuidance == "" {
		t.Fatal("missing guidance")
	}
	input := json.RawMessage(`{"kind":"lead","title":"config path","content":"/tmp/qa","evidence":"fixture","confidence":"observed"}`)
	found := false
	for _, tool := range tools {
		if tool.Name() != "record_intelligence" {
			continue
		}
		found = true
		result, err := tool.Call(ctx, input, nil)
		if err != nil || result.IsError || rec.calls != 1 || rec.badReason != "" || ts.Writes().Total() != 1 {
			t.Fatal("record failed", err, result.Flatten(), rec.badReason)
		}
		enabled = false
		result, err = tool.Call(ctx, input, nil)
		if err != nil || !result.IsError || rec.calls != 1 {
			t.Fatal("live disable did not block write")
		}
	}
	if !found {
		t.Fatal("missing enabled tool")
	}
	enabled = true
	verifyDisabledIntelligenceTools(WithRuntimeHooks(context.Background(), hooks), t, ts)
}

func TestIntelligenceAssetAndFactWriteback(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	task, err := d.CreateTask("intelligence tool integration", "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "qa")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	node, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetOwnerNode(node)
	enabled := true
	hooks := &testRuntimeHooks{intelEnabled: &enabled, intelRecorder: &intelTestRecorder{dbStore: d}}
	ctx := WithRuntimeHooks(context.Background(), hooks)
	cleanupExecSQL(t, d, `DELETE FROM assets WHERE domain='intelligence-tool.example' OR root_domain='intelligence-tool.example'`)

	rawAssets := mustMarshalJSON(t, map[string]any{
		"assets": []any{map[string]any{
			"type": "service", "url": "https://intelligence-tool.example",
			"auth": []any{map[string]any{"username": "qa", "password": "fixture"}},
		}},
	})
	insertRes, err := ts.insertAssets().Call(ctx, rawAssets, nil)
	if err != nil || insertRes.IsError {
		t.Fatal("insert assets", err, insertRes.Flatten())
	}
	var result map[string]any
	if unmarshalErr := json.Unmarshal([]byte(insertRes.Flatten()), &result); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}
	if errs, ok := result["errors"].([]any); ok && len(errs) > 0 {
		t.Fatal(result)
	}
	raw := json.RawMessage(`{"summary":"found useful fixture","intelligence":[{"kind":"lead","title":"fixture path","content":"/tmp/config","evidence":"read fixture","confidence":"observed"}]}`)
	res, err := ts.recordFact().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatal("fact intelligence", err, res.Flatten())
	}
	page, err := d.ListIntelligence(t.Context(), db.IntelligenceFilter{TaskID: task.ID})
	if err != nil || page.Total != 2 || page.Counts["credential"] != 1 || page.Counts["lead"] != 1 {
		t.Fatalf("writebacks missing: %+v %v", page, err)
	}
	for _, item := range page.Items {
		if item.NodeID == nil {
			t.Fatal("lost source node")
		}
	}
}
