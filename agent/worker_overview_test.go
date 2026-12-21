package agent

import (
	"encoding/json"
	"testing"
)

// sampleOverview has the shape that graphOverviewDataWithOptions returns. Intent
// 7 is running; it came from intent 3 and tests asset 100.
func sampleOverview() map[string]any {
	open := []map[string]any{}
	for i := int64(100); i < 130; i++ {
		open = append(open, map[string]any{"id": i, "summary": "other", "asset_ids": []any{float64(900)}})
	}
	open = append(open,
		map[string]any{"id": int64(8), "summary": "child of 7", "parents": []int64{7}},
		map[string]any{"id": int64(9), "summary": "same asset", "asset_ids": []any{float64(100)}})
	return map[string]any{
		"goals":               []map[string]any{{"id": int64(1), "text": "find issues"}},
		"hints":               []map[string]any{},
		"task":                map[string]any{"goal": "g"},
		"coverage":            map[string]any{"x": 1},
		"open_intents":        open,
		"running_intents":     []map[string]any{{"id": int64(7), "summary": "mine", "parents": []int64{3}}},
		"recent_done_intents": []map[string]any{{"id": int64(3), "summary": "parent"}, {"id": int64(4), "summary": "unrelated"}},
		"finding_list":        []map[string]any{{"id": int64(50), "summary": "XSS in /search"}},
		"recent_facts": []map[string]any{
			{"id": int64(60), "from_intent": int64(3)}, {"id": int64(61), "from_intent": int64(4)},
		},
		"cold_digests":   []map[string]any{{"a": 1}, {"b": 2}},
		"related_tasks":  []map[string]any{{"id": "t2"}},
		"findings_total": 1,
	}
}

func TestPruneWorkerOverviewKeepsTheChain(t *testing.T) {
	data := sampleOverview()
	before, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	pruneWorkerOverview(data, 7, []int64{100})
	after, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) >= len(before)/2 {
		t.Errorf("the scoped overview is %d bytes of %d", len(after), len(before))
	}
	ids := func(key string) []int64 {
		var out []int64
		list, ok := data[key].([]map[string]any)
		if !ok {
			t.Fatalf("%s is not a list", key)
		}
		for _, item := range list {
			out = append(out, int64Of(item["id"]))
		}
		return out
	}
	if got := ids("open_intents"); len(got) != 2 || got[0] != 8 || got[1] != 9 {
		t.Errorf("open intents %v, want the child 8 and the same-asset intent 9", got)
	}
	if got := ids("recent_done_intents"); len(got) != 1 || got[0] != 3 {
		t.Errorf("done intents %v, want the parent 3", got)
	}
	if got := ids("recent_facts"); len(got) != 1 || got[0] != 60 {
		t.Errorf("facts %v, want the fact of the parent", got)
	}
	if data["open_intents_omitted"] != 30 || data["recent_done_intents_omitted"] != 1 || data["recent_facts_omitted"] != 1 {
		t.Errorf("omitted counts: %v %v %v", data["open_intents_omitted"], data["recent_done_intents_omitted"], data["recent_facts_omitted"])
	}
	if data["goals"] == nil || data["finding_list"] == nil || data["task"] == nil || data["findings_total"] != 1 {
		t.Error("the scoped overview dropped a block that it must keep")
	}
	if data["cold_digests_omitted"] != 2 || data["related_tasks_omitted"] != 1 {
		t.Errorf("dropped block counts: %v %v", data["cold_digests_omitted"], data["related_tasks_omitted"])
	}
}

func TestPruneWorkerOverviewCapsEachList(t *testing.T) {
	open := []map[string]any{}
	for i := int64(10); i < 40; i++ {
		open = append(open, map[string]any{"id": i, "asset_ids": []int64{100}})
	}
	data := map[string]any{"open_intents": open}
	pruneWorkerOverview(data, 7, []int64{100})
	kept, ok := data["open_intents"].([]map[string]any)
	if !ok || len(kept) != overviewListCap || int64Of(kept[len(kept)-1]["id"]) != 39 || data["open_intents_omitted"] != 30-overviewListCap {
		t.Errorf("kept %d items, omitted %v", len(kept), data["open_intents_omitted"])
	}
}

func TestOverviewIDsAfterJSON(t *testing.T) {
	var item map[string]any
	if err := json.Unmarshal([]byte(`{"id":5,"parents":[1,2]}`), &item); err != nil {
		t.Fatal(err)
	}
	if int64Of(item["id"]) != 5 || len(int64sOf(item["parents"])) != 2 || int64Of("x") != 0 {
		t.Error("ids after JSON")
	}
}
