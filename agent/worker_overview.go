package agent

import (
	"fmt"
	"slices"

	"github.com/infrashift/lantern/internal/assert"
)

// overviewListCap is the most items that a scoped overview keeps in one list.
const overviewListCap = 12

// overviewIntentLists are the intent lists of the overview.
func overviewIntentLists() []string {
	return []string{"open_intents", "running_intents", "recent_done_intents"}
}

// overviewDroppedBlocks are blocks that a scoped overview replaces with a count.
// They describe other parts of the task, and the worker can read them with
// the graph_overview tool.
func overviewDroppedBlocks() []string {
	return []string{"cold_digests", "related_tasks"}
}

// pruneWorkerOverview keeps the parts of the task overview that relate to one
// intent. It keeps the intents of its chain and its assets. It keeps the facts
// of those intents. These blocks also stay: goals, hints, the task, the scope, the
// credentials, the finding titles and the totals. Each list keeps at most
// overviewListCap items, and a "<list>_omitted" count tells the worker what
// it does not see.
func pruneWorkerOverview(data map[string]any, intentID int64, assetIDs []int64) {
	assert.That(data != nil, "worker overview map must not be nil")
	chain := intentChain(data, intentID)
	kept := map[int64]bool{}
	for _, key := range overviewIntentLists() {
		list, ok := data[key].([]map[string]any)
		if !ok {
			continue
		}
		related := make([]map[string]any, 0, len(list))
		for _, item := range list {
			if relatedIntent(item, chain, assetIDs) {
				related = append(related, item)
				kept[int64Of(item["id"])] = true
			}
		}
		setScopedList(data, key, related, len(list))
	}
	if facts, ok := data["recent_facts"].([]map[string]any); ok {
		related := make([]map[string]any, 0, len(facts))
		for _, f := range facts {
			from := int64Of(f["from_intent"])
			if chain[from] || kept[from] {
				related = append(related, f)
			}
		}
		setScopedList(data, "recent_facts", related, len(facts))
	}
	for _, key := range overviewDroppedBlocks() {
		if v, ok := data[key]; ok {
			delete(data, key)
			data[key+"_omitted"] = blockSize(v)
		}
	}
	assert.That(data["cold_digests"] == nil && data["related_tasks"] == nil, "a scoped overview has no digests or related tasks")
}

// intentChain returns the intent and the intents that it came from.
func intentChain(data map[string]any, intentID int64) map[int64]bool {
	chain := map[int64]bool{intentID: true}
	for _, key := range overviewIntentLists() {
		list, ok := data[key].([]map[string]any)
		if !ok {
			continue
		}
		for _, item := range list {
			if int64Of(item["id"]) != intentID {
				continue
			}
			for _, p := range int64sOf(item["parents"]) {
				chain[p] = true
			}
		}
	}
	assert.That(chain[intentID], "the chain holds the intent")
	return chain
}

// relatedIntent reports whether item is in the chain, comes from it, or tests one of assetIDs.
func relatedIntent(item map[string]any, chain map[int64]bool, assetIDs []int64) bool {
	if chain[int64Of(item["id"])] {
		return true
	}
	for _, p := range int64sOf(item["parents"]) {
		if chain[p] {
			return true
		}
	}
	for _, a := range int64sOf(item["asset_ids"]) {
		if slices.Contains(assetIDs, a) {
			return true
		}
	}
	return false
}

// setScopedList stores the last overviewListCap items of related, and the count of the others.
func setScopedList(data map[string]any, key string, related []map[string]any, total int) {
	assert.That(len(related) <= total, "a scoped list cannot grow")
	if len(related) > overviewListCap {
		related = related[len(related)-overviewListCap:]
	}
	data[key] = related
	if omitted := total - len(related); omitted > 0 {
		data[key+"_omitted"] = omitted
	}
}

func blockSize(v any) int {
	switch b := v.(type) {
	case []map[string]any:
		return len(b)
	case []any:
		return len(b)
	case map[string]any:
		return len(b)
	}
	return 1
}

// int64Of reads an id. Overview ids are int64 in Go and float64 after JSON.
func int64Of(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}

func int64sOf(v any) []int64 {
	switch list := v.(type) {
	case []int64:
		return list
	case []any:
		out := make([]int64, 0, len(list))
		for _, x := range list {
			out = append(out, int64Of(x))
		}
		return out
	}
	return nil
}

// describeScope is the line that tells the worker which part of the overview it sees.
func describeScope(intentID int64) string {
	out := fmt.Sprintf("This overview shows only the intents, facts and assets related to intent %d. "+
		"Each *_omitted count is the number of other items. Call graph_overview to see all of them.", intentID)
	assert.That(out != "", "the scope line must not be empty")
	return out
}
