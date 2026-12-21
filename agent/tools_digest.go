package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

func (t *ToolSet) digestMemberEntry(store *db.ExplorationStore, id int64) map[string]any {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(store != nil, "exploration store must not be nil")
	n, err := store.GetNode(id)
	if err != nil || n == nil {
		return map[string]any{"id": id, "missing": true}
	}
	m := compactNode(n)
	m["state"] = n.State
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["confidence"].(string); ok && c != "" {
			m["confidence"] = c
		}
	}
	assert.That(m != nil, "digest member entry must not be nil")
	return m
}

// coldDigestsRecent returns active digests ordered by latest member ID up to limit.
func coldDigestsRecent(store *db.ExplorationStore, limit int) (shown []map[string]any, moreIDs []int64) {
	assert.That(store != nil, "exploration store must not be nil")
	assert.That(limit >= 0, "digest limit must be non-negative")
	ads, err := store.ActiveDigests()
	if err != nil || len(ads) == 0 {
		return nil, nil
	}
	type dg struct {
		id        int64
		entry     map[string]any
		freshness int64
	}
	items := make([]dg, 0, len(ads))
	for _, d := range ads {
		var p struct {
			Body string `json:"body"`
		}
		if unmarshalErr := json.Unmarshal(d.Payload, &p); unmarshalErr != nil {
			p.Body = ""
		}
		ms, memErr := store.DigestMembers(d.ID)
		if memErr != nil {
			ms = nil
		}
		var fresh int64
		if len(ms) > 0 {
			fresh = ms[len(ms)-1]
		}
		items = append(items, dg{
			id:        d.ID,
			entry:     map[string]any{"id": d.ID, "body": p.Body, "member_count": len(ms)},
			freshness: fresh,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].freshness > items[j].freshness })
	for i, it := range items {
		if i < limit {
			shown = append(shown, it.entry)
		} else {
			moreIDs = append(moreIDs, it.id)
		}
	}
	assert.That(len(shown)+len(moreIDs) == len(items), "digest split must preserve item count")
	return shown, moreIDs
}

type hiddenMembersSet struct {
	covered map[int64]int64
	hot     map[int64]bool
}

func (h hiddenMembersSet) IsHidden(id int64) bool {
	if len(h.covered) == 0 {
		return false
	}
	_, c := h.covered[id]
	return c && !h.hot[id]
}

// hiddenMembersFor returns a set that marks cold nodes covered by an active digest.
func hiddenMembersFor(store *db.ExplorationStore) hiddenMembersSet {
	assert.That(store != nil, "exploration store must not be nil")
	covered, err := store.CoveredMembers()
	if err != nil || len(covered) == 0 {
		return hiddenMembersSet{}
	}
	var hot map[int64]bool
	if cg, _, loadErr := loadColdGraph(store); loadErr == nil {
		hot = cg.hotSet()
	}
	out := hiddenMembersSet{covered: covered, hot: hot}
	assert.That(len(out.covered) == len(covered), "hidden members set must store covered map")
	return out
}

func (t *ToolSet) resolveDigest(id int64) (*db.Node, *db.ExplorationStore, int64) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	if n, err := t.ts.GetNode(id); err == nil && n != nil && n.Kind == db.KindDigest {
		return n, t.ts, 0
	}
	srcs, err := t.ts.DirectSourceStores()
	if err != nil {
		return nil, nil, 0
	}
	for _, s := range srcs {
		if n, nodeErr := s.Store.GetNode(id); nodeErr == nil && n != nil && n.Kind == db.KindDigest {
			assert.That(s.Task.TaskID > 0, "linked source task ID must be positive")
			return n, s.Store, s.Task.TaskID
		}
	}
	return nil, nil, 0
}

func (t *ToolSet) expandDigest() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.writeExpTool("expand_digest",
		"Expand a cold digest: returns a compact list of the members it folds (id/summary/state/confidence), in the same shape as the overview's recent_facts/recent_done_intents. For the full detail/evidence of one member use node_detail(member_id).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id": map[string]any{"type": "integer", "description": "digest node id (from the overview's cold_digests)"},
			},
			"required": []any{"id"},
		},
		expandDigestRunner{ts: t},
	)
	assert.That(tool != nil, "expand_digest tool must not be nil")
	return tool
}

type expandDigestRunner struct{ ts *ToolSet }

func (r expandDigestRunner) Run(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	var in struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return toolErr("invalid digest arguments")
	}
	n, store, srcTaskID := r.ts.resolveDigest(in.ID)
	if n == nil {
		return jsonResult(map[string]any{"error": fmt.Sprintf("#%d is not a digest node (not found in this task or in any directly linked task)", in.ID)})
	}
	var p struct {
		Body string `json:"body"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		p.Body = ""
	}
	members, err := store.DigestMembers(in.ID)
	if err != nil {
		members = nil
	}
	list := make([]map[string]any, 0, len(members))
	for _, m := range members {
		entry := r.ts.digestMemberEntry(store, m)
		if srcTaskID > 0 {
			entry["inherited"] = true
			entry["source_task_id"] = srcTaskID
		}
		list = append(list, entry)
	}
	out := map[string]any{
		"id":      in.ID,
		"state":   n.State,
		"body":    p.Body,
		"members": list,
	}
	if srcTaskID > 0 {
		out["inherited"] = true
		out["source_task_id"] = srcTaskID
	}
	assert.That(len(list) == len(members), "expanded member list length mismatch")
	return jsonResult(out)
}
