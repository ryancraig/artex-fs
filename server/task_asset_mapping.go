package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

func (s *Server) buildAssetMappingGraphSnapshot(taskID, expID int64) string {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	as := s.m.Assets()
	if as == nil {
		return ""
	}
	graph, err := as.BuildCoverageGraph(taskID, expID)
	if err != nil {
		return ""
	}
	type nodeSample struct {
		Key, Kind, Label, Domain, IP, Zone, ZoneReason string
		Port                                           int
		Tested, InScope                                bool
	}
	counts := map[string]int{}
	sample := make([]nodeSample, 0, 60)
	for _, node := range graph.Nodes {
		counts[node.Kind]++
		if len(sample) < 60 {
			sample = append(sample, nodeSample{
				Key: node.Key, Kind: node.Kind, Label: node.Label, Domain: node.Domain,
				IP: node.IP, Port: node.Port, Tested: node.Tested, InScope: node.InScope,
				Zone: node.Zone, ZoneReason: node.ZoneReason,
			})
		}
	}
	edges := graph.Edges
	truncatedEdges := len(edges) > 80
	if truncatedEdges {
		edges = edges[:80]
	}
	snapshot, marshalErr := json.Marshal(map[string]any{
		"nodes_total": len(graph.Nodes), "edges_total": len(graph.Edges),
		"counts_by_kind": counts, "node_sample": sample, "edge_sample": edges,
		"truncated": len(graph.Nodes) > len(sample) || truncatedEdges,
	})
	if marshalErr != nil {
		return ""
	}
	assert.That(len(snapshot) > 0, "marshaled snapshot must not be empty")
	return "\n\nBelow is the real summary of the task asset graph the page has just read; explain based only on the summary and the task scope, and avoid mistaking global assets for this task's assets. Do not fill in unlisted nodes one by one:\n" + string(snapshot)
}

func assetMappingBasePrompt(taskID int64) string {
	assert.That(taskID >= 0, "task id must be non-negative")
	prompt := fmt.Sprintf(`Map the network topology of task #%d again and output two mutually independent results in the same session.

The three zones are a hard constraint on this task's topology, not layout that can be ignored:
- internet (internet zone): public root domains, subdomains, public IPs and external entry points.
- boundary (boundary zone): externally exposed services, gateways, web applications or endpoints; a node belongs here only when there is evidence of a public host/URL.
- internal (internal zone): private IPs, loopback/link-local addresses and the business applications, endpoints and databases they host.
The zone/zone_reason in the node summary is the authoritative classification computed by the backend from real addresses and asset evidence; do not reassign a zone based on kind alone. When there is no zone or the evidence is insufficient, the node must be marked "unconfirmed"; do not invent cross-zone connections.

The output must use exactly the two headings below and must not be merged into one:
## Asset relationship result
- Use only the real asset data of the current task and its directly linked tasks, and keep the hierarchy and ownership relations from the asset store.
- This part explains the asset relationship graph; do not claim that this Agent run rewrote asset relations, and do not add assets that are not in the summary.

## Network topology result
- Cover only the three-layer network relations (internet entry points, boundary services, internal business) and state the zone of every node.
- Show only connections backed by real asset evidence; label database nodes with the database type when it can be identified.

Both results may use only the real asset data of the current task and its directly linked tasks; do not probe the target, do not modify the asset store, and do not describe connections without evidence as verified paths.`, taskID)
	assert.That(prompt != "", "asset mapping prompt must not be empty")
	return prompt
}

// taskAssetMapping starts a topology-mapping conversation for the task.
func (s *Server) taskAssetMapping(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if s.m.pg == nil || s.chatAgentRef() == nil {
		writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
		return
	}
	if agentInfo, err := s.m.pg.GetAgentByKey("asset_mapper"); err != nil || agentInfo == nil || !agentInfo.Enabled {
		writeErr(w, http.StatusServiceUnavailable, "the network topology mapping Agent is not enabled")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	message := assetMappingBasePrompt(taskID) + s.buildAssetMappingGraphSnapshot(taskID, t.ExpID)
	title := fmt.Sprintf("Asset and network mapping · task #%d", taskID)
	conversation, err := s.m.pg.CreateConversation("asset_mapper", title, nil)
	if err != nil || conversation == nil {
		writeErr(w, http.StatusInternalServerError, "failed to create the topology mapping conversation")
		return
	}
	if _, err := s.m.pg.AppendConvActivity(conversation.ID, db.Activity{
		Worker: "asset_mapper", Kind: "user", Summary: title, Detail: message,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to write to the topology mapping conversation")
		return
	}
	busyKey := s.convBusyKey(conversation.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	s.runConversation(conversation, message, busyKey, message)
	assert.That(conversation.ID > 0, "conversation id must be positive")
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "accepted", "agent_key": "asset_mapper", "conversation_id": conversation.ID,
	})
}

func (s *Server) taskAssetMappingStatus(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	conversations, err := s.m.pg.ListConversations()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	title := fmt.Sprintf("Asset and network mapping · task #%s", t.ID)
	legacyTitle := fmt.Sprintf("Asset mapping · task #%s", t.ID)
	for _, conversation := range conversations {
		if conversation.AgentKey != "asset_mapper" || (conversation.Title != title && conversation.Title != legacyTitle) {
			continue
		}
		busyKey := s.convBusyKey(conversation.ID)
		s.chatMu.Lock()
		running := s.chatBusy[busyKey]
		s.chatMu.Unlock()
		// A completed conversation is historical data, not an active run.
		if running {
			writeJSON(w, http.StatusOK, map[string]any{"running": true, "conversation_id": conversation.ID})
			return
		}
	}
	assert.That(t.ID != "", "task id must not be empty")
	writeJSON(w, http.StatusOK, map[string]any{"running": false})
}
