package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

func (s *Server) pgListTools(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ts, err := pg.ListTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ts == nil {
		ts = []*db.Tool{}
	}
	assert.That(ts != nil, "tool list must not be nil")
	// The usage counts are optional extra data. At run time, the tool lookup uses only the plain
	// catalog query, so the agent assembly never pays for this aggregate.
	counts, countErr := pg.ToolUsageCounts()
	if countErr != nil {
		log.Printf("[tools] failed to read usage stats: %v", countErr)
	} else {
		for _, tool := range ts {
			tool.Calls = counts[tool.Key]
		}
	}
	writeJSON(w, 200, map[string]any{"tools": ts})
}

// pgUpdateTool saves the fields of a built-in tool that the page can edit: description,
// parameter schema, agent binding, and enabled. The schema keeps its structure; only the
// description and default of each parameter change. The key comes from the path and
// never changes, because the Go handler of the tool has this key.
func (s *Server) pgUpdateTool(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	cur, err := pg.GetTool(key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cur == nil {
		writeErr(w, 404, "tool not found: "+key)
		return
	}
	var body struct {
		Description string          `json:"description"`
		Schema      json.RawMessage `json:"schema"`
		Agents      []string        `json:"agents"`
		Enabled     bool            `json:"enabled"`
	}
	if decErr := decodeBody(w, r, defaultAPIMaxBodyBytes, "#UpdateToolRequest", &body); decErr != nil {
		writeErr(w, bodyErrorStatus(decErr), decErr.Error())
		return
	}
	agents, err := json.Marshal(body.Agents)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(len(agents) > 0, "encoded agent list must not be empty")
	if err := pg.UpdateTool(key, body.Description, body.Schema, agents, body.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// pgResetTool writes the code defaults (description, schema, agent binding) over a
// tool row and enables the tool again. This is the explicit "Restore defaults" action,
// because the startup seed only adds new rows and never writes over edits.
func (s *Server) pgResetTool(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	def, found, err := s.builtinToolDefault(key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !found {
		writeErr(w, 404, "not a built-in tool, or tool not found: "+key)
		return
	}
	assert.That(def.key == key, "default tool key must match the path key")
	if err := pg.UpsertToolForce(def.key, def.desc, def.schema, def.agents); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// builtinToolDefault holds the code defaults of one built-in tool.
type builtinToolDefault struct {
	key, desc      string
	schema, agents json.RawMessage
}

// builtinToolDefault finds the code defaults of the built-in tool key.
// It looks at the agent seeds first, then the orchestrator tools, then the platform tools.
func (s *Server) builtinToolDefault(key string) (def builtinToolDefault, found bool, err error) {
	assert.That(s != nil, "server must not be nil")
	for _, sd := range agent.BuiltinToolSeeds() {
		if sd.Key != key {
			continue
		}
		def = builtinToolDefault{key: sd.Key, desc: sd.Desc}
		if def.schema, err = json.Marshal(sd.Schema); err != nil {
			return def, false, fmt.Errorf("encode schema of tool %s: %w", key, err)
		}
		if def.agents, err = json.Marshal(sd.Agents); err != nil {
			return def, false, fmt.Errorf("encode agents of tool %s: %w", key, err)
		}
		assert.That(def.key == key && len(def.schema) > 0 && len(def.agents) > 0, "a found tool default must be complete")
		return def, true, nil
	}
	// The orchestrator tools use default bindings for each tool (auto / auto+mainagent / reporter).
	for _, t := range s.orchestrationTools() {
		if t.Name() != key {
			continue
		}
		def = builtinToolDefault{key: t.Name(), desc: t.Description(), agents: defaultOrchestrationToolBindings(t.Name())}
		if def.schema, err = json.Marshal(t.InputSchema()); err != nil {
			return def, false, fmt.Errorf("encode schema of tool %s: %w", key, err)
		}
		assert.That(def.key == key && len(def.schema) > 0 && len(def.agents) > 0, "a found tool default must be complete")
		return def, true, nil
	}
	// The platform tools (auto agent) bind to "auto" by default.
	for _, t := range s.platformTools() {
		if t.Name() != key {
			continue
		}
		def = builtinToolDefault{key: t.Name(), desc: t.Description(), agents: json.RawMessage(`["auto"]`)}
		if def.schema, err = json.Marshal(t.InputSchema()); err != nil {
			return def, false, fmt.Errorf("encode schema of tool %s: %w", key, err)
		}
		assert.That(def.key == key && len(def.schema) > 0 && len(def.agents) > 0, "a found tool default must be complete")
		return def, true, nil
	}
	return def, false, nil
}

// ---------- mcp ----------

func (s *Server) pgListMCP(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ms, err := pg.ListMCP()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ms == nil {
		ms = []*db.MCPServer{}
	}
	assert.That(ms != nil, "MCP server list must not be nil")
	writeJSON(w, 200, map[string]any{"servers": ms})
}

func (s *Server) pgSaveMCP(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var m db.MCPServer
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#MCPServerRequest", &m); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	isNew := m.ID == 0
	id, err := pg.SaveMCP(&m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// On the first add, find and cache the tool list, so the UI shows it at once.
	// A time limit stops a slow or broken server from blocking the request. Plain updates
	// (for example an enable toggle) do not do this, so the server does not start again each time.
	if isNew && m.Enabled {
		m.ID = id
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		if derr := s.discoverAndCacheMCP(ctx, &m); derr != nil {
			log.Printf("[mcp] %s tool discovery after add failed: %v", m.Name, derr)
		}
		cancel()
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) pgDeleteMCP(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad id")
		return
	}
	if err := pg.DeleteMCP(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

// pgRefreshMCP finds the tools of one MCP server again on request and caches them again.
// So an operator can apply a config change or recover from an earlier failed lookup without a restart.
func (s *Server) pgRefreshMCP(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 404, "MCP not found")
		return
	}
	all, err := pg.ListMCP()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var target *db.MCPServer
	for _, m := range all {
		if m.ID == id {
			target = m
			break
		}
	}
	if target == nil {
		writeErr(w, 404, "MCP not found")
		return
	}
	assert.That(target.ID == id, "found MCP server must match the path id")
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if discErr := s.discoverAndCacheMCP(ctx, target); discErr != nil {
		writeErr(w, 502, "tool discovery failed: "+discErr.Error())
		return
	}
	tools, err := pg.MCPToolsDetailed(id)
	if err != nil {
		log.Printf("[mcp] %d read cached tools after refresh: %v", id, err)
	}
	writeJSON(w, 200, map[string]any{"tools": tools})
}

// pgMCPTools returns the cached tools (name + description) of one MCP server for the detail UI.
func (s *Server) pgMCPTools(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad id")
		return
	}
	tools, err := pg.MCPToolsDetailed(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tools == nil {
		tools = []db.MCPTool{}
	}
	assert.That(tools != nil, "MCP tool list must not be nil")
	writeJSON(w, 200, map[string]any{"tools": tools})
}

func (s *Server) pgSkillVisibility(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agents, err := pg.SkillAgents(r.PathValue("name"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"agents": idStrings(agents)})
}

func (s *Server) pgToggleSkillVisibility(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		AgentID   int64  `json:"agent_id,string"`
		SkillName string `json:"skill_name"`
		Visible   bool   `json:"visible"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ToggleSkillVisibilityRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := pg.ToggleSkillVisibility(body.AgentID, body.SkillName, body.Visible); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- visibility (MCP resource side + toggle) ----------

func (s *Server) pgResourceVisibility(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad id")
		return
	}
	agents, err := pg.ResourceAgents(r.PathValue("kind"), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"agents": idStrings(agents)})
}

func (s *Server) pgToggleVisibility(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		AgentID    int64  `json:"agent_id,string"`
		Kind       string `json:"kind"`
		ResourceID int64  `json:"resource_id"`
		Visible    bool   `json:"visible"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ToggleVisibilityRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := pg.ToggleVisibility(body.AgentID, body.Kind, body.ResourceID, body.Visible); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
