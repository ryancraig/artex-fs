package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/oast"
	"github.com/infrashift/lantern/traffic"
)

// agentMCPTools collects the MCP tools of one agent run.
type agentMCPTools struct {
	extra       []actool.CoreTool
	closers     []io.Closer
	serverTools map[string][]string // server name → its tool names
	allNames    []string
	globalNames []string
	globalSet   map[string]bool
}

// augmentAgentTools connects the PG agent_visibility table to the agent runtime.
// The function loads the visible skills of the agent from the file system and puts them into one Skill meta-tool.
// It starts the visible stdio MCP servers and expands them to mcp__server__tool.
// skillDir is the root directory of all skill subdirectories.
// hostTools, if set, gives the runtime host tools to add to the base list of EVERY agent.
// The traffic tools are host tools when capture is on.
// The DB tools table then filters them for each agent binding. Empty or nil → no host tools this run.
func augmentAgentTools(ctx context.Context, pg *db.DB, skillDir, defaultWorkDir string, hostTools func() ([]actool.CoreTool, map[string][]string), agentKey string) ([]actool.CoreTool, agent.DeferredInfo, agent.ToolCleanup) { // semscope: allow(NASA-P10-09) the server gives this callback because the hooks cannot import the server state
	assert.That(pg != nil, "database must not be nil")
	a, err := pg.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		return nil, agent.DeferredInfo{}, agent.NoopCleanup{}
	}
	reg := loadVisibleSkills(pg, a.ID, skillDir)
	gated := skillGatedServers(reg)
	mt := connectAgentMCPs(ctx, pg, a.ID, agentKey, defaultWorkDir, gated)

	// The shared call gate unlocks the global MCP tools from the start. It unlocks
	// the skill-gated tools when their skill loads, or when the history replays the load (C2).
	unlock := actool.NewUnlockSet(mt.globalNames...)
	unlocker := registrySkillUnlocker{reg: reg, unlock: unlock, serverTools: mt.serverTools}
	if reg != nil {
		mt.extra = append(mt.extra, skillMetaTool(ctx, pg, reg, a.Key, unlocker, mt))
	}
	if hostTools != nil {
		addHostTools(&mt, hostTools, a.Key, unlock)
	}
	def := agent.DeferredInfo{
		Deferred:    mt.allNames,
		GlobalNames: mt.globalNames,
		Unlock:      unlock,
		UnlockSkill: unlocker,
	}
	return mt.extra, def, closerCleanup{closers: mt.closers}
}

// loadVisibleSkills loads the visible skills of the agent into a registry.
// The registry gives the Skill meta-tool and tells which MCP servers are skill-gated.
// It returns nil when the agent has no visible skill.
func loadVisibleSkills(pg *db.DB, agentID int64, skillDir string) *skill.Registry {
	names, err := pg.AgentSkillNames(agentID)
	if err != nil {
		log.Printf("[skills] agent %d: read of the visible skills failed: %v", agentID, err)
		return nil
	}
	if len(names) == 0 {
		return nil
	}
	nameSet := make(map[string]bool, len(names))
	for _, n := range names {
		nameSet[n] = true
	}
	allReg, err := skill.LoadDir(skillDir)
	if err != nil || allReg == nil {
		return nil
	}
	reg := skill.NewRegistry()
	for _, s := range allReg.List() {
		// Match by the directory name (Base of Dir), not by the display Name of the skill.
		if s.Dir != "" && nameSet[filepath.Base(s.Dir)] {
			reg.Add(s)
		}
	}
	if len(reg.List()) == 0 {
		return nil
	}
	return reg
}

// skillGatedServers returns the MCP servers that a visible skill names in its `mcps:` field.
// Their tools stay deferred and locked (not in the global block) until that skill loads.
func skillGatedServers(reg *skill.Registry) map[string]bool {
	gated := map[string]bool{}
	if reg == nil {
		return gated
	}
	for _, s := range reg.List() {
		for _, srv := range s.MCPs {
			gated[srv] = true
		}
	}
	return gated
}

// connectAgentMCPs connects the enabled servers that the agent can see directly or that are skill-gated.
// A server that the agent can see directly and that is NOT gated is global: the session can use it from the start.
// The session can use a skill-gated server only after it loads that skill, also when the agent can see the server directly.
func connectAgentMCPs(ctx context.Context, pg *db.DB, agentID int64, agentKey, defaultWorkDir string, gated map[string]bool) agentMCPTools {
	mt := agentMCPTools{serverTools: map[string][]string{}, globalSet: map[string]bool{}}
	mcpIDs, err := pg.AgentVisible(agentID, "mcp")
	if err != nil {
		log.Printf("[mcp] agent %d: read of the visible MCP servers failed: %v", agentID, err)
	}
	want := idSet(mcpIDs)
	all, err := pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] read of the MCP servers failed: %v", err)
		return mt
	}
	for _, m := range all {
		if !m.Enabled {
			continue
		}
		directVisible := want[m.ID]
		skillGated := gated[m.Name]
		if !directVisible && !skillGated {
			continue // The agent cannot see it, and no visible skill names it.
		}
		addMCPServerTools(ctx, pg, &mt, m, agentKey, defaultWorkDir, directVisible && !skillGated)
	}
	return mt
}

// addMCPServerTools connects one MCP server and adds its tools to mt.
// When global is true, the session can use the tools from the start.
func addMCPServerTools(ctx context.Context, pg *db.DB, mt *agentMCPTools, m *db.MCPServer, agentKey, defaultWorkDir string, global bool) {
	mcpWorkDir := agent.RunInfoFrom(ctx).WorkDir
	if mcpWorkDir == "" {
		mcpWorkDir = defaultWorkDir
	}
	cl, err := connectMCP(ctx, m, mcpWorkDir)
	if err != nil {
		log.Printf("[mcp] %s connection failed: %v", m.Name, err)
		return
	}
	mt.closers = append(mt.closers, cl)
	ts, err := cl.Tools(ctx)
	if err != nil {
		log.Printf("[mcp] %s tools/list failed: %v", m.Name, err)
		return
	}
	for _, t := range ts {
		// Playwright gives the screenshot capability as a separate tool. Keep it opt-in,
		// so that a usual browser MCP session does not send image payloads to the model
		// or use more tokens.
		if m.Name == browserMCPName && isBrowserScreenshotTool(t.Name()) &&
			(agentKey != "reporter" || !pg.GetBool(settingBrowserScreenshot, defaultBrowserScreenshot)) {
			continue
		}
		mt.extra = append(mt.extra, t)
		mt.allNames = append(mt.allNames, t.Name())
		mt.serverTools[m.Name] = append(mt.serverTools[m.Name], t.Name())
		if global {
			// The agent sees it directly and no skill gates it → the session can use it from the start.
			mt.globalNames = append(mt.globalNames, t.Name())
			mt.globalSet[t.Name()] = true
		}
		// Skill-gated tools stay out of globalNames; unlockSkill() unlocks them.
	}
}

// skillMetaTool returns the metered Skill meta-tool. When a skill loads, the tool unlocks
// the MCP servers of the skill and shows their names that are not already in the global block.
func skillMetaTool(ctx context.Context, pg *db.DB, reg *skill.Registry, agentKey string, unlocker registrySkillUnlocker, mt agentMCPTools) actool.CoreTool {
	reg.OnInvoke = func(s skill.Skill) string {
		unlocker.UnlockSkill(s.Name)
		var reveal []string
		for _, srv := range s.MCPs {
			for _, n := range mt.serverTools[srv] {
				if !mt.globalSet[n] {
					reveal = append(reveal, n)
				}
			}
		}
		return actool.RenderDeferredToolsBlock(reveal)
	}
	// The usage ledger needs the task and session IDs, but ToolAugment gets only (ctx, agentKey).
	// So the ctx carries them (agent.RunInfo). Read it one time here. The server makes this
	// closure again for each run, so the value always belongs to this run.
	return meterSkillTool(reg.Tool(), pg, reg, agentKey, agent.RunInfoFrom(ctx))
}

// addHostTools adds the host tools (traffic, task control, custom) to the base of each agent.
// ToolResolve then keeps them only for the agents that have a binding to the tool.
// A custom tool with the deferred flag adds its name to the deferred set.
// So the prompt does not show its schema (SearchExtraTools/ExecuteExtraTool), same as MCP.
func addHostTools(mt *agentMCPTools, hostTools func() ([]actool.CoreTool, map[string][]string), agentKey string, unlock *actool.UnlockSet) { // semscope: allow(NASA-P10-09) the server gives this callback because the hooks cannot import the server state
	ht, deferredBinds := hostTools()
	mt.extra = append(mt.extra, ht...)
	for _, name := range slices.Sorted(maps.Keys(deferredBinds)) {
		if !contains(deferredBinds[name], agentKey) {
			continue // Defer only the names that have a binding to this agent.
		}
		mt.allNames = append(mt.allNames, name)       // The prompt does not show the schema.
		mt.globalNames = append(mt.globalNames, name) // The deferred block shows the name.
		mt.globalSet[name] = true
		if unlock != nil {
			unlock.Add(name) // A global deferred tool → the session can call it from the start.
		}
	}
}

func isBrowserScreenshotTool(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.Contains(name, "screenshot") || strings.Contains(name, "take_screenshot")
}

func idSet(ids []int64) map[int64]bool {
	m := make(map[int64]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// seedPrompts writes the code-default prompt body of each built-in agent into agent_prompts at startup.
// It writes only the first version: SeedPromptIfEmpty does nothing when a version exists.
// So the DB becomes the editable source of truth, and the edits of the user stay after a restart.
// It runs after seedBuiltins makes the agent rows.
func seedPrompts(pg *db.DB) {
	for key, tmpl := range agent.BuiltinPromptSeeds() {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			log.Printf("[prompts] seed %s skipped: agent not found (%v)", key, err)
			continue
		}
		if err := pg.SeedPromptIfEmpty(a.ID, tmpl); err != nil {
			log.Printf("[prompts] seed %s failed: %v", key, err)
		}
	}
}

// seedTools seeds the built-in, traffic, and OAST tool catalogs (first-insert only).
func seedTools(pg *db.DB) {
	for _, s := range agent.BuiltinToolSeeds() {
		seedOneTool(pg, s.Key, s.Desc, s.Schema, s.Agents)
	}
	for _, t := range traffic.SeedToolMetas() {
		seedOneTool(pg, t.Name(), t.Description(), t.InputSchema(), []string{"worker"})
	}
	for _, t := range oast.SeedToolMetas() {
		seedOneTool(pg, t.Name(), t.Description(), t.InputSchema(), []string{"worker"})
	}
}

// seedOneTool encodes the schema and the agent list of one tool and seeds its row.
func seedOneTool(pg *db.DB, key, desc string, schema, agents any) {
	schemaJSON, err := json.Marshal(schema)
	if err != nil {
		log.Printf("[tools] seed %s failed: schema: %v", key, err)
		return
	}
	agentsJSON, err := json.Marshal(agents)
	if err != nil {
		log.Printf("[tools] seed %s failed: agents: %v", key, err)
		return
	}
	if err := pg.SeedTool(key, desc, schemaJSON, agentsJSON); err != nil {
		log.Printf("[tools] seed %s failed: %v", key, err)
	}
}

// toolRowResolver applies the rows of the tools table to the tools of one agent run.
type toolRowResolver struct {
	pg       *db.DB
	agentKey string
	runInfo  agent.RunInfo
}

// resolve puts the description and the schema of the row on the tool and meters it.
func (r toolRowResolver) resolve(t actool.CoreTool, row *db.Tool) actool.CoreTool {
	var schema map[string]any
	if len(row.Schema) > 0 {
		if err := json.Unmarshal(row.Schema, &schema); err != nil {
			log.Printf("[tools] tool %s: the stored schema is not valid JSON, the tool keeps its own schema: %v", row.Key, err)
		}
	}
	return meterTool(agent.DecorateTool(t, row.Description, schema), r.pg, row.Key, r.agentKey, r.runInfo)
}

func resolveAgentTools(ctx context.Context, pg *db.DB, domainReg map[string]actool.CoreTool, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	assert.That(pg != nil, "database must not be nil")
	rows, err := pg.ListTools()
	if err != nil {
		log.Printf("[tools] failed to read the tools table, allowing code defaults: %v", err)
		return tools
	}
	byKey := make(map[string]*db.Tool, len(rows))
	for _, t := range rows {
		byKey[t.Key] = t
	}
	r := toolRowResolver{pg: pg, agentKey: agentKey, runInfo: agent.RunInfoFrom(ctx)}
	out := tools[:0:0]
	for _, t := range tools {
		row, known := byKey[t.Name()]
		if !known { // MCP, skill or host tool: no row → no change
			out = append(out, t)
			continue
		}
		if !row.Enabled || !contains(row.Agents, agentKey) {
			continue // Disabled globally or no binding to this agent → drop.
		}
		out = append(out, r.resolve(t, row))
	}
	out = injectDomainTools(out, r, rows, domainReg, tools)
	out = addShellHints(out, rows, agentKey)
	return addInteractiveShellTools(out, pg, agentKey)
}

// injectDomainTools adds the domain tools that have a binding to this agent in the DB
// but are not in the received list. Some agents (Auto, custom) have only DefaultTools in their base,
// so they never get the domain tools of a ToolSet. The task instances in the base always win:
// inList uses the received list, so the server registry copy never hides the upsert_asset of a worker.
func injectDomainTools(out []actool.CoreTool, r toolRowResolver, rows []*db.Tool, domainReg map[string]actool.CoreTool, tools []actool.CoreTool) []actool.CoreTool {
	if len(domainReg) == 0 {
		return out
	}
	inList := make(map[string]bool, len(tools))
	for _, t := range tools {
		inList[t.Name()] = true
	}
	for _, row := range rows {
		if row.Kind == "shell" || !row.Enabled || !contains(row.Agents, r.agentKey) || inList[row.Key] {
			continue
		}
		inst, ok := domainReg[row.Key]
		if !ok {
			continue // Not a domain tool; hostTools() adds the custom and host tools.
		}
		out = append(out, r.resolve(inst, row))
	}
	return out
}

// addShellHints adds the shell tools of the agent to the Bash description.
// A user-defined kind="shell" tool is not callable. It tells the model which
// command-line tools the bash environment has.
func addShellHints(out []actool.CoreTool, rows []*db.Tool, agentKey string) []actool.CoreTool {
	var shellHints []string
	for _, row := range rows {
		if row.Kind == "shell" && row.Enabled && contains(row.Agents, agentKey) {
			shellHints = append(shellHints, "- "+row.Key+": "+row.Description)
		}
	}
	if len(shellHints) == 0 {
		return out
	}
	note := "\n\nThe following tools are installed in this bash environment and can be invoked directly via Bash:\n" + strings.Join(shellHints, "\n")
	return appendBashNote(out, note)
}

// addInteractiveShellTools adds the 5 shell_* tools when the interactive_shell flag of the agent is on.
// Only this flag controls it (like web_search), NOT the binding in the tools table. The same
// step adds the Bash description note that points at shell_open, so the note is never there when the flag is off.
// See the interactive-shell design doc §14.2.
func addInteractiveShellTools(out []actool.CoreTool, pg *db.DB, agentKey string) []actool.CoreTool {
	const bashInteractiveShellNote = "\n\nFor programs that need [interactive input] (msfconsole / interactive ssh login / REPLs such as mysql, psql, python / password or yes/no prompts / nc reverse shells), do not use Bash (it has no stdin and will hang); use shell_open to start an interactive session instead (shell_close when done). One-off, non-interactive commands still use Bash."
	if actool.InteractiveShellDisabled() {
		return out
	}
	a, err := pg.GetAgentByKey(agentKey)
	if err != nil || a == nil || !a.InteractiveShell {
		return out
	}
	out = append(out, actool.ShellSessionTools()...)
	return appendBashNote(out, bashInteractiveShellNote)
}

// appendBashNote adds note to the description of the first Bash tool in out.
func appendBashNote(out []actool.CoreTool, note string) []actool.CoreTool {
	for i, t := range out {
		if t.Name() == "Bash" {
			out[i] = agent.DecorateTool(t, t.Description()+note, t.InputSchema())
			break
		}
	}
	return out
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// buildDomainReg makes a name→CoreTool registry from a server-level ToolSet
// (real AssetStore, nil ExplorationStore, taskID=0). ToolResolve uses it to add
// domain tools to the agents (Auto, custom) that have no ToolSet for a task.
// A nil as → nil (the function adds no domain tools; the server continues without them).
//
// The nil ExplorationStore is intentional: these instances have no task,
// so each tool here must accept it. The asset and company tools accept it
// (they need only the AssetStore). The exploration-graph tools refuse with a
// clear message through ToolSet.needExploration. So a binding of one of them to an agent
// without a task in the tools table gives a useless tool, not a crash.
func buildDomainReg(as *db.AssetStore) map[string]actool.CoreTool {
	if as == nil {
		return nil
	}
	serverTS := agent.NewToolSet(nil, "")
	serverTS.SetAssetStore(as, as.Companies())
	reg := make(map[string]actool.CoreTool)
	for _, t := range serverTS.AllDomainTools() {
		reg[t.Name()] = t
	}
	return reg
}

// jsonStrSlice decodes a stored JSON string array. It logs a decode error and returns what it decoded.
func jsonStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			log.Printf("[json] decode of a string array failed: %v", err)
		}
	}
	return out
}

// jsonStrMap decodes a stored JSON string map. It logs a decode error and returns what it decoded.
func jsonStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			log.Printf("[json] decode of a string map failed: %v", err)
		}
	}
	return out
}
