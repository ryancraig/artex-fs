package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

func (s *Server) pgListAgents(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ags, err := pg.ListAgents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	dtos := agentDTOs(ags)
	// Add the binding counts of each agent (mcp and skill by id, tools by key)
	// when the read works.
	if mcp, skill, tools, err := pg.AgentBindingCounts(); err == nil {
		for i := range dtos {
			dtos[i].McpCount = mcp[ags[i].ID]
			dtos[i].SkillCount = skill[ags[i].ID]
			dtos[i].ToolCount = tools[ags[i].Key]
		}
	}
	writeJSON(w, 200, map[string]any{"agents": dtos})
}

// pgCreateAgent makes a CUSTOM chat agent (builtin=false, role 'assistant')
// and gives it a starter prompt, so its editor is not blank.
func (s *Server) pgCreateAgent(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Key         string `json:"key"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#CreateAgentRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	req.Key, req.Name = strings.TrimSpace(req.Key), strings.TrimSpace(req.Name)
	if !reAgentKey.MatchString(req.Key) {
		writeErr(w, 400, "key must start with a lowercase letter and contain only lowercase letters/digits/underscores")
		return
	}
	if req.Name == "" {
		writeErr(w, 400, "name must not be empty")
		return
	}
	exist, err := pg.GetAgentByKey(req.Key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if exist != nil {
		writeErr(w, 409, "key already exists")
		return
	}
	a, err := pg.CreateAgent(req.Key, req.Name, req.Description)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// The starter prompt gives the editor a text to change from the start.
	if err := pg.SeedPromptIfEmpty(a.ID, agent.DefaultAssistantPrompt); err != nil {
		log.Printf("[agents] seed starter prompt for %s failed: %v", a.Key, err)
	}
	writeJSON(w, 200, agentDTO(a))
}

// pgUpdateAgent changes the name and description of a custom agent. It refuses
// built-in agents.
func (s *Server) pgUpdateAgent(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	if a.Builtin {
		writeErr(w, 400, "the name/description of a built-in agent cannot be changed")
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#UpdateAgentRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeErr(w, 400, "name must not be empty")
		return
	}
	if err := pg.UpdateAgentMeta(a.Key, req.Name, req.Description); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// pgDeleteAgent removes a custom agent. It refuses built-in agents. The
// foreign keys remove the prompts, variables, and visibility rows. When the
// function cannot remove the tool bindings or triggers, it writes the error
// to the log only.
func (s *Server) pgDeleteAgent(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	if a.Builtin {
		writeErr(w, 400, "built-in agents cannot be deleted")
		return
	}
	if err := pg.DeleteAgent(a.Key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := pg.RemoveAgentFromToolBindings(a.Key); err != nil {
		log.Printf("[agents] failed to clean up tool bindings for %s: %v", a.Key, err)
	}
	if err := pg.DeleteTriggersForAgent(a.Key); err != nil {
		log.Printf("[agents] failed to clean up triggers for %s: %v", a.Key, err)
	}
	writeJSON(w, 200, map[string]any{"deleted": a.Key})
}

func (s *Server) agentByKey(w http.ResponseWriter, r *http.Request) (*db.DB, *db.Agent, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	a, err := pg.GetAgentByKey(r.PathValue("key"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, nil, false
	}
	if a == nil {
		writeErr(w, 404, "agent not found")
		return nil, nil, false
	}
	return pg, a, true
}

// agentConfigRequest is the body of a change to the runtime config of an
// agent. All fields are optional (pointers). So a partial patch, such as
// one from the triggers tab with only trigger_* fields, keeps the other
// settings. It does not set max_turns or run_seconds to 0.
type agentConfigRequest struct {
	MaxTurns         *int  `json:"max_turns"`
	RunSeconds       *int  `json:"run_seconds"`
	WebSearch        *bool `json:"web_search"`
	InteractiveShell *bool `json:"interactive_shell"`
	// llm_profile_id has three states. No field: no change. Explicit null:
	// remove the binding (use the task or global setting). A number: bind that
	// profile.
	LLMProfileID json.RawMessage `json:"llm_profile_id"`
	// The P3 trigger policy. The three fields are optional as a group: one
	// field writes all three, and no field keeps them.
	TriggerRunMode     *string `json:"trigger_run_mode"`
	TriggerMergeMode   *string `json:"trigger_merge_mode"`
	TriggerMaxParallel *int    `json:"trigger_max_parallel"`
}

// pgSaveAgentConfig changes the runtime config of an agent (such as
// max_turns). It then applies the live LLM again, so the change has an
// effect at once.
func (s *Server) pgSaveAgentConfig(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	var req agentConfigRequest
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#AgentConfigRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	profileChanged, ok := s.saveAgentProfileBinding(w, pg, a, req.LLMProfileID)
	if !ok {
		return
	}
	if !saveAgentLimits(w, pg, a, &req) || !saveAgentTriggerPolicy(w, pg, a, &req) {
		return
	}
	s.rebuildAgentsAfterConfig(profileChanged)
	resp := map[string]any{"ok": true}
	if req.MaxTurns != nil {
		resp["max_turns"] = *req.MaxTurns
	}
	if req.RunSeconds != nil {
		resp["run_seconds"] = *req.RunSeconds
	}
	writeJSON(w, 200, resp)
}

// saveAgentProfileBinding saves the LLM profile binding of the request. It
// returns true in changed when the request has the field. It writes the error
// answer and returns false in ok on a failure.
func (s *Server) saveAgentProfileBinding(w http.ResponseWriter, pg *db.DB, a *db.Agent, raw json.RawMessage) (changed, ok bool) {
	if raw == nil { // no field (a number or null is present)
		return false, true
	}
	var id *int64
	if err := json.Unmarshal(raw, &id); err != nil {
		writeErr(w, 400, "llm_profile_id is malformed")
		return false, false
	}
	if id != nil { // bind: make sure that the profile is usable
		if _, ok := s.loadProfileConfig(*id); !ok {
			writeErr(w, 400, "the specified LLM profile was not found or is invalid")
			return false, false
		}
	}
	if err := pg.SetAgentLLMProfile(a.Key, id); err != nil {
		if errors.Is(err, db.ErrJevProfileJudgeOnly) {
			writeErr(w, 400, err.Error())
			return false, false
		}
		writeErr(w, 500, err.Error())
		return false, false
	}
	return true, true
}

// saveAgentLimits saves the turn and time limits, the web search switch, and
// the interactive shell switch of the request. It writes the error answer and
// returns false on a failure.
func saveAgentLimits(w http.ResponseWriter, pg *db.DB, a *db.Agent, req *agentConfigRequest) bool {
	var err error
	if req.MaxTurns != nil {
		err = pg.SetAgentMaxTurns(a.Key, max(*req.MaxTurns, 0))
	}
	if err == nil && req.RunSeconds != nil {
		err = pg.SetAgentRunSeconds(a.Key, max(*req.RunSeconds, 0))
	}
	if err == nil && req.WebSearch != nil {
		err = pg.SetAgentWebSearch(a.Key, *req.WebSearch)
	}
	if err == nil && req.InteractiveShell != nil {
		err = pg.SetAgentInteractiveShell(a.Key, *req.InteractiveShell)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return false
	}
	return true
}

// saveAgentTriggerPolicy saves the P3 trigger policy of the request. The
// function writes the three values as a group, because
// SetAgentTriggerBehavior writes all three columns at once. A field that the
// request omits keeps its stored value. So a request with one field does not
// set the other two to defaults. It writes the error answer and returns false
// on a failure.
func saveAgentTriggerPolicy(w http.ResponseWriter, pg *db.DB, a *db.Agent, req *agentConfigRequest) bool {
	if req.TriggerRunMode == nil && req.TriggerMergeMode == nil && req.TriggerMaxParallel == nil {
		return true
	}
	runMode, mergeMode, maxPar := a.TriggerRunMode, a.TriggerMergeMode, a.TriggerMaxParallel
	if req.TriggerRunMode != nil {
		runMode = *req.TriggerRunMode
	}
	if req.TriggerMergeMode != nil {
		mergeMode = *req.TriggerMergeMode
	}
	if req.TriggerMaxParallel != nil {
		maxPar = *req.TriggerMaxParallel
	}
	if err := pg.SetAgentTriggerBehavior(a.Key, runMode, mergeMode, maxPar); err != nil {
		writeErr(w, 500, err.Error())
		return false
	}
	return true
}

// rebuildAgentsAfterConfig clears the agent caches and rebuilds the live
// agents, so a new config applies without a restart.
func (s *Server) rebuildAgentsAfterConfig(profileChanged bool) {
	// A change of the LLM binding of an agent also makes the caches of pinned
	// tasks and profiles old. Their next round then reads the bound model of
	// each agent again.
	if profileChanged {
		s.invalidateProfileAgents()
	}
	// Task bundles keep the operational settings of an agent (turn and time
	// budgets, tools, web search). Rebuild them also without a global profile.
	s.invalidateTaskAgents()
	// Rebuild the live agents, so the new max_turns, run_seconds, and binding
	// apply without a restart.
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if on {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[agents] apply the LLM config after an agent change: %v", err)
		}
	}
}

// agentVisibility gives the visible MCP ids and skill names of an agent. A
// failed read goes to the log, and the answer uses what the read gave.
func agentVisibility(pg *db.DB, a *db.Agent) (mcp []int64, skills []string) {
	mcp, err := pg.AgentVisible(a.ID, "mcp")
	if err != nil {
		log.Printf("[agents] read the MCP visibility of %s: %v", a.Key, err)
	}
	skills, err = pg.AgentSkillNames(a.ID)
	if err != nil {
		log.Printf("[agents] read the skills of %s: %v", a.Key, err)
	}
	if skills == nil {
		skills = []string{}
	}
	return mcp, skills
}

// agentPromptVars gives the prompt variables of an agent and the global
// variables. A failed read goes to the log.
func agentPromptVars(pg *db.DB, a *db.Agent) []db.PromptVar {
	vars, err := pg.PromptVars(a.ID)
	if err != nil {
		log.Printf("[agents] read the prompt variables of %s: %v", a.Key, err)
	}
	return withGlobalVars(vars)
}

// agentCurrentPrompt gives the current prompt of an agent. A failed read goes
// to the log.
func agentCurrentPrompt(pg *db.DB, a *db.Agent) string {
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[agents] read the current prompt of %s: %v", a.Key, err)
	}
	return cur
}

// agentProfileChoices gives the LLM profiles (id, name, model, is_default)
// for the "Default model" list of the frontend. The current binding is
// agent.llm_profile_id.
func agentProfileChoices(pg *db.DB) []map[string]any {
	profs, err := pg.ListProfiles()
	if err != nil {
		log.Printf("[agents] list the LLM profiles: %v", err)
	}
	llmProfiles := make([]map[string]any, 0, len(profs))
	for _, p := range profs {
		if p.Format == "jev" {
			continue
		}
		llmProfiles = append(llmProfiles, map[string]any{
			"id": p.ID, "name": p.Name, "model": p.Model, "is_default": p.IsDefault,
		})
	}
	return llmProfiles
}

func (s *Server) pgGetAgent(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	cur := agentCurrentPrompt(pg, a)
	vars := agentPromptVars(pg, a)
	vers, err := pg.ListPromptVersions(a.ID)
	if err != nil {
		log.Printf("[agents] list the prompt versions of %s: %v", a.Key, err)
	}
	if vers == nil {
		vers = []db.PromptVersion{}
	}
	mcp, sk := agentVisibility(pg, a)
	llmProfiles := agentProfileChoices(pg)
	writeJSON(w, 200, map[string]any{
		"agent": agentDTO(a), "prompt": cur, "variables": vars, "versions": vers,
		"visibility":   map[string]any{"mcp": mcp, "skill": sk},
		"llm_profiles": llmProfiles, // LLM profiles that the agent can bind

		"wrapup_prompt":            a.WrapupPrompt,                  // saved wrap-up prompt (empty = use the built-in default)
		"wrapup_default":           agent.WrapupDefault(a.Key),      // built-in default (for the placeholder and the restore)
		"wrapup_max_turns":         a.WrapupMaxTurns,                // saved wrap-up turn count (0 = use the built-in default)
		"wrapup_max_turns_default": agent.WrapupTurnsDefault(a.Key), // built-in default turn count (for the "0 = default N" hint)
		// The wrap-up prompt of a task timeout. Only worker and planner have a
		// built-in default. With task_timeout_wrapup_supported, the frontend
		// knows if it shows this section.
		"task_timeout_wrapup_supported":         agent.TaskTimeoutWrapupDefault(a.Key) != "",
		"task_timeout_wrapup_prompt":            a.TaskTimeoutWrapupPrompt,
		"task_timeout_wrapup_default":           agent.TaskTimeoutWrapupDefault(a.Key),
		"task_timeout_wrapup_max_turns":         a.TaskTimeoutWrapupMaxTurns,
		"task_timeout_wrapup_max_turns_default": agent.WrapupTurnsDefault(a.Key),
	})
}

func (s *Server) pgSavePrompt(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Template string `json:"template"`
		Note     string `json:"note"`
	}
	if err := decodeBody(w, r, maxFileBodyBytes, "#SavePromptRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if bad := validateTemplate(body.Template, agentPromptVars(pg, a)); bad != "" {
		writeErr(w, 400, bad)
		return
	}
	ver, err := pg.SavePrompt(a.ID, body.Template, body.Note, "ui")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"version": ver})
}

// pgResetPrompt sets the prompt body of an agent back to the built-in default
// in the code (segment [A]). Only built-in agents have a code default.
// Custom agents have none.
func (s *Server) pgResetPrompt(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	tmpl, has := agent.BuiltinPromptSeeds()[a.Key]
	if !has {
		writeErr(w, 400, "this agent has no built-in default prompt to restore")
		return
	}
	ver, err := pg.ResetPromptToDefault(a.ID, tmpl)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"version": ver})
}

// pgSaveWrapup keeps the wrap-up prompt of an agent: the text that the agent
// gets when its time or its steps end. An empty body removes the override, so
// the built-in default applies.
func (s *Server) pgSaveWrapup(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	// MaxTurns is optional (a pointer). Without it, the stored turn budget
	// stays.
	var body struct {
		Prompt   string `json:"prompt"`
		MaxTurns *int   `json:"max_turns"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#WrapupRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := pg.SetAgentWrapupPrompt(a.Key, body.Prompt); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if body.MaxTurns != nil {
		n := *body.MaxTurns
		if n < 0 {
			n = 0
		}
		if err := pg.SetAgentWrapupMaxTurns(a.Key, n); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// pgResetWrapup removes the wrap-up prompt override of an agent, so the
// built-in default of the code applies again.
func (s *Server) pgResetWrapup(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	if err := pg.SetAgentWrapupPrompt(a.Key, ""); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := pg.SetAgentWrapupMaxTurns(a.Key, 0); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":                       true,
		"wrapup_default":           agent.WrapupDefault(a.Key),
		"wrapup_max_turns_default": agent.WrapupTurnsDefault(a.Key),
	})
}

// pgSaveTaskTimeoutWrapup keeps the TASK-TIMEOUT wrap-up prompt and turn
// budget of an agent (only worker and planner). An empty prompt or 0 turns
// remove the override, so the built-in default applies.
func (s *Server) pgSaveTaskTimeoutWrapup(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Prompt   string `json:"prompt"`
		MaxTurns *int   `json:"max_turns"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#WrapupRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	turns := a.TaskTimeoutWrapupMaxTurns // keep the stored value when the body omits it
	if body.MaxTurns != nil {
		turns = *body.MaxTurns
		if turns < 0 {
			turns = 0
		}
	}
	if err := pg.SetAgentTaskTimeoutWrapup(a.Key, body.Prompt, turns); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// pgResetTaskTimeoutWrapup removes the task timeout wrap-up override, so the
// built-in default applies.
func (s *Server) pgResetTaskTimeoutWrapup(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	if err := pg.SetAgentTaskTimeoutWrapup(a.Key, "", 0); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":                                    true,
		"task_timeout_wrapup_default":           agent.TaskTimeoutWrapupDefault(a.Key),
		"task_timeout_wrapup_max_turns_default": agent.WrapupTurnsDefault(a.Key),
	})
}

func (s *Server) pgListPromptVersions(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	vers, err := pg.ListPromptVersions(a.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"versions": vers})
}

func (s *Server) pgPromptVars(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	vars, err := pg.PromptVars(a.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"variables": withGlobalVars(vars)})
}

func (s *Server) pgPreviewPrompt(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Template string            `json:"template"`
		Sample   map[string]string `json:"sample"`
	}
	if err := decodeOptionalBody(w, r, maxFileBodyBytes, "#PreviewPromptRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	vars := agentPromptVars(pg, a)
	if body.Template == "" {
		body.Template = agentCurrentPrompt(pg, a)
	}
	rendered, err := renderPrompt(body.Template, vars, body.Sample)
	if err != nil {
		writeJSON(w, 200, map[string]any{"rendered": "", "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"rendered": rendered})
}

func (s *Server) pgGetAgentVisibility(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	mcp, sk := agentVisibility(pg, a)
	writeJSON(w, 200, map[string]any{"mcp": mcp, "skill": sk})
}

func (s *Server) pgSetAgentVisibility(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	var body struct {
		MCP   []int64  `json:"mcp"`
		Skill []string `json:"skill"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#AgentVisibilityRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := pg.SetAgentVisibilityKind(a.ID, "mcp", body.MCP); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := pg.SetAgentSkillVisibility(a.ID, body.Skill); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
