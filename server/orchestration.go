package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/toolcontract"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// This file has the cross-task tools (P2 in section 2 of the benchmark doc
// about cross-task work). They are host tools. They need the Manager (the
// store of each task), the Engine (pause) and the flow that creates tasks, so
// they are in the server layer. The read tools run the per-task tools on the
// store of the target task. They make a temporary ToolSet and call the same
// tool, so the logic is the same. The control tools (spawn and pause) call the
// Manager and the Engine directly. As with the traffic tools, the server seeds
// them into the tools table and binds them per agent. Only the bound agents see
// them, for example the agents that coordinate tasks.

// hostTools gives the host tools to ToolAugment at run time. These are the
// traffic tools (when capture is on), the cross-task tools and the custom tools
// of the user. The second result maps the name of each deferred custom tool to
// the keys of its bound agents. ToolAugment does not send the schema of a
// deferred tool. The agent finds and runs it with SearchExtraTools and
// ExecuteExtraTool. The binding of each agent still controls which agent sees a
// tool.
func (s *Server) hostTools() (tools []actool.CoreTool, deferred map[string][]string) {
	tools = append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // Platform operation tools for Auto: make or change skills, tools and MCP.
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] load failed: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// Map each deferred custom tool to the keys of its bound agents. ToolAugment
	// makes a deferred entry only for the bound agents. So it does not show a
	// tool that the binding removes from the tools that the agent can call.
	deferred = map[string][]string{}
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		log.Printf("[custom-tool] list the deferred tools: %v", err)
	}
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tools. The tools table binds them
// per agent. By default, no agent has a binding. An agent that coordinates
// tasks must opt in.
func (s *Server) orchestrationTools() []actool.CoreTool {
	return append([]actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolResumeTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolSetTaskGoals(),
		s.toolAddTaskIntent(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}, s.findingCaseTools()...)
}

// --- schema helpers ---

// parseProfileID reads an LLM profile id from a tool argument. The value can be
// a JSON number (5) or a numeric string ("5"). It returns 0 when the value is
// not there or is not a number.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, err := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return 0
		}
		return v
	}
	return 0
}

// toolFunc is the run function of a host tool.
type toolFunc func(context.Context, json.RawMessage) (actool.Result, error) // semscope: allow(NASA-P10-09) actool.Spec.Run must be a function value

func (f toolFunc) call(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	assert.That(f != nil, "tool function must not be nil")
	return f(ctx, in)
}

func allowTool(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}

func roTool(name, desc string, run toolFunc) actool.CoreTool {
	always := func(json.RawMessage) bool { return true }
	return toolcontract.Build(actool.Spec{
		Name: name, Description: desc, ReadOnly: always, Concurrent: always,
		Permissions: allowTool, Run: run.call,
	})
}

func wrTool(name, desc string, run toolFunc) actool.CoreTool {
	return toolcontract.Build(actool.Spec{
		Name: name, Description: desc, Permissions: allowTool, Run: run.call,
	})
}

// lookupTask finds a task by its id, or by the canonical form of the id.
func (s *Server) lookupTask(raw string) (*Task, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}
	if t, ok := s.m.Task(trimmed); ok {
		return t, true
	}
	if id, ok := canonicalTaskID(trimmed); ok {
		return s.m.Task(id)
	}
	return nil, false
}

// delegateToTask finds the task of the `task_id` in the input and makes a
// ToolSet for the store of that task. Then it removes task_id and calls the
// per-task tool that pick returns. So the cross-task read uses the same logic
// as a read in the task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) { // semscope: allow(NASA-P10-09) callers pass a method expression of agent.ToolSet
	var head struct {
		TaskID string `json:"task_id"`
	}
	if err := decodeToolArgs(in, &head); err != nil {
		return mcpInvalidArgs(err), nil
	}
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id is required"), nil
	}
	t, ok := s.lookupTask(head.TaskID)
	if !ok {
		return actool.Errorf("task not found: " + head.TaskID), nil
	}
	if s.engine != nil {
		if !s.engine.beginTaskOperation(t.ID) {
			return actool.Errorf("the task is being deleted and cannot be operated on: " + t.ID), nil
		}
		defer s.engine.decInflight(t.ID)
	}
	inner, err := withoutTaskID(in)
	if err != nil {
		return mcpInvalidArgs(err), nil
	}
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if taskIDInt, parseErr := strconv.ParseInt(t.ID, 10, 64); parseErr == nil && taskIDInt > 0 {
		tsx.SetTaskID(taskIDInt)
	}
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tn := taskNotifier{t: t}
	tsx.SetNotify(tn)
	tsx.SetResumeTask(orchestratorTaskResumer{s: s, t: t})
	tsx.SetNotifyGoal(tn)
	tsx.SetNotifyHint(tn)
	return pick(tsx).Call(s.withRuntimeHooks(ctx), inner, nil)
}

// decodeToolArgs decodes the tool input in into v. A field with the wrong type
// keeps its zero value and the function logs it, as the tools always did. It
// returns other decode errors.
func decodeToolArgs(in json.RawMessage, v any) error {
	err := json.Unmarshal(in, v)
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		log.Printf("[tools] argument %q has the wrong type: %v", typeErr.Field, err)
		return nil
	}
	return err
}

// withoutTaskID returns the JSON object in, without its task_id field.
func withoutTaskID(in json.RawMessage) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := decodeToolArgs(in, &m); err != nil {
		return nil, err
	}
	delete(m, "task_id")
	return json.Marshal(m)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"List all tasks (id/description/goal/status/run duration/parent task/LLM profile). The orchestration agent uses it to keep the global picture, see which tasks have been stuck too long, and which LLM each one uses. Run duration only accumulates actual execution time; time spent paused, queued or after a terminal state is not counted. llm_profile: name of the profile used by the task's planner/worker; (active profile) = follows the globally active profile.",
		func(context.Context, json.RawMessage) (actool.Result, error) {
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				lifecycle := t.lifecycleSnapshot()
				dur := taskRunSeconds(lifecycle.ActiveRunSeconds, lifecycle.RunSegmentStartedAt, time.Now().Unix(), status, lifecycle.Paused, lifecycle.Queued)
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(active profile)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d (deleted)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name, model, active).
// An agent that coordinates tasks can then pick one for the llm_profile of
// spawn_task.
// It never shows API keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"List the available LLM profiles: id, name, model, format, and whether it is the currently active profile. Pass an id to spawn_task's llm_profile_id parameter to give a subtask its own LLM (e.g. a cheap model for recon, a strong model for exploitation). API keys are not included.",
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

// spawnTaskArgs is the input of the spawn_task tool.
type spawnTaskArgs struct {
	Description          string          `json:"description"`
	Goal                 string          `json:"goal"`
	ParentRef            string          `json:"parent_ref"`
	SourceTaskIDs        []string        `json:"source_task_ids"`
	LLMProfileID         json.RawMessage `json:"llm_profile_id"`
	NoResultSeconds      int             `json:"no_result_seconds"`
	NoResultMinFindings  int             `json:"no_result_min_findings"`
	NoResultMinSeverity  string          `json:"no_result_min_severity"`
	TimeoutSeconds       int             `json:"timeout_seconds"`
	PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
	SeedFirstIntent      bool            `json:"seed_first_intent"`
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"Create a new subtask and start its exploration engine; returns the task_id. Use it to dispatch one piece of work (e.g. one challenge / one target) as an independent task. parent_ref is optional: set it to the id of the parent task associated with the current orchestration to link parent and child.",
		s.runSpawnTask)
}

func (s *Server) runSpawnTask(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var a spawnTaskArgs
	if err := decodeToolArgs(in, &a); err != nil {
		return mcpInvalidArgs(err), nil
	}
	if strings.TrimSpace(a.Description) == "" {
		a.Description = "Untitled task"
	}
	if strings.TrimSpace(a.Goal) == "" {
		return actool.Errorf("goal is required"), nil
	}
	if a.TimeoutSeconds < 0 {
		a.TimeoutSeconds = 0
	}
	sourceIDs, msg := s.spawnSourceIDs(a.SourceTaskIDs)
	if msg != "" {
		return actool.Errorf(msg), nil
	}
	pin, msg := s.spawnProfilePin(&a)
	if msg != "" {
		return actool.Errorf(msg), nil
	}
	var llmIDs []int64
	if pin != nil {
		llmIDs = []int64{*pin}
	}
	name, err := s.spawnAutoTitle(ctx, a.Description+"\n"+a.Goal)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	scope, scopeErr := parseTaskScope(s.inheritedScope(a.ParentRef, sourceIDs))
	if scopeErr == nil {
		scopeErr = s.requireTaskScope(scope)
	}
	if scopeErr != nil {
		return spawnScopeError(scopeErr), nil
	}
	t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
		ScopePolicy:     scope.raw,
		Name:            name,
		SourceTaskIDs:   sourceIDs,
		LLMProfileIDs:   llmIDs,
		NoResultSeconds: a.NoResultSeconds, NoResultMinFindings: a.NoResultMinFindings, NoResultMinSeverity: a.NoResultMinSeverity,
		TimeoutSeconds:       a.TimeoutSeconds,
		PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
	})
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	s.setSpawnParent(t, a.ParentRef)
	// After the task exists, the flow is the same as when HTTP creates a task
	// (createTask in server.go). It uses the same launchTask: seed, visible goal
	// breakdown in the background (round 0, LLM steps, each goal) and engine.Run.
	// seed_first_intent is false by default (plan, then execute). A simple task
	// can set it to send one work directly, for a test.
	s.launchTask(ctx, t, a.Description+" "+a.Goal, a.SeedFirstIntent)
	return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
}

// spawnScopeError is the tool result when the new task has no valid scope.
func spawnScopeError(err error) actool.Result {
	return actool.Errorf(err.Error() + ". Ask the operator to create the task with a scope, or use parent_ref or source_task_ids to use the scope of a different task")
}

// spawnSourceIDs checks the linked read-only source tasks of spawn_task: the
// count limit, and that each id is valid, unique and exists. The rules are the
// same as when HTTP creates a task. On a failure it returns a message.
func (s *Server) spawnSourceIDs(raw []string) (ids []int64, msg string) {
	if len(raw) > db.MaxTaskSourceCount {
		return nil, fmt.Sprintf("at most %d linked tasks can be selected", db.MaxTaskSourceCount)
	}
	ids = make([]int64, 0, len(raw))
	seen := map[int64]bool{}
	for _, r := range raw {
		id, err := strconv.ParseInt(strings.TrimSpace(r), 10, 64)
		if err != nil || id <= 0 || seen[id] {
			return nil, "linked task id is invalid or duplicated"
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			return nil, fmt.Sprintf("linked task #%d not found", id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, ""
}

// spawnProfilePin returns the LLM profile of the new task. An explicit id comes
// first, then the profile of the parent task. nil means the active profile. On
// a failure it returns a message.
func (s *Server) spawnProfilePin(a *spawnTaskArgs) (pin *int64, msg string) {
	if id := parseProfileID(a.LLMProfileID); id > 0 {
		if _, ok := s.loadProfileConfig(id); !ok {
			return nil, fmt.Sprintf("LLM profile #%d not found or has no API key set", id)
		}
		return &id, ""
	}
	if a.ParentRef != "" {
		if pt, ok := s.m.Task(a.ParentRef); ok {
			return pt.LLMProfileID, ""
		}
	}
	return nil, ""
}

// spawnAutoTitle makes a task title with the LLM when the auto-title setting is
// on. It returns "" when the setting is off or the title fails. It returns an
// error only when ctx stops.
func (s *Server) spawnAutoTitle(ctx context.Context, text string) (string, error) {
	if !s.m.pg.GetBool(db.SettingTaskAutoTitle, false) {
		return "", nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	name := s.generateSpawnTitle(ctx, text)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return name, nil
}

// generateSpawnTitle asks the title profile for a task title. It logs a failure
// and then returns "".
func (s *Server) generateSpawnTitle(ctx context.Context, text string) string {
	titleID, err := s.taskTitleProfile()
	if err != nil {
		log.Printf("[auto-title] active profile lookup failed: %v", err)
		return ""
	}
	if titleID == 0 {
		log.Printf("[auto-title] no active profile")
		return ""
	}
	prov, _, ok := s.providerForProfile(titleID)
	if !ok {
		log.Printf("[auto-title] task provider unavailable for profile %d", titleID)
		return ""
	}
	titleCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	generated, err := agent.GenerateAutoTitle(titleCtx, prov, text)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[auto-title] task title generation failed: %v", err)
		}
		return ""
	}
	return generated
}

// setSpawnParent links the new task t to its parent task. It logs a failure.
func (s *Server) setSpawnParent(t *Task, parentRef string) {
	if parentRef == "" {
		return
	}
	t.ParentRef = parentRef
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		log.Printf("[spawn] task id %q is not a number: %v", t.ID, err)
		return
	}
	if err := s.m.PG().SetParentRef(id, parentRef); err != nil {
		log.Printf("[spawn] set the parent of task %s: %v", t.ID, err)
	}
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "Pause the given task (stops its planner/worker loops).",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			if err := decodeToolArgs(in, &a); err != nil {
				return mcpInvalidArgs(err), nil
			}
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task not found: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(context.WithoutCancel(ctx), t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolResumeTask() actool.CoreTool {
	return wrTool("resume_task",
		"Resume a paused task, or reopen in place a finished task (done/failed/timeout) that still has unmet goals or open intents to execute, and continue running it (keeps the existing exploration graph, findings and frontier; no duplicate task is created). When the user asks to continue/reopen an existing task, prefer this tool (or set_task_goals / add_task_intent); do not start a duplicate task with spawn_task.",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			if err := decodeToolArgs(in, &a); err != nil {
				return mcpInvalidArgs(err), nil
			}
			rawID := strings.TrimSpace(a.TaskID)
			if info := agent.RunInfoFrom(ctx); info.TaskID > 0 {
				curID := strconv.FormatInt(info.TaskID, 10)
				if rawID == "" {
					rawID = curID
				} else if canon, ok := canonicalTaskID(rawID); !ok || canon != curID {
					return actool.Errorf(fmt.Sprintf("currently in the context of task #%s; only the current task can be resumed", curID)), nil
				}
			}
			if rawID == "" {
				return actool.Errorf("task_id is required"), nil
			}
			t, ok := s.lookupTask(rawID)
			if !ok {
				return actool.Errorf("task not found: " + rawID), nil
			}
			res, err := s.resumeOrReopenTask(ctx, t, agent.AbortPausedByOrchestrator)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"task_id": t.ID, "status": res.Status, "queued": res.Queued})
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "Read the exploration graph overview of the given task (same as graph_overview: asset counts/frontier/findings/coverage, etc.); specify the task with task_id.",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "Read the confirmed findings of the given task (including flag/PoC; each one carries id/task_id/intent_id/vulnclass/severity/summary/status); specify the task with task_id.",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "Inject strategic hints into the given task (that task's planner reads them when it generates intents in the next round).\n"+
		"★Prefer batching: put multiple hints into the hints array and submit them at once (returns an ids array with the same length and order as hints; failed items have id=0); for a single hint omit hints and give the top-level text directly.",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolSetTaskGoals() actool.CoreTool {
	return wrTool("set_task_goals",
		"Add exploration goals to the given task: writes them into the task graph and automatically brings a finished/paused task back to the running state to continue planning and execution (keeps the existing graph and findings; no new task is needed).\n"+
			"★Prefer batching: put several goals into the goals array and submit them in one call (the returned ids has the same length and order; failed items have id=0; see errors for details); for a single goal omit goals and give the top-level text directly.",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SetGoalsTool)
		})
}

func (s *Server) toolAddTaskIntent() actool.CoreTool {
	return wrTool("add_task_intent",
		"Issue exploration intents directly to the given task: writes them into the frontier and automatically brings a finished/paused task back to the running state so workers claim and execute them (keeps the existing graph and findings; no new task is needed).\n"+
			"★Prefer batching: put several directions into the intents array and submit them in one call (the returned ids has the same length and order; failed items have id=0; see errors for details); for a single intent omit intents and give the top-level summary directly.",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddIntentTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"View the execution trace of one work (intent) in the given task: get_task_worker_trace(task_id, intent_id) shows the step summaries; then pass step_ids=[...] to fetch the full content of those steps (at most 5 per call; if more are passed only the first 5 are returned).",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "List which works (intents) have run in the given task + their step counts, to find out which works are worth looking through (then use get_task_worker_trace).",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "Search the execution traces of all works in the given task by keyword (returns the matching step summaries + intent_id).",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"Read the full content of one exploration graph node in the given task (finding/fact/intent/goal: summary + details/evidence/PoC). id is the exploration node id (e.g. the one returned by report_finding, or an id from list_task_findings). Use it to fetch a finding's full evidence before writing its report.",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes the detailed Markdown report of a finding, and
// replaces an old one. finding_id is the id that report_finding returned
// ("finding recorded: <id>", the id of the finding node). The write
// (SetFindingReportByNodeID) uses node_id as key and no task. So this host tool
// needs no task_id and no exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"Write/update the [detailed report] of a recorded finding (full Markdown text; overwrites the old content entirely). For finding_id pass the id returned by report_finding (the number in \"finding recorded: <id>\"). The report should include: finding overview, impact and risk, reproduction steps, evidence/PoC, remediation advice.",
		s.runUpdateFindingReport)
}

func (s *Server) runUpdateFindingReport(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		EvidenceVersion *int64          `json:"evidence_version"`
		FindingID       json.RawMessage `json:"finding_id"`
		Report          string          `json:"report"`
	}
	if err := decodeToolArgs(in, &a); err != nil {
		return mcpInvalidArgs(err), nil
	}
	nodeID := parseProfileID(a.FindingID) // The same parse of "a number or a numeric string".
	if nodeID <= 0 {
		return actool.Errorf("invalid finding_id"), nil
	}
	fid, err := s.m.pg.FindingIDByNodeID(nodeID)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if fid > 0 {
		if prepErr := s.prepareFindingReport(ctx, fid, a.Report); prepErr != nil {
			return actool.Errorf(prepErr.Error()), nil
		}
	}
	n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if n == 0 {
		return actool.Errorf(fmt.Sprintf("no finding record found for finding_id=%d (record it with report_finding first)", nodeID)), nil
	}
	return actool.Text(fmt.Sprintf("finding %d report updated (%d chars)", nodeID, len(a.Report))), nil
}

// prepareFindingReport checks the case review scope of the finding fid, keeps
// the screenshots of the report and links the report conversation.
func (s *Server) prepareFindingReport(ctx context.Context, fid int64, report string) error {
	if err := s.checkCaseReviewScope(ctx, "update_finding_report", findingCaseRequest{FindingID: json.RawMessage(i64s(fid))}); err != nil {
		return err
	}
	if f, err := s.m.pg.GetFinding(fid); err == nil && f != nil && f.TaskID != nil {
		if archiveErr := s.archiveFindingScreenshots(*f.TaskID, report); archiveErr != nil {
			return fmt.Errorf("failed to archive the report screenshots: %w", archiveErr)
		}
	}
	if conversationID := intercept.ConvIDFromContext(ctx); conversationID > 0 {
		if err := s.m.pg.SetFindingReportConversationID(fid, conversationID); err != nil {
			return fmt.Errorf("failed to link the report conversation: %w", err)
		}
	}
	return nil
}

// deriveTaskStatus gives the same status as listTasks, for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// defaultOrchestrationToolBindings returns the default agents of a cross-task
// tool. seedOrchestrationTools seeds the tools into the tools table, so each
// agent can have a binding. The seed writes a row only the first time, as the
// traffic seeds do.
func defaultOrchestrationToolBindings(name string) json.RawMessage {
	switch {
	case name == "resume_task":
		return json.RawMessage(`["auto","mainagent"]`)
	case name == "bind_finding_traffic" || strings.Contains(name, "finding_case") || name == "search_finding_duplicates" || name == "get_finding_record" || name == "merge_finding_records":
		return json.RawMessage(`["reporter"]`)
	default:
		return json.RawMessage(`["auto"]`)
	}
}

func (s *Server) seedOrchestrationTools(ctx context.Context) {
	// The task tools and the platform tools have a default binding to the
	// built-in Auto agent, which operates the platform. SeedTool writes a row only
	// the first time. seedAutoDefaultBindings adds the binding to rows in old DBs.
	autoAgents := json.RawMessage(`["auto"]`)
	for _, t := range s.orchestrationTools() {
		s.seedHostTool(t, defaultOrchestrationToolBindings(t.Name()))
	}
	for _, t := range s.platformTools() {
		s.seedHostTool(t, autoAgents)
	}
	s.refreshBuiltinToolSchemas()
	s.refreshScopeGuardToolText() // Scope tools: write the guard text into rows that exist (one time).
	s.seedAutoDefaultBindings()
	s.seedTaskReopenBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind() // Remove list_facts, list_companies and list_worker_traces from the worker defaults (one time).
	s.seedWorkerReadbackRebind()  // Bind search_all_worker_traces, get_worker_trace and node_detail to worker again (one time).
	s.seedAutoReportFindingBinding()
	s.unbindGoalMetDefault()
	s.reseedGoalsPrompt()
	s.reseedAutoPrompt()
	s.reseedMainAgentPrompt()
	s.reseedPlannerPrompt()
	s.reseedWorkerPrompt()
	s.seedReporterAgent()             // Seed the "Report Writer" agent, its tool bindings and its finding trigger (one time).
	s.upgradeReporterTriggerMessage() // Old DBs: tell the reporter to send evidence_version back.
	s.migrateReporterWorkflow(ctx)    // Old DBs: fix the bindings of the legacy reproduce tool and prompt.
	if s.m.pg.GetBool(settingBrowserScreenshot, defaultBrowserScreenshot) {
		// Apply the opt-in again after the start seeds. Then a database that
		// exists gets the reporter visibility and the fixed Playwright launch
		// arguments.
		if err := s.setReporterBrowserScreenshotVisibility(true); err != nil {
			log.Printf("[reporter] failed to sync the screenshot MCP launch configuration: %v", err)
		}
	}
	s.seedFindingTrafficTools(ctx) // Add the optional evidence parameter and the read-only evidence tools. Keep the user configuration.
	s.seedFindingWorkflowTools(ctx)
	s.seedFindingCaseTools(ctx)
	// The default tool bindings of pentest need no change. A new database gets
	// list_assets, insert_assets, report_finding, list_findings and
	// list_companies with pentest from BuiltinToolSeeds.
}

// seedHostTool seeds the tool row of t with the default agents. It logs a
// failure.
func (s *Server) seedHostTool(t actool.CoreTool, agents json.RawMessage) {
	schema, err := json.Marshal(t.InputSchema())
	if err != nil {
		log.Printf("[tools] encode the %s schema: %v", t.Name(), err)
		return
	}
	if seedErr := s.m.PG().SeedTool(t.Name(), t.Description(), schema, agents); seedErr != nil {
		log.Printf("[tools] seed %s: %v", t.Name(), seedErr)
	}
}

// settingFlagSet tells if the one-time setting flag is "true". It logs a read
// failure.
func (s *Server) settingFlagSet(flag string) bool {
	v, _, err := s.m.pg.GetSetting(flag)
	if err != nil {
		log.Printf("[settings] read flag %s: %v", flag, err)
	}
	return v == "true"
}

// markSettingFlag sets the one-time setting flag to "true". It logs a failure.
func (s *Server) markSettingFlag(flag string) {
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[settings] set flag %s: %v", flag, err)
	}
}

// migrateReporterWorkflow fixes databases from the short-lived reporter with
// structured steps to reproduce a finding. That workflow used
// update_finding_reproduction, which is no longer a tool at run time. With the
// old prompt and trigger, a new finding fails after the agent collected all
// the evidence. It keeps a reporter prompt of the user, unless the prompt has
// the removed tool contract.
func (s *Server) migrateReporterWorkflow(ctx context.Context) {
	const flag = "reporter_workflow_markdown_v2"
	if s.settingFlagSet(flag) {
		return
	}
	defer s.markSettingFlag(flag)

	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		log.Printf("[reporter] read the reporter agent: %v", err)
		return
	}
	if reporter == nil {
		return
	}
	s.migrateReporterPrompt(reporter.ID)

	// Add only the bindings that the report workflow needs. Do not change other
	// configuration of the administrator.
	if bindErr := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_finding_traffic", "bind_finding_traffic",
		"get_task_node_detail", "list_task_findings", "get_task_worker_trace",
		"list_task_worker_traces", "search_task_worker_traces", "get_task_graph",
	}); bindErr != nil {
		log.Printf("[reporter] failed to bind the report workflow tools: %v", bindErr)
	}
	// The old row stays in the tool catalog for the audit history. The agents
	// must not see it or call it at run time.
	if _, execErr := s.m.pg.ExecContext(ctx, `UPDATE tools SET enabled=false, updated_at=now() WHERE key='update_finding_reproduction' AND system`); execErr != nil {
		log.Printf("[reporter] failed to disable the legacy reproduction tool: %v", execErr)
	}
	s.migrateReporterTriggers()
}

// migrateReporterPrompt sets the reporter prompt to the default when it has the
// contract of the legacy reproduce tool.
func (s *Server) migrateReporterPrompt(agentID int64) {
	current, err := s.m.pg.CurrentPrompt(agentID)
	if err != nil {
		log.Printf("[reporter] read the current prompt: %v", err)
		return
	}
	if !strings.Contains(current, "update_finding_reproduction") && !strings.Contains(current, "漏洞步骤编写 agent") {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(agentID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] failed to migrate the legacy prompt: %v", err)
		return
	}
	log.Printf("[reporter] migrated the legacy reproduction-steps prompt to the Markdown report workflow")
}

// migrateReporterTriggers changes each reporter trigger that refers to
// update_finding_reproduction to the report workflow message.
func (s *Server) migrateReporterTriggers() {
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] failed to read the triggers: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || !strings.Contains(t.ToolCallMessage, "update_finding_reproduction") {
			continue
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] failed to migrate the legacy trigger: %v", err)
			continue
		}
		log.Printf("[reporter] migrated the legacy reproduction trigger to the report-saving workflow")
	}
}

// refreshBuiltinToolSchemas writes the code schema and description of the
// cross-task and platform tools into the rows that exist, one time for each
// version flag. SeedTool writes a row only the first time. If not, a new
// parameter (for example the llm_profile of spawn_task) never gets to an old
// DB. It keeps the agent binding and the enabled flag of each tool. Change the
// flag each time the code changes the schema or description of these tools.
func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v9_task_reopen_tools"
	if s.settingFlagSet(flag) {
		return
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		s.refreshToolDefaults(t.Name(), t.Description(), t.InputSchema(), "schema")
	}
	// Also set some built-in agent tools to the code defaults:
	//   - goal_met: in old DBs, the description had the wrong text "end this
	//     planning round". The planner then used it to end an empty round, and
	//     marked the full task as complete just after the start.
	//   - insert_assets: it got the related parameter. That parameter tells if an
	//     asset is related to the task, and if it counts for coverage. SeedTool
	//     writes a row only the first time, so old DBs do not get it.
	//   - list_facts: it now has pages, with the new limit, before and q
	//     parameters. With the empty schema of old DBs, the tool page shows "(no
	//     parameters)", and the model does not get the parameter text.
	refreshBuiltin := map[string]bool{"goal_met": true, "insert_assets": true, "list_facts": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		s.refreshToolDefaults(sd.Key, sd.Desc, sd.Schema, "desc")
	}
	s.markSettingFlag(flag)
	log.Printf("[tools] refreshed orchestration/platform tool schemas to the code defaults (one-shot)")
}

// refreshToolDefaults writes the code description and schema of one tool into
// its row. what names the change in the log. It logs a failure.
func (s *Server) refreshToolDefaults(name, desc string, schema any, what string) {
	raw, err := json.Marshal(schema)
	if err != nil {
		log.Printf("[tools] encode the %s schema: %v", name, err)
		return
	}
	if refreshErr := s.m.pg.RefreshToolDefaults(name, desc, raw); refreshErr != nil {
		log.Printf("[tools] refresh %s %s failed: %v", name, what, refreshErr)
	}
}

// unbindGoalMetDefault removes the default "planner" binding of goal_met one
// time (a settings flag controls it). Then old DBs agree with the new default,
// which binds no agent. goal_met skips prove_goal for each goal and declares
// the full task done. That has a high risk, and the path from prove_goal
// to auto-complete does the same work. So it has no binding by default. A user
// can bind it again to an agent in the UI. A binding of the user to a different
// agent stays: it removes only planner.
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if s.settingFlagSet(flag) {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] failed to unbind goal_met from planner: %v", err)
		return
	}
	s.markSettingFlag(flag)
}

// reseedPromptOnce sets the prompt of the agent key to the CURRENT CODE DEFAULT,
// one time (the settings flag controls it). SeedPromptIfEmpty writes only the
// first version, so old DBs do not get a new default. The version store ADDS
// A NEW VERSION and changes to it (ResetPromptToDefault). The old version stays
// in the history, so a user who changed it can get it back. On a new DB,
// seedPrompts already wrote the latest default, so this adds no copy. done
// tells in the log what the new default adds. The function tries only one
// time, also after a failure.
func (s *Server) reseedPromptOnce(flag, key, done string) {
	if s.settingFlagSet(flag) {
		return
	}
	defer s.markSettingFlag(flag)
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil {
		log.Printf("[prompts] read the %s agent: %v", key, err)
		return
	}
	if a == nil {
		return // A new DB has no agent row yet. seedPrompts then writes the latest default directly.
	}
	tmpl := agent.BuiltinPromptSeeds()[key]
	if tmpl == "" {
		return
	}
	if cur, curErr := s.m.pg.CurrentPrompt(a.ID); curErr == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to refresh the %s prompt to the new default: %v", key, err)
		return
	}
	log.Printf("[prompts] appended a new default version of the %s prompt (%s, one-shot)", key, done)
}

// reseedGoalsPrompt sets the goals prompt to the code default. The default got
// the step "first extract the operation constraints (set_constraints), then
// break down the goals".
func (s *Server) reseedGoalsPrompt() {
	s.reseedPromptOnce("goals_prompt_constraint_step_v1", "goals", "adds the extract-operation-constraints step")
}

// reseedMainAgentPrompt sets the mainagent prompt to the code default. The
// default got a new instruction. When all goals are met and the agent sends an
// intent with add_intent, it asks the human if that is a formal goal.
func (s *Server) reseedMainAgentPrompt() {
	s.reseedPromptOnce("mainagent_prompt_task_reopen_v2", "mainagent", "adds asking back whether to create a goal after goals are met")
}

// reseedAutoPrompt sets the auto prompt to the code default. The default got
// resume_task, set_task_goals and add_task_intent, and the rule "continue in
// place, do not make a new task".
func (s *Server) reseedAutoPrompt() {
	s.reseedPromptOnce("auto_prompt_task_reopen_v1", "auto", "adds resume_task/set_task_goals/add_task_intent")
}

// reseedPlannerPrompt sets the planner prompt to the code default. The default
// is shorter and has a new structure. "Restraint" now means only "remove
// copies". It added "depth before coverage" and "hard floor: when goals are not
// met and no intent runs, an output is necessary". The check again of a
// negative result got a limit. Change the flag (now v2) each time the default
// changes much, so that old DBs get the new default.
func (s *Server) reseedPlannerPrompt() {
	s.reseedPromptOnce("planner_prompt_compact_realistic_v2", "planner", "condensed restructure + restraint downgraded to dedup + depth first + bounded negative re-check")
}

// reseedWorkerPrompt sets the worker prompt to the code default. In the
// record_fact part, the default removed a sentence about negative results. That
// sentence told the agent to record what it saw and what that can show. It
// also made the observed or inferred value not depend on "the intent used all
// its means". The Planner often understood these incorrectly. A split of the facts array into
// items is now only for items that are fully independent. The flag is v4, so
// that old DBs get the new default.
func (s *Server) reseedWorkerPrompt() {
	s.reseedPromptOnce("worker_prompt_compact_v4", "worker", "context-lookup section narrowed to list_assets/list_findings, dropping list_facts/node_detail/asset_neighbors")
}

// reporterToolCallMessage must always tell the reporter to read
// get_finding_traffic one time before it writes the report. That tool only
// reads, and it does not depend on the capture switch. The reporter can read
// evidence that a user bound manually, also when automatic binding is off.
// Assume that this text said "read only when automatic binding is on". Then,
// with the default configuration (off), the reporter does not send
// evidence_version back. SetFindingReportVersionByNodeID then writes -1, as the
// legacy code did. The finding detail and the Markdown export then always show
// that the traffic evidence changed and that the report needs an update. The
// UI has no control to clear it.
const reporterToolCallMessage = "A finding has just been recorded by report_finding above. Read finding_id (the standalone finding record ID) and finding_node_id (the exploration node ID) from the returned JSON, " +
	"then first use get_finding_traffic(finding_id) to read the current evidence list and its version (an empty list is normal; write the report as usual); " +
	"if the run guidance enables automatic binding, verify and link this finding's traffic before reading. Use finding_node_id for the node details. " +
	"Finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=<the version you actually read>) to save; " +
	"evidence_version must be passed, otherwise the report will be permanently marked as needing an update. Do not mix up the two IDs."

// reporterToolCallMessageV1 is the legacy trigger message (0.3.8 and earlier).
// The change writes only the records that are still the same as it. It does
// not change a record that the user edited. NOTE: the code compares this
// literal byte for byte with the saved rows. So it must stay in its original
// Chinese.
const reporterToolCallMessageV1 = "上面刚有一个漏洞被 report_finding 登记。请从触发上下文里取出 finding_id" +
	"（工具返回 \"finding recorded: <id>\" 里的数字）与任务 id，按你的职责撰写该漏洞的详细报告，" +
	"最后调用 update_finding_report(finding_id, report) 保存。"

// upgradeReporterTriggerMessage changes the reporter trigger messages in old
// DBs that still have the default text to the new text. reporter_agent_seed_v1
// controls seedReporterAgent, and it writes the trigger only when it makes the
// agent. So DBs from an older version never get the new text. The tool schema
// got evidence_version from seedFindingTrafficTools, but no text told the
// reporter to use it. It runs one time and changes only text that the user did
// not edit.
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if s.settingFlagSet(flag) {
		return
	}
	defer s.markSettingFlag(flag) // Try only one time.
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] failed to read triggers: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue // The user edited it, or it is not the finding trigger. Do not change it.
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] failed to upgrade the trigger message: %v", err)
			return
		}
		log.Printf("[reporter] trigger message upgraded to read and pass back evidence_version")
	}
}

// The name and description of the "Report Writer" agent that seedReporterAgent
// makes.
const (
	reporterAgentName        = "Report Writer"
	reporterAgentDescription = "Writes detailed finding reports: triggered automatically when a finding is recorded; looks up the evidence and the execution trace, then writes a Markdown report and saves it back."
)

// seedReporterAgent seeds a "Report Writer" custom agent (builtin=false, the
// UI can edit or delete it). It binds update_finding_report and the task query
// tools. Its trigger starts each time an agent calls report_finding, so each
// recorded finding wakes it to write a detailed report. It runs one time (a
// settings flag controls it). It does not make the agent again after the user
// deletes it. Before this function runs, SeedTool already wrote the
// cross-task tools into the DB, so the bindings can find them.
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if s.settingFlagSet(flag) {
		return
	}
	defer s.markSettingFlag(flag) // Try only one time, also after a failure.

	exist, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		log.Printf("[reporter] read the reporter agent: %v", err)
	}
	if exist != nil {
		return // The user made an agent with this key. Do not replace it.
	}
	a, err := s.m.pg.CreateAgent("reporter", reporterAgentName, reporterAgentDescription)
	if err != nil {
		log.Printf("[reporter] failed to create the agent: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] failed to seed the prompt: %v", err)
	}
	// Trigger run policy: parallel and none. One report for each finding; the
	// agent writes reports for more findings at the same time. merge must be
	// none. With the default (all), the agent merges many findings into one run.
	// maxParallel=5: at most 5 report sessions at a time, to limit the LLM calls.
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] failed to set the trigger run policy: %v", err)
	}
	// Bind the tools that it needs: write the report, and read the evidence, the
	// trace of the run and the status.
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] failed to bind tools: %v", err)
	}
	// Trigger: it starts each time an agent calls report_finding. The tool
	// returns "finding recorded: <id>" with the finding_id, and the trigger
	// message also has the task id.
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] failed to create the trigger: %v", err)
	}
	log.Printf("[reporter] pre-seeded the \"Report Writer\" agent + finding trigger")
}

// seedAutoReportFindingBinding adds "auto" to the binding of report_finding one
// time. Then agents in a conversation can call it with no intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if s.settingFlagSet(flag) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] failed to bind report_finding by default: %v", err)
		return
	}
	s.markSettingFlag(flag)
}

// seedPlannerDefaultBindings adds "planner" to the binding of report_finding
// one time (a settings flag controls it). In old DBs, the report_finding row
// has only worker. With this change, the planner can also record findings. New
// DBs get it from PlannerTools(). This only fills old rows, and it does not
// override a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if s.settingFlagSet(flag) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] failed to bind report_finding by default: %v", err)
		return
	}
	s.markSettingFlag(flag)
}

// seedPlannerListAssetsBinding adds "planner" to the binding of list_assets one
// time (a settings flag controls it). In old DBs, the list_assets row has only
// auto and pentest. With this change, the planner can also query the asset
// store with the DSL. New DBs get it from PlannerTools(). This only fills old
// rows, and it does not override a user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if s.settingFlagSet(flag) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] failed to bind list_assets by default: %v", err)
		return
	}
	s.markSettingFlag(flag)
}

// seedCompanyScopeRebind changes the default binding of add_company_scope one
// time in old DBs (a settings flag controls it). The tool moves from worker to
// planner. The asset scope of a company is a task for the planner, main or auto
// agents. It is not a task for a worker during an exploration. New DBs get planner
// from PlannerTools() and do not get worker from WorkerTools(). This only
// changes old rows. The flag makes sure that it runs one time, so it does not
// override a user who binds worker again.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // The default binding changed from worker to planner.
	if s.settingFlagSet(flag) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] failed to bind add_company_scope by default: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] failed to unbind add_company_scope: %v", err)
		return
	}
	s.markSettingFlag(flag)
}

// seedWorkerReadToolsUnbind removes the read-context tools from the default
// binding of worker one time in old DBs (a settings flag controls it). A
// worker runs one intent and writes back. To read facts and companies, and to
// list the traces of all workers, is a task for the planner or main agent. New
// DBs do not get these tools from WorkerTools(). This only changes old rows,
// and it does not override a user who binds worker again on purpose. Each
// RemoveAgentFromTool changes one tool and only one member, so the planner and
// mainagent bindings of the same tool stay.
//
// NOTE: this list does not have search_all_worker_traces, get_worker_trace and
// node_detail on purpose. The worker uses them to look back at other works and
// to see the details of a node (see WorkerTools). They were in this list when
// the worker did not have them. seedWorkerReadbackRebind fixes DBs where an
// old run removed them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if s.settingFlagSet(flag) {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] failed to unbind %s from worker: %v", k, err)
			return // The flag stays off after an error, so the next start tries again.
		}
	}
	s.markSettingFlag(flag)
}

// seedWorkerReadbackRebind binds the look-back and detail tools to worker again,
// one time (a settings flag controls it). An earlier seedWorkerReadToolsUnbind
// removed search_all_worker_traces, get_worker_trace and node_detail from
// worker in error, after WorkerTools() got them. So each DB that ran that
// change lost them. New DBs have them from WorkerTools(), so this does no harm
// there. The flag makes sure that it runs one time, so it does not override a
// user who removes them on purpose later.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2 adds node_detail.
	if s.settingFlagSet(flag) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] failed to re-bind the look-back/detail tools: %v", err)
		return // The flag stays off after an error, so the next start tries again.
	}
	s.markSettingFlag(flag)
}

// seedAutoDefaultBindings adds "auto" to the binding of the task tools and the
// platform tools, one time (a settings flag controls it). In old DBs, the
// server seeded these rows before Auto existed. With this change, Auto gets its
// default tools there too. It does not add them again after a user unbind.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3 replaces the old asset tool names and adds insert_assets and add_company_scope.
	if s.settingFlagSet(flag) {
		return
	}
	platform := platformToolKeys()
	keys := make([]string, 0, len(platform)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platform...)
	// Asset tools: when Auto operates the platform, it often must see or record
	// assets and manage the company scope.
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] default binding failed: %v", err)
		return
	}
	s.markSettingFlag(flag)
}

// seedTaskReopenBindings adds the cross-task tools that reopen and steer a
// task to old DBs, one time (a settings flag controls it). It does not add
// other tools again that a user removed on purpose.
func (s *Server) seedTaskReopenBindings() {
	const flag = "task_reopen_bindings_v1"
	if s.settingFlagSet(flag) {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"resume_task", "set_task_goals", "add_task_intent"}); err != nil {
		log.Printf("[auto] default binding of the task reopen/steering tools failed: %v", err)
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("mainagent", []string{"resume_task"}); err != nil {
		log.Printf("[mainagent] default binding of resume_task failed: %v", err)
		return
	}
	s.markSettingFlag(flag)
}
