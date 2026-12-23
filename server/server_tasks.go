package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; the task code below can change it
	out["llm_configured"] = s.engine.Ready() // true when the server has an LLM provider
	if tr := s.m.Traffic(); tr != nil {
		c, err := tr.Count(r.Context())
		if err != nil {
			log.Printf("[stats] count traffic: %v", err)
		}
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// Find the task. An explicit ?task=<id> selects that task, so a detail view
	// does not follow a change of the global active task. Empty means active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task: only the global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)
	s.addTaskStats(out, t)
	writeJSON(w, 200, out)
}

// addTaskStats adds the exploration stats, the run state, and the heartbeat of
// task t to out. The run state is not the same as "LLM configured".
func (s *Server) addTaskStats(out map[string]any, t *Task) {
	st, err := t.Store.Stats()
	if err != nil {
		log.Printf("[stats] task %s: read exploration stats: %v", strconv.Quote(t.ID), err)
	}
	out["exploration"] = st

	inFlight, goalsTotal, goalsMet := taskWorkCounts(t)
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live engine that waits for events and has no work is idle and healthy.
	// Only a saved running intent without an LLM call can stall.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode uses the values of the spec enum (see the switch).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   goalsTotal,
		"goals_met":     goalsMet,
	}
}

// taskWorkCounts gives the number of running intents, all goals, and met
// goals of task t. A failed read goes to the log and counts as 0.
func taskWorkCounts(t *Task) (inFlight, goalsTotal, goalsMet int) {
	intents, err := t.Store.ListByKind(db.KindIntent, 100000)
	if err != nil {
		log.Printf("[stats] task %s: list intents: %v", strconv.Quote(t.ID), err)
	}
	for _, in := range intents {
		if in.State == "running" {
			inFlight++
		}
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		log.Printf("[stats] task %s: list goals: %v", strconv.Quote(t.ID), err)
	}
	for _, g := range goals {
		if g.State == "met" {
			goalsMet++
		}
	}
	return inFlight, len(goals), goalsMet
}

func (s *Server) listTasks(w http.ResponseWriter, _ *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	metrics, err := s.m.PG().TaskListMetricsAll()
	if err != nil {
		log.Printf("[tasks] read task metrics: %v", err)
	}
	distinct, err := s.m.pg.DistinctFindingStatsByTask()
	if err != nil {
		log.Printf("[tasks] read distinct finding stats: %v", err)
	}
	archiveBlockers := s.taskArchiveBlockers()
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		dto.WorkerActualCount, dto.WorkerTargetCount = s.engine.WorkerCounts(t)
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		metric := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		// Show the live heartbeat in memory (it is newer). Else show the saved
		// maximum activity time, which stays after a restart.
		dto.LastActivity = metric.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = metric.Goals.Total
		dto.GoalsMet = metric.Goals.Met
		dto.InFlight = metric.RunningIntents
		dto.DistinctFindings = distinct[t.ID]
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

// taskArchiveBlockers gives the archive blockers of all tasks. A failed read
// goes to the log and gives what the read returned.
func (s *Server) taskArchiveBlockers() map[int64]int64 {
	blockers, err := s.m.PG().TaskArchiveBlockers()
	if err != nil {
		log.Printf("[tasks] read task archive blockers: %v", err)
	}
	return blockers
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	return s.resolvedTaskStatusFromSnapshot(t, lifecycle)
}

func (s *Server) resolvedTaskStatusFromSnapshot(t *Task, lifecycle taskLifecycleState) string {
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// The LLM state is a run dependency, not a lifecycle state. An exhausted
		// task stays "running", so the user can edit or reset its chain
		// directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#SetActiveTaskRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// Resume the engine of the opened task. A second call has no effect when
	// the engine already runs. A queued task only becomes active, so a person
	// can see it. Its engine does not start: the concurrency cap stays, and
	// reconcile fills the slot.
	if t, ok := s.m.Task(req.ID); ok && !t.lifecycleSnapshot().Queued {
		s.engine.Run(s.runParentContext(r.Context()), t)
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// control pauses or resumes the autonomous run of a task (planner and
// workers).
func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#TaskControlRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	result, err := s.applyTaskControl(context.WithoutCancel(r.Context()), t, req.Action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// resumeTask resumes a paused task. It opens a terminal task (done, failed,
// timeout) again in place when the task still has open goals or intents.
func (s *Server) resumeTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.lookupTask(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	result, err := s.resumeOrReopenTask(context.WithoutCancel(r.Context()), t, agent.AbortPausedByUser)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// controlIntent pauses, resumes, or cancels one local worker intent. The
// function always stops a running worker before it changes or cleans the
// state. So tool output that arrives after the user action cannot make
// deleted blackboard records again.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot control the intent")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"` // necessary for cancel (delete): the reason of the delete
		Mode   string `json:"mode"`   // only for cancel: soft (default, soft delete) | hard (real delete, also of the children that only this intent owns)
	}
	if err = decodeBody(w, r, defaultAPIMaxBodyBytes, "#ControlIntentRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}

	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// restoreRerunIntent sets an intent back to its state before a rerun.
func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	if before.State == "blocked" && before.BlockedReason != "" {
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	return t.Store.SetIntentState(before.ID, before.State)
}

// rerunIntent runs again one intent that did not succeed (blocked, exhausted,
// or stopped). The intent goes back to open, and a worker claims it and runs
// it from the start. The graph keeps the facts, findings, and assets that the
// intent already wrote. If the task is terminal or paused, it revives. The UI
// uses this for "click to keep a failed work item running": a one-click retry
// after a network or LLM fault blocked the intent.
func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad intent id")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot rerun intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	before, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !reopened {
		writeErr(w, 409, "intent is not in a rerunnable state (only blocked/exhausted/stopped can be rerun)")
		return
	}
	queued, err := s.admitTask(context.WithoutCancel(r.Context()), t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %w", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s intent #%d reopened (rerun)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

// rerunBlocked runs all blocked intents of this task again, as a batch. It is
// for a one-click retry of all after one network or LLM fault blocked some
// intents. The intents go back to open, and the task revives. The answer
// gives the number of opened intents.
func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot rerun intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" {
			snapshot := *intent
			before = append(before, &snapshot)
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(context.WithoutCancel(r.Context()), t, "resume")
		if err != nil {
			writeErr(w, 500, restoreBlockedIntents(t, before, err).Error())
			return
		}
		log.Printf("[task] #%s batch-reopened %d blocked intents", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}

// restoreBlockedIntents sets the intents in before back to their state after
// the admit step failed with err. It gives err with the restore failures.
func restoreBlockedIntents(t *Task, before []*db.Node, err error) error {
	rollbackErrors := make([]string, 0)
	for _, intent := range before {
		if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
			rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
		}
	}
	if len(rollbackErrors) > 0 {
		return fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
	}
	return err
}

type createTaskReq struct {
	Schedule             *scheduleRequest `json:"schedule,omitempty"`
	Name                 string           `json:"name,omitempty"` // optional task name; omitted or empty = no name
	CategoryID           *int64           `json:"category_id,omitempty"`
	Description          string           `json:"description"`
	Goal                 string           `json:"goal"`
	LLMProfileID         *int64           `json:"llm_profile_id,omitempty"`  // LLM profile of this task; omitted or null = the active profile
	LLMProfileIDs        []int64          `json:"llm_profile_ids,omitempty"` // ordered profile chain of the task; the first entry applies at the start
	SourceTaskIDs        []string         `json:"source_task_ids,omitempty"` // source tasks; the task reads them directly and cannot change them
	CompanyIDs           []int64          `json:"company_ids,omitempty"`     // link the scope of the companies and a snapshot of their current assets; no asset copy and no forced intents
	NoResultSeconds      int              `json:"no_result_seconds"`
	NoResultMinFindings  int              `json:"no_result_min_findings"`
	NoResultMinSeverity  string           `json:"no_result_min_severity"`
	TimeoutSeconds       int              `json:"timeout_seconds"`             // timeout of the task (seconds); 0 or omitted = no time limit
	PlanHeartbeatSeconds int              `json:"plan_heartbeat_seconds"`      // planner heartbeat interval (seconds); 0 or omitted = default 600 (10min); the minimum is the default (600), and lower values become 600
	SeedFirstIntent      *bool            `json:"seed_first_intent,omitempty"` // make one seed intent at the start (description + goal), so a worker starts at once. It does not wait for the first planner round. Omitted or null = off. Then the standard "plan, then run" flow applies. Only an explicit true turns it on. A CTF often needs only one work item, so this saves the planner round before the run.
	ShareGlobalAssets    bool             `json:"share_global_assets"`
	CoverageEnabled      *bool            `json:"coverage_enabled,omitempty"` // the asset coverage feature; omitted or null = on (true). false = no coverage count, no coverage view, no automatic scope growth, and no add_task_scope or list_untested_assets tools. Company links stay.
	Remark               string           `json:"remark,omitempty"`           // task remark (a maximum of 2000 characters); empty = none
	WorkerCount          int              `json:"worker_count,omitempty"`     // worker count of this task; 0 or omitted = the global default; the maximum is 50
	// InterceptRules are the asset intercept and allow rules of the task. The
	// user gives them at the start. task_intercept_rules holds them, not the
	// global table.
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules,omitempty"`
	// Scope is the CUE #ScopePolicy of the task. The policy file also applies.
	Scope json.RawMessage `json:"scope,omitempty"`
	// Delegator and Agent come from the ACP identity on /mcp, never from JSON.
	Delegator string `json:"-"`
	Agent     string `json:"-"`
}

// taskCreateError is a refused task create: an HTTP status and a message
// that the caller can safely see.
type taskCreateError struct {
	Status int
	Msg    string
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#CreateTaskRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	t, cerr := s.createTaskFromRequest(context.WithoutCancel(r.Context()), req)
	if cerr != nil {
		writeErr(w, cerr.Status, cerr.Msg)
		return
	}
	s.auditLog("task_created", r, http.StatusCreated, t.ID)
	writeJSON(w, 201, taskDTO(t, s.resolvedTaskStatus(t)))
}

// createTaskFromRequest checks a create request, saves the task, and starts
// it. POST /api/tasks and the MCP spawn_task tool both use it, so both apply
// the same checks.
func (s *Server) createTaskFromRequest(ctx context.Context, req createTaskReq) (*Task, *taskCreateError) {
	opts, cerr := s.createTaskOptions(&req)
	if cerr != nil {
		return nil, cerr
	}
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, opts)
	if err != nil {
		return nil, taskCreateFailure(err)
	}
	log.Printf("[task] created task #%s «%s» goal: %s", t.ID, req.Description, req.Goal)
	// The shared flow after the create (seed, seed intent, goal split in the
	// background, engine.Run). spawn_task uses it without a change. launchTask
	// runs in the background and does not block the UI. The goal split shows
	// in the background.
	if opts.Schedule == nil || opts.Schedule.StartImmediately {
		s.launchTask(ctx, t, req.Description+" "+req.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	} else {
		s.engine.Pause(t.ID, agent.AbortPausedBySchedule)
	}
	return t, nil
}

// createTaskOptions checks a create request and gives the options of the new
// task. It sets the defaults of req.
func (s *Server) createTaskOptions(req *createTaskReq) (db.TaskCreateOptions, *taskCreateError) {
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "Untitled task"
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		return db.TaskCreateOptions{}, &taskCreateError{400, err.Error()}
	}
	if err := db.NormalizeNoResultOptions(&db.TaskCreateOptions{NoResultSeconds: req.NoResultSeconds, NoResultMinFindings: req.NoResultMinFindings, NoResultMinSeverity: req.NoResultMinSeverity}); err != nil {
		return db.TaskCreateOptions{}, &taskCreateError{400, err.Error()}
	}
	req.TimeoutSeconds = max(req.TimeoutSeconds, 0)
	sourceIDs, cerr := s.taskSourceIDs(req.SourceTaskIDs)
	if cerr != nil {
		return db.TaskCreateOptions{}, cerr
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		return db.TaskCreateOptions{}, &taskCreateError{400, fmt.Sprintf("invalid linked companies: at most %d valid companies can be selected", db.MaxTaskCompanyCount)}
	}
	req.CompanyIDs = companyIDs
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		return db.TaskCreateOptions{}, &taskCreateError{400, "invalid task-level intercept rules: " + err.Error()}
	}
	schedule, cerr := s.createTaskSchedule(req.Schedule)
	if cerr != nil {
		return db.TaskCreateOptions{}, cerr
	}
	remark, scope, cerr := s.createTaskExtras(req)
	if cerr != nil {
		return db.TaskCreateOptions{}, cerr
	}
	return db.TaskCreateOptions{
		ScopePolicy: scope.raw, Delegator: req.Delegator, Agent: req.Agent,
		Schedule: schedule,
		Name:     strings.TrimSpace(req.Name), CategoryID: req.CategoryID,
		SourceTaskIDs: sourceIDs, CompanyIDs: req.CompanyIDs, LLMProfileIDs: req.LLMProfileIDs,
		NoResultSeconds: req.NoResultSeconds, NoResultMinFindings: req.NoResultMinFindings, NoResultMinSeverity: req.NoResultMinSeverity,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		CoverageEnabled:   req.CoverageEnabled,
		ShareGlobalAssets: req.ShareGlobalAssets,
		Remark:            remark,
		WorkerCount:       req.WorkerCount,
		InterceptRules:    interceptRules,
	}, nil
}

// taskSourceIDs checks the linked source task ids of a create request and
// gives them as numbers.
func (s *Server) taskSourceIDs(raw []string) ([]int64, *taskCreateError) {
	if len(raw) > db.MaxTaskSourceCount {
		return nil, &taskCreateError{400, fmt.Sprintf("at most %d linked tasks can be selected", db.MaxTaskSourceCount)}
	}
	sourceIDs := make([]int64, 0, len(raw))
	seenSources := map[int64]bool{}
	for _, value := range raw {
		id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			return nil, &taskCreateError{400, "linked task id is invalid or duplicated"}
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			return nil, &taskCreateError{400, fmt.Sprintf("linked task #%d not found", id)}
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	return sourceIDs, nil
}

// createTaskSchedule checks the schedule of a create request. It gives nil
// when the request has no schedule.
func (s *Server) createTaskSchedule(req *scheduleRequest) (*db.TaskScheduleInput, *taskCreateError) {
	if req == nil {
		return nil, nil
	}
	input := s.scheduleInput(*req, nil)
	input.TaskIDs = nil
	if err := db.ValidateTaskScheduleInput(input); err != nil {
		return nil, &taskCreateError{400, err.Error()}
	}
	return &input, nil
}

// createTaskExtras checks the remark, the worker count, and the scope of a
// create request.
func (s *Server) createTaskExtras(req *createTaskReq) (string, *taskScope, *taskCreateError) {
	remark, err := normalizeRemark(req.Remark)
	if err != nil {
		return "", nil, &taskCreateError{400, err.Error()}
	}
	if req.WorkerCount < 0 {
		return "", nil, &taskCreateError{400, "worker count must not be negative"}
	}
	if req.WorkerCount > db.MaxTaskWorkerCount {
		return "", nil, &taskCreateError{400, fmt.Sprintf("worker count must be at most %d", db.MaxTaskWorkerCount)}
	}
	scope, err := parseTaskScope(string(req.Scope))
	if err != nil {
		return "", nil, &taskCreateError{400, err.Error()}
	}
	if err := s.requireTaskScope(scope); err != nil {
		return "", nil, &taskCreateError{400, err.Error()}
	}
	return remark, scope, nil
}

// taskCreateFailure turns an error of CreateTaskWithOptions into the answer of
// the create.
func taskCreateFailure(err error) *taskCreateError {
	if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
		return &taskCreateError{400, "task category not found or invalid"}
	}
	if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
		return &taskCreateError{400, "linked company not found or invalid"}
	}
	return &taskCreateError{500, err.Error()}
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("LLM profile id is invalid or duplicated")
		}
		seen[id] = true
		if p, err := s.m.pg.ProfileByID(id); err == nil && p != nil && p.Format == "jev" {
			return db.ErrJevProfileJudgeOnly
		}
		if _, ok := s.loadProfileConfig(id); !ok {
			return fmt.Errorf("LLM profile #%d not found or has no API key set", id)
		}
	}
	return nil
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// A user can change the chain in each lifecycle state, also a terminal
	// state. After the end of the task, the main agent chat still runs on this
	// chain. Without a change of the chain when the model is unavailable, the
	// chat with the ended task also stops.
	before := t.llmStateSnapshot()
	var req struct {
		LLMProfileIDs      []int64 `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#TaskLLMProfilesRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "bad json: "+err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// A profile edit changes only later LLM calls. Calls that run now keep
	// their provider. The concurrency reconcile counts ActiveLLMCalls as a
	// live slot. It moves the pause or queue change of an unavailable task to
	// the time when the call returns. A wake lets an idle running task resume
	// soon.
	t.Wake()
	go s.reconcileConcurrency(context.WithoutCancel(r.Context()))
	llmState := t.llmStateSnapshot()
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	writeJSON(w, 200, result)
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s'"]+`)                                   // semscope: allow(NASA-P10-06) compiled regexp constant
	reIPPort = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)          // semscope: allow(NASA-P10-06) compiled regexp constant
	reDomain = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?`) // semscope: allow(NASA-P10-06) compiled regexp constant
)

// parseTarget gets a target (scheme, host, port) from free text. It reads full
// URLs, IP[:port], and domain[:port]. ok=false when it finds no target.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		// The URL often comes from prose ("In scope: https://example.com,
		// https://app.example.com"). The regex also gets the marks (such as a
		// comma) at the end. Remove them, else they become part of the host
		// name and put "example.com," into the seeded asset and scope.
		m = strings.TrimRight(m, ".,;:!?)]}\"'")
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

func (s *Server) seed(t *Task, text string) {
	scheme, host, port, ok := parseTarget(text)
	if !ok {
		log.Printf("[seed] task %s: could not parse a target host/IP from %q, no site created (configure the scope manually)", t.ID, text)
		return
	}
	// P0-1 guard: never use the configured LLM gateway as a target.
	if gw := s.llmHost(); gw != "" && host == gw {
		log.Printf("[seed] task %s: target %q is the LLM gateway, refusing to use it as a pentest target", t.ID, host)
		return
	}

	u := scheme + "://" + host
	defaultPortForScheme := (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
	if !defaultPortForScheme {
		u += ":" + strconv.Itoa(port)
	}
	rootID := s.seedRootAsset(t, scheme, host, u)
	if rootID > 0 {
		anchorSeedAsset(t, rootID)
	}
	log.Printf("[seed] task %s: target site %s", t.ID, u)
	// No Wake here. Only HasActiveIntent in engine.Run decides if the first
	// round starts (tasks with a seed intent skip the first round). seed runs
	// before Run. A Wake here stays in the channel, and plannerLoop reads it
	// when it starts. That skips the gate of Run, and the seeded task then
	// starts the first round when it must not.
}

// anchorSeedAsset anchors a seeded asset to the begin root of task t, to
// show its source. The asset graph is global and shared, and the anchor does
// not limit reads.
func anchorSeedAsset(t *Task, rootID int64) {
	begin, err := t.Store.OriginFactID()
	if err != nil {
		log.Printf("[seed] task %s: read the origin fact: %v", t.ID, err)
	}
	if begin <= 0 {
		return
	}
	if err := t.Store.Anchor(begin, rootID); err != nil {
		log.Printf("[seed] task %s: anchor asset %d: %v", t.ID, rootID, err)
	}
}

// seedRootAsset saves the target of a new task as an asset: an IP, an HTTP
// service, or a root domain. It gives the asset id, or 0. A failed write goes
// to the log.
func (s *Server) seedRootAsset(t *Task, scheme, host, u string) int64 {
	as := s.m.Assets()
	if as == nil {
		return 0
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		log.Printf("[seed] task %s: parse task id: %v", t.ID, err)
	}
	var rootID int64
	switch {
	case net.ParseIP(host) != nil:
		rootID, err = as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID})
	case scheme == "https" || scheme == "http":
		rootID, err = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, TaskID: taskID})
	default:
		rootID, err = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
	}
	if err != nil {
		log.Printf("[seed] task %s: save target asset %s: %v", t.ID, u, err)
	}
	if rootID > 0 {
		if err := as.SetTaskAssetSource(taskID, rootID, "task", "initialized from the task description or goal", nil); err != nil {
			log.Printf("[seed] task %s: set asset source of %d: %v", t.ID, rootID, err)
		}
	}
	return rootID
}

// seedFirstIntent writes ONE open intent (summary = description + goal) into
// the frontier of the task when the task starts. A worker can then claim and
// run it at once. It need not wait for a planner round. It is like a top
// level intent of the planner. It links from the origin fact
// (RelDerivedFrom), so it still traces back to a fact node. A failure goes to
// the log, and the normal planner flow then applies.
func (s *Server) seedFirstIntent(t *Task) {
	summary := fmt.Sprintf("Complete the task goal: %s (task: %s)", t.Goal, t.Description)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: failed to issue the seed intent: %v", t.ID, err)
		return
	}
	origin, err := t.Store.OriginFactID()
	if err != nil {
		log.Printf("[seed] task %s: read the origin fact: %v", t.ID, err)
	}
	if origin > 0 {
		if err := t.Store.Link(origin, db.RelDerivedFrom, id); err != nil {
			log.Printf("[seed] task %s: link seed intent #%d: %v", t.ID, id, err)
		}
	}
	log.Printf("[seed] task %s: issued seed intent #%d", t.ID, id)
}

// requestTaskID gives the number of the id of task t. It writes 400 and
// returns false when the id is not a number.
func requestTaskID(w http.ResponseWriter, t *Task) (int64, bool) {
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return 0, false
	}
	return taskID, true
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	dto.WorkerActualCount, dto.WorkerTargetCount = s.engine.WorkerCounts(t)
	applyTaskArchiveBlocker(&dto, s.taskArchiveBlockers())
	writeJSON(w, 200, dto)
}

// taskCoverage gives the rough asset test coverage of a task (total, tested,
// and backlog).
func (s *Server) taskCoverage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	// When the asset coverage feature is off, give {enabled:false} at once.
	// The frontend then hides the coverage card and progress.
	if !t.CoverageEnabled {
		writeJSON(w, 200, &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}})
		return
	}
	taskID, ok := requestTaskID(w, t)
	if !ok {
		return
	}
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cov.Enabled = true
	writeJSON(w, 200, cov)
}

// taskCoverageGraph gives the force-directed asset coverage graph of a task.
// The graph has all assets in scope (of each type) and the root domain and
// company nodes that connect them. Each node has tested and in_scope.
func (s *Server) taskCoverageGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, ok := requestTaskID(w, t)
	if !ok {
		return
	}
	g, err := as.BuildCoverageGraph(taskID, t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, g)
}

// taskAssetRefs gives the intents, facts, and findings of this task that have
// an anchor on an asset id. The node drawer of the coverage graph uses it for
// "Linked intents" and "Linked facts".
func (s *Server) taskAssetRefs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	assetID := parseInt64Default(r.URL.Query().Get("asset_id"), 0)
	if assetID <= 0 {
		writeErr(w, 400, "asset_id is required")
		return
	}
	refs, err := t.Store.AssetRefsWithSources(assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intents := []CoverageAssetRefDTO{}
	facts := []CoverageAssetRefDTO{}
	findings := []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	writeJSON(w, 200, map[string]any{"intents": intents, "facts": facts, "findings": findings})
}

// taskScopeList gives the scope rows of a task (the sources of the coverage
// total).
func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, ok := requestTaskID(w, t)
	if !ok {
		return
	}
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scope": rows})
}

func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#TaskScopeAddRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid JSON")
		return
	}
	taskID, ok := requestTaskID(w, t)
	if !ok {
		return
	}
	ts, err := as.AddAgentScope(taskID, body.Kind, body.Value, body.Reason, "manual")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) taskScopeDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, ok := requestTaskID(w, t)
	if !ok {
		return
	}
	scopeID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid scope id")
		return
	}
	deleted, err := as.DeleteTaskScope(taskID, scopeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "scope row not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, err := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	if err != nil {
		log.Printf("[tasks] task %s: read frontier: %v", t.ID, err)
	}
	writeJSON(w, 200, taskNodeDTOs(fr))
}
