package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const maxBatchControlIDs = 100

type taskControlResult struct {
	ID     string `json:"id"`
	Paused bool   `json:"paused"`
	Queued bool   `json:"queued"`
	Status string `json:"status"`
}

type intentControlResult struct {
	ID      int64             `json:"id"`
	State   string            `json:"state"`
	Deleted *db.IntentCleanup `json:"deleted,omitempty"`
}

// parsedTaskID holds one requested batch id and tells if it parsed.
// The list keeps invalid ids and does not drop them, so the response can name them.
type parsedTaskID struct {
	id    string
	valid bool
}

// normalizeBatchTaskIDs trims, canonicalizes and de-duplicates the ids of one
// batch request, and keeps the order of the caller. All batch endpoints use it,
// so they agree on what counts as a duplicate.
func normalizeBatchTaskIDs(raw []string) []parsedTaskID {
	seen := map[string]bool{}
	seenInvalid := map[string]bool{}
	taskIDs := make([]parsedTaskID, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		id, valid := canonicalTaskID(trimmed)
		if !valid {
			if seenInvalid[trimmed] {
				continue
			}
			seenInvalid[trimmed] = true
			taskIDs = append(taskIDs, parsedTaskID{id: trimmed})
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		taskIDs = append(taskIDs, parsedTaskID{id: id, valid: true})
	}
	assert.That(len(taskIDs) <= len(raw), "normalized ids must not exceed raw ids")
	return taskIDs
}

type batchControlItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Status string `json:"status,omitempty"`
	Queued bool   `json:"queued,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *Server) resumeAdmissionMode(t *Task) string {
	assert.That(s != nil, "server must not be nil")
	if t == nil {
		return "resume"
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.QueueMode == "bootstrap" {
		return "bootstrap"
	}
	assert.That(t.Store != nil, "task store must not be nil")
	if lifecycle.FirstRunAt == 0 {
		goals, err := t.Store.ListByKind(db.KindGoal, 1)
		if err == nil && len(goals) == 0 {
			return "bootstrap"
		}
	}
	return "resume"
}

// applyTaskControl is the shared path of the single and batch endpoints. Task resume
// accepts only paused tasks, on purpose. Reruns and finding follow-ups use
// admitTask directly when they must revive a terminal task.
func (s *Server) applyTaskControl(ctx context.Context, t *Task, action string) (taskControlResult, error) {
	assert.That(s != nil, "server must not be nil")
	assert.That(action != "", "control action must not be empty")
	return s.applyTaskControlWithCause(ctx, t, action, agent.AbortPausedByUser)
}

func (s *Server) applyTaskControlWithCause(ctx context.Context, t *Task, action string, pauseCause error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	assert.That(s != nil && t.ID != "", "server and task id must be valid")
	out := taskControlResult{ID: t.ID}
	switch action {
	case "pause":
		paused, err := s.pauseTask(ctx, t, pauseCause)
		if err != nil {
			return paused, err
		}
		out = paused
	case "resume":
		queued, err := s.admitTaskWhenScheduled(ctx, t, "resume", true, errors.Is(pauseCause, agent.AbortPausedBySchedule))
		if err != nil {
			return out, err
		}
		out.Queued = queued
		out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	default:
		return out, fmt.Errorf("action must be pause|resume")
	}
	assert.That(out.ID == t.ID && out.Status != "", "control result must name the task and a status")
	log.Printf("[task] #%s %s", t.ID, map[string]string{"pause": "paused", "resume": "resumed"}[action])
	return out, nil
}

// pauseReasonFor gives the saved pause reason of a pause cause.
func pauseReasonFor(pauseCause error) string {
	switch {
	case errors.Is(pauseCause, agent.AbortPausedBySchedule):
		return "paused_by_schedule"
	case errors.Is(pauseCause, agent.AbortPausedByOrchestrator):
		return "paused_by_orchestrator"
	case errors.Is(pauseCause, agent.AbortPausedByProxy):
		return "paused_by_proxy"
	default:
		return "paused_by_user"
	}
}

// pauseTask pauses t for pauseCause. It holds concMu and an operation slot of the task
// while it works.
func (s *Server) pauseTask(ctx context.Context, t *Task, pauseCause error) (taskControlResult, error) {
	assert.That(s != nil && t != nil, "server and task must not be nil")
	assert.That(s.m != nil && s.engine != nil, "manager and engine must not be nil")
	out := taskControlResult{ID: t.ID}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return out, fmt.Errorf("task is being deleted; cannot control it")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return out, fmt.Errorf("task is being deleted; cannot control it")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		return out, fmt.Errorf("a task in a terminal state cannot be paused")
	}
	if lifecycle.Paused {
		if errors.Is(pauseCause, agent.AbortPausedBySchedule) {
			return out, fmt.Errorf("task is already paused")
		}
		return s.repauseTask(ctx, t, pauseCause)
	}
	return s.pauseActiveTask(ctx, t, lifecycle, pauseCause)
}

// repauseTask sets a new pause cause on a task that is already paused.
// The caller holds concMu.
func (s *Server) repauseTask(ctx context.Context, t *Task, pauseCause error) (taskControlResult, error) {
	assert.That(s != nil && t != nil, "server and task must not be nil")
	out := taskControlResult{ID: t.ID}
	if pauseCause == nil {
		pauseCause = agent.AbortPausedByUser
	}
	reason := pauseReasonFor(pauseCause)
	assert.That(reason != "" && reason != "paused_by_schedule", "a repause must have a non-schedule reason")
	if _, err := s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE tasks SET schedule_paused=false, pause_reason=$2 WHERE id=$1`, t.ID, reason); err != nil {
		return out, err
	}
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.PauseReason = reason
		state.ReconnectAttempt = 0
		state.ReconnectMax = 0
		state.ReconnectNextAt = 0
		state.ReconnectExhausted = false
		state.ReconnectLastError = ""
	})
	// Another actor can have paused the lifecycle row already. Install the
	// barrier of the requested cause again while the code holds concMu. Do not
	// trust that the current barrier is enough.
	s.engine.Pause(t.ID, pauseCause)
	assert.That(pauseCause != nil, "pause cause must be set")
	out.Paused = true
	out.Status = "paused"
	return out, nil
}

// pauseActiveTask pauses a task that is not paused yet. The caller holds concMu.
func (s *Server) pauseActiveTask(ctx context.Context, t *Task, lifecycle taskLifecycleState, pauseCause error) (taskControlResult, error) {
	assert.That(s != nil && t != nil, "server and task must not be nil")
	out := taskControlResult{ID: t.ID}
	wasQueued := lifecycle.Queued
	wasEnginePaused := s.engine.IsPaused(t.ID)
	if pauseCause == nil {
		pauseCause = agent.AbortPausedByUser
	}
	assert.That(pauseCause != nil, "pause cause must be set")
	s.engine.Pause(t.ID, pauseCause)
	reason := pauseReasonFor(pauseCause)
	if err := s.m.ApplyTaskPauseOriginReason(ctx, t.ID, reason, errors.Is(pauseCause, agent.AbortPausedBySchedule)); err != nil {
		// A proxy pause can commit while this control request fails. Do not undo
		// it. The saved reason tells which Engine barrier must stay.
		stillProxyPaused := t.lifecycleSnapshot().PauseReason == "paused_by_proxy"
		if !stillProxyPaused && !wasEnginePaused && !wasQueued {
			s.engine.Resume(t)
		}
		return out, err
	}
	// The Main Agent can stop on its own. Stop its current turn only after the
	// saved pause commits. So a failed control request leaves no change, and
	// it does not lose a valid conversation turn.
	s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
	out.Paused, out.Status = true, "paused"
	go s.reconcileConcurrency(ctx)
	return out, nil
}

// agentResumeBlocked tells why a model-driven caller may not lift the current pause of
// the task. Such callers are the resume_task tool, a cross-task set_task_goals or
// add_task_intent, and an MCP access token. Such a caller can undo a pause by an
// orchestrator agent and nothing else. A pause by the operator is a stop order.
// A schedule pause is the agreed test window. A proxy pause means that the egress
// path is down. Upstream v0.3.32 let the model lift all of them.
func (s *Server) agentResumeBlocked(t *Task) error {
	assert.That(s != nil && t != nil, "server and task must not be nil")
	lifecycle := t.lifecycleSnapshot()
	if !lifecycle.Paused && !s.engine.IsPaused(t.ID) {
		return nil
	}
	switch lifecycle.PauseReason {
	case "paused_by_orchestrator":
		return nil
	case "paused_by_schedule":
		return fmt.Errorf("the task is paused until its next schedule window; only the operator can run it outside that window")
	case "paused_by_proxy":
		return fmt.Errorf("the task is paused because its proxy is unreachable; it resumes when the proxy recovers, or the operator can resume it")
	default:
		return fmt.Errorf("the task was paused by the operator; only the operator can resume it")
	}
}

// resumeOrReopenTask resumes a paused task, or reopens a terminal
// (done/failed/timeout) task in place when it still has open goals or open
// intents to execute. applyTaskControl("resume") accepts only paused tasks for
// schedule, proxy, and batch control callers. This function is different: it is the
// explicit reopen path of the operator or agent (POST /api/tasks/{id}/resume and resume_task).
func (s *Server) resumeOrReopenTask(ctx context.Context, t *Task, cause error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	assert.That(s != nil && t.ID != "", "server and task id must be valid")
	out := taskControlResult{ID: t.ID}
	if errors.Is(cause, agent.AbortPausedByOrchestrator) {
		if err := s.agentResumeBlocked(t); err != nil {
			return out, err
		}
	}
	lifecycle := t.lifecycleSnapshot()
	if !isTerminalStatus(lifecycle.Status) {
		return s.resumeLiveTask(ctx, t, lifecycle, cause)
	}

	if !s.engine.beginTaskOperation(t.ID) {
		return out, fmt.Errorf("the task is being deleted and cannot be resumed")
	}
	defer s.engine.decInflight(t.ID)

	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return out, fmt.Errorf("the task is being deleted and cannot be resumed")
	}
	lifecycle = t.lifecycleSnapshot()
	if !isTerminalStatus(lifecycle.Status) {
		if lifecycle.Paused || s.engine.IsPaused(t.ID) {
			return s.applyTaskControlWithCause(ctx, t, "resume", cause)
		}
		out.Queued = lifecycle.Queued
		out.Status = s.deriveTaskStatus(t)
		return out, nil
	}
	assert.That(isTerminalStatus(lifecycle.Status), "only a terminal task can reopen")
	return s.reopenTerminalTask(ctx, t, lifecycle)
}

// resumeLiveTask resumes a task that is not in a terminal state.
func (s *Server) resumeLiveTask(ctx context.Context, t *Task, lifecycle taskLifecycleState, cause error) (taskControlResult, error) {
	assert.That(s != nil && t != nil, "server and task must not be nil")
	out := taskControlResult{ID: t.ID}
	if lifecycle.Paused || s.engine.IsPaused(t.ID) {
		return s.applyTaskControlWithCause(ctx, t, "resume", cause)
	}
	if lifecycle.Queued {
		return out, fmt.Errorf("the task is already queued to run; no resume is needed")
	}
	if s.engine.Started(t.ID) {
		return out, fmt.Errorf("the task is already running; no resume is needed")
	}
	mode := s.resumeAdmissionMode(t)
	assert.That(mode != "", "admission mode must not be empty")
	queued, err := s.admitTask(ctx, t, mode)
	if err != nil {
		return out, err
	}
	out.Queued = queued
	out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	return out, nil
}

// reopenTerminalTask runs a terminal task again when it has open work.
// The caller holds an operation slot of the task.
func (s *Server) reopenTerminalTask(ctx context.Context, t *Task, lifecycle taskLifecycleState) (taskControlResult, error) {
	assert.That(s != nil && t != nil, "server and task must not be nil")
	out := taskControlResult{ID: t.ID}
	mode, err := reopenAdmissionMode(t, lifecycle)
	if err != nil {
		return out, err
	}
	assert.That(mode == "resume" || mode == "bootstrap", "reopen mode must be resume or bootstrap")
	queued, err := s.admitTask(ctx, t, mode)
	if err != nil {
		return out, err
	}
	out.Queued = queued
	out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	summary := "Task reopened; continuing the remaining exploration work"
	if queued {
		summary = "Task reopened and queued, waiting for a run slot"
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	log.Printf("[task] #%s reopened and continuing (from=%s status=%s)", t.ID, lifecycle.Status, out.Status)
	return out, nil
}

// reopenAdmissionMode gives the mode that admitTask uses to reopen a terminal task.
// It gives an error when the task has no open work.
func reopenAdmissionMode(t *Task, lifecycle taskLifecycleState) (string, error) {
	assert.That(t != nil && t.Store != nil, "task and its store must not be nil")
	hasOpenGoal, err := t.Store.HasOpenGoal()
	if err != nil {
		return "", err
	}
	hasActiveIntent, err := t.Store.HasActiveIntent()
	if err != nil {
		return "", err
	}
	if hasOpenGoal || hasActiveIntent {
		return "resume", nil
	}
	goals, gErr := t.Store.ListByKind(db.KindGoal, 1)
	if gErr == nil && len(goals) == 0 && lifecycle.FirstRunAt == 0 {
		return "bootstrap", nil
	}
	return "", fmt.Errorf("all goals of the task are met and there are no open intents left to execute, so it cannot be resumed directly; first add goals with set_goals/set_task_goals, or issue a new intent with add_intent/add_task_intent (the system automatically brings the task back to the running state)")
}

// intentSummaryOf gets the summary from an intent payload. The delete trigger keeps it
// as a record before the intent node goes away (hard delete).
func intentSummaryOf(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
	}
	return ""
}

func (s *Server) applyIntentControl(ctx context.Context, t *Task, iid int64, action, reason, mode string) (intentControlResult, error) {
	assert.That(s != nil && t != nil && t.Store != nil, "server, task, and store must not be nil")
	out := intentControlResult{ID: iid}
	node, err := controlIntentNode(t, iid)
	if err != nil {
		return out, err
	}
	switch action {
	case "pause":
		if node.State != "running" {
			return out, fmt.Errorf("only a running intent can be paused")
		}
		if err := s.engine.ControlWork(ctx, iid, "pause"); err != nil {
			return out, err
		}
		out.State = "paused"
	case "resume":
		if node.State != "paused" {
			return out, fmt.Errorf("only a paused intent can be resumed")
		}
		changed, err := t.Store.CompareAndSetIntentState(iid, "paused", "open")
		if err != nil {
			return out, err
		}
		if !changed {
			return out, fmt.Errorf("%w: intent is no longer in the paused state", db.ErrIntentStateConflict)
		}
		t.Wake()
		out.State = "open"
	case "cancel":
		return s.cancelControlIntent(ctx, t, node, reason, mode)
	default:
		return out, fmt.Errorf("action must be pause|resume|cancel")
	}
	assert.That(out.ID == iid && out.State != "", "intent control result must name the intent and a state")
	return out, nil
}

// controlIntentNode reads the intent iid of t and checks that it is an intent of the task.
func controlIntentNode(t *Task, iid int64) (*db.Node, error) {
	assert.That(t != nil && t.Store != nil, "task and its store must not be nil")
	node, err := t.Store.GetNode(iid)
	if err != nil {
		return nil, err
	}
	if node == nil {
		if inherited, sourceErr := t.Store.GetNodeWithSources(iid); sourceErr == nil && inherited != nil && inherited.Inherited {
			return nil, fmt.Errorf("inherited intents are read-only; cannot control them")
		}
		return nil, fmt.Errorf("intent not found")
	}
	if node.Kind != db.KindIntent {
		return nil, fmt.Errorf("node is not an intent")
	}
	assert.That(node.Kind == db.KindIntent, "control node must be an intent")
	return node, nil
}

// cancelControlIntent deletes an intent in one of two modes:
//   - soft (the default): the intent stays at state='deleted', and the
//     delete_reason field keeps the delete reason. The intent node and all its
//     outputs and lineage stay, and the graph gets no extra fact.
//   - hard: physically delete the intent and the descendant nodes that only
//     it supports, down to the leaves, so no orphan data stays. Shared nodes,
//     goals, and task-root facts stay.
//
// Both modes send the planner a cancelled trigger with the intent text and the
// delete reason, so it can plan again.
func (s *Server) cancelControlIntent(ctx context.Context, t *Task, node *db.Node, reason, mode string) (intentControlResult, error) {
	assert.That(s != nil && t != nil && node != nil, "server, task, and node must not be nil")
	iid := node.ID
	out := intentControlResult{ID: iid}
	if node.State != "running" && node.State != "paused" && node.State != "open" {
		return out, fmt.Errorf("only an open, running or paused intent can be deleted")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return out, fmt.Errorf("a delete reason is required")
	}
	assert.That(reason != "", "delete reason must not be empty")
	if node.State == "running" {
		if err := s.engine.ControlWork(ctx, iid, "cancel"); err != nil {
			return out, err
		}
	}
	summary := intentSummaryOf(node)
	if mode == "hard" {
		cleanup, err := t.Store.CancelIntent(iid)
		if err != nil {
			return out, err
		}
		s.cancelWorkerSide(t.ID, t.ExpID, iid)
		t.NotifyCancelled(iid, summary, reason)
		out.Deleted = &cleanup
		out.State = "" // node deleted; the frontend removes it from the list based on Deleted
		return out, nil
	}
	if _, err := t.Store.SoftDeleteIntent(iid, reason); err != nil {
		return out, err
	}
	s.cancelWorkerSide(t.ID, t.ExpID, iid)
	t.NotifyCancelled(iid, summary, reason)
	out.State = db.StateIntentDeleted
	return out, nil
}

func (s *Server) controlTasksBatch(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var req struct {
		TaskIDs []string `json:"task_ids"`
		Action  string   `json:"action"`
	}
	if err := decodeBody(w, r, 256<<10, "#ControlTasksRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	taskIDs := normalizeBatchTaskIDs(req.TaskIDs)
	if len(taskIDs) == 0 || len(taskIDs) > maxBatchControlIDs {
		writeErr(w, 400, fmt.Sprintf("task_ids count must be 1-%d", maxBatchControlIDs))
		return
	}
	items := make([]batchControlItem, 0, len(taskIDs))
	for _, parsed := range taskIDs {
		item := batchControlItem{ID: parsed.id}
		if !parsed.valid {
			item.Error = "bad task id"
			items = append(items, item)
			continue
		}
		t, ok := s.m.Task(parsed.id)
		if !ok {
			item.Error = "task not found"
			items = append(items, item)
			continue
		}
		result, err := s.applyTaskControl(context.WithoutCancel(r.Context()), t, req.Action)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.OK, item.Status, item.Queued = true, result.Status, result.Queued
		}
		items = append(items, item)
	}
	assert.That(len(items) == len(taskIDs), "each task id must have one result item")
	writeJSON(w, 200, map[string]any{"items": items})
}
