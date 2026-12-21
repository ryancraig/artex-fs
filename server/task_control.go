package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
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

// parsedTaskID carries one requested batch id together with whether it parsed.
// Invalid ids are kept rather than dropped so the response can name them.
type parsedTaskID struct {
	id    string
	valid bool
}

// normalizeBatchTaskIDs trims, canonicalizes and de-duplicates the ids of one
// batch request while preserving the caller's order. Shared by every batch
// endpoint so they agree on what counts as a duplicate.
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
	if t == nil {
		return "resume"
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.QueueMode == "bootstrap" {
		return "bootstrap"
	}
	if lifecycle.FirstRunAt == 0 {
		goals, err := t.Store.ListByKind(db.KindGoal, 1)
		if err == nil && len(goals) == 0 {
			return "bootstrap"
		}
	}
	return "resume"
}

// applyTaskControl is shared by the single and batch endpoints. Task resume is
// deliberately limited to paused tasks; reruns and finding follow-ups use
// admitTask directly when they need to revive a terminal task.
func (s *Server) applyTaskControl(t *Task, action string) (taskControlResult, error) {
	return s.applyTaskControlWithCause(t, action, agent.AbortPausedByUser)
}

func (s *Server) applyTaskControlWithCause(t *Task, action string, pauseCause error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	out := taskControlResult{ID: t.ID}
	switch action {
	case "pause":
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
			if pauseCause != agent.AbortPausedBySchedule {
				if pauseCause == nil {
					pauseCause = agent.AbortPausedByUser
				}
				reason := "paused_by_user"
				if pauseCause == agent.AbortPausedByOrchestrator {
					reason = "paused_by_orchestrator"
				}
				if pauseCause == agent.AbortPausedByProxy {
					reason = "paused_by_proxy"
				}
				if _, err := s.m.pg.Exec(`UPDATE tasks SET schedule_paused=false, pause_reason=$2 WHERE id=$1`, t.ID, reason); err != nil {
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
				// The lifecycle row may already have been paused by another
				// actor. Reinstall the requested cause barrier while holding
				// concMu instead of assuming the existing barrier is sufficient.
				s.engine.Pause(t.ID, pauseCause)
				out.Paused = true
				out.Status = "paused"
				return out, nil
			}
			return out, fmt.Errorf("task is already paused")
		}
		wasQueued := lifecycle.Queued
		wasEnginePaused := s.engine.IsPaused(t.ID)
		if pauseCause == nil {
			pauseCause = agent.AbortPausedByUser
		}
		s.engine.Pause(t.ID, pauseCause)
		reason := "paused_by_user"
		if pauseCause == agent.AbortPausedBySchedule {
			reason = "paused_by_schedule"
		}
		if pauseCause == agent.AbortPausedByOrchestrator {
			reason = "paused_by_orchestrator"
		}
		if pauseCause == agent.AbortPausedByProxy {
			reason = "paused_by_proxy"
		}
		if err := s.m.ApplyTaskPauseOriginReason(t.ID, reason, pauseCause == agent.AbortPausedBySchedule); err != nil {
			// Do not compensate over a proxy pause that may have committed while
			// this control request was failing. The persisted reason is the source
			// of truth for which Engine barrier must remain installed.
			stillProxyPaused := t.lifecycleSnapshot().PauseReason == "paused_by_proxy"
			if !stillProxyPaused && !wasEnginePaused && !wasQueued {
				s.engine.Resume(t)
			}
			return out, err
		}
		// Main Agent is independently cancellable. Only cancel its current turn
		// after the persistent pause commits, so a failed control request is fully
		// compensated and does not lose an otherwise valid conversation turn.
		s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
		out.Paused, out.Status = true, "paused"
		go s.reconcileConcurrency()
	case "resume":
		queued, err := s.admitTaskWhenScheduled(t, "resume", true, pauseCause == agent.AbortPausedBySchedule)
		if err != nil {
			return out, err
		}
		out.Queued = queued
		out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	default:
		return out, fmt.Errorf("action must be pause|resume")
	}
	log.Printf("[task] #%s %s", t.ID, map[string]string{"pause": "paused", "resume": "resumed"}[action])
	return out, nil
}

// agentResumeBlocked reports why a model-driven caller (the resume_task tool, a
// cross-task set_task_goals / add_task_intent, or an MCP access token) may not
// lift the task's current pause. Such a caller can undo a pause that an
// orchestration agent made and nothing else: a pause by the operator is a stop
// order, a schedule pause is the agreed testing window, and a proxy pause means
// the egress path is down. Upstream v0.3.32 let the model lift all of them.
func (s *Server) agentResumeBlocked(t *Task) error {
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

// resumeOrReopenTask resumes a paused task or reopens a terminal
// (done/failed/timeout) task in place when it still has open goals or open
// intents to execute. Unlike applyTaskControl("resume"), which stays strictly
// paused-only for schedule/proxy/batch control callers, this is the explicit
// operator/agent reopen path (POST /api/tasks/{id}/resume and resume_task).
func (s *Server) resumeOrReopenTask(t *Task, cause error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	out := taskControlResult{ID: t.ID}
	if cause == agent.AbortPausedByOrchestrator {
		if err := s.agentResumeBlocked(t); err != nil {
			return out, err
		}
	}
	lifecycle := t.lifecycleSnapshot()
	if !isTerminalStatus(lifecycle.Status) {
		if lifecycle.Paused || s.engine.IsPaused(t.ID) {
			return s.applyTaskControlWithCause(t, "resume", cause)
		}
		if lifecycle.Queued {
			return out, fmt.Errorf("the task is already queued to run; no resume is needed")
		}
		if s.engine.Started(t.ID) {
			return out, fmt.Errorf("the task is already running; no resume is needed")
		}
		mode := s.resumeAdmissionMode(t)
		queued, err := s.admitTask(t, mode)
		if err != nil {
			return out, err
		}
		out.Queued = queued
		out.Status = map[bool]string{true: "queued", false: "running"}[queued]
		return out, nil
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
			return s.applyTaskControlWithCause(t, "resume", cause)
		}
		out.Queued = lifecycle.Queued
		out.Status = s.deriveTaskStatus(t)
		return out, nil
	}

	hasOpenGoal, err := t.Store.HasOpenGoal()
	if err != nil {
		return out, err
	}
	hasActiveIntent, err := t.Store.HasActiveIntent()
	if err != nil {
		return out, err
	}
	mode := "resume"
	if !hasOpenGoal && !hasActiveIntent {
		goals, gErr := t.Store.ListByKind(db.KindGoal, 1)
		if gErr == nil && len(goals) == 0 && lifecycle.FirstRunAt == 0 {
			mode = "bootstrap"
		} else {
			return out, fmt.Errorf("all goals of the task are met and there are no open intents left to execute, so it cannot be resumed directly; first add goals with set_goals/set_task_goals, or issue a new intent with add_intent/add_task_intent (the system automatically brings the task back to the running state)")
		}
	}
	queued, err := s.admitTask(t, mode)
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

// intentSummaryOf extracts the summary from an intent payload, so the delete notification can keep a record before the intent node disappears (hard delete).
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
	out := intentControlResult{ID: iid}
	node, err := t.Store.GetNode(iid)
	if err != nil {
		return out, err
	}
	if node == nil {
		if inherited, sourceErr := t.Store.GetNodeWithSources(iid); sourceErr == nil && inherited != nil && inherited.Inherited {
			return out, fmt.Errorf("inherited intents are read-only; cannot control them")
		}
		return out, fmt.Errorf("intent not found")
	}
	if node.Kind != db.KindIntent {
		return out, fmt.Errorf("node is not an intent")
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
		t.Notify()
		out.State = "open"
	case "cancel":
		// Delete supports two modes:
		//   soft (default, soft delete): the intent is parked at state='deleted' and the delete reason
		//     is stored in the delete_reason field; the intent node and all its outputs/lineage are
		//     kept, and no extra fact is attached to the graph.
		//   hard (hard delete): physically delete the intent and the exclusive descendant nodes that
		//     are "supported only by it" (cascading to the leaves) so no orphaned data is left;
		//     shared nodes, goals and task-root facts are kept.
		// Both modes notify the planner with a cancelled trigger (intent content + delete reason) so
		// it can re-plan accordingly.
		if node.State != "running" && node.State != "paused" && node.State != "open" {
			return out, fmt.Errorf("only an open, running or paused intent can be deleted")
		}
		reason = strings.TrimSpace(reason)
		if reason == "" {
			return out, fmt.Errorf("a delete reason is required")
		}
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
		} else {
			if _, err := t.Store.SoftDeleteIntent(iid, reason); err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.State = db.StateIntentDeleted
		}
	default:
		return out, fmt.Errorf("action must be pause|resume|cancel")
	}
	return out, nil
}

func (s *Server) controlTasksBatch(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req struct {
		TaskIDs []string `json:"task_ids"`
		Action  string   `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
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
		result, err := s.applyTaskControl(t, req.Action)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.OK, item.Status, item.Queued = true, result.Status, result.Queued
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}
