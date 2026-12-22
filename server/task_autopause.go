package server

import (
	"context"
	"log"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// pauseReasonBudget is the stored pause reason of a task that reached its run budget.
const pauseReasonBudget = "paused_by_budget"

// taskAutoPause describes a pause that Lantern starts without an operator.
type taskAutoPause struct {
	cause    agent.AbortCode
	reason   string
	kind     string
	isError  bool
	summary  string
	detail   string
	metadata []byte
}

// pauseTaskFor pauses a running task, stores the pause reason and records the
// pause in the task activity. It does nothing for a task that has a pause or an end.
func (s *Server) pauseTaskFor(ctx context.Context, taskID string, p taskAutoPause) {
	assert.That(s != nil, "server must not be nil")
	assert.That(p.reason != "" && p.kind != "", "an automatic pause has a reason and a kind")
	if s.m == nil || s.engine == nil {
		return
	}
	t, ok := s.m.Task(taskID)
	if !ok {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return
	}
	log.Printf("[pause] task %s: %s", taskID, p.summary)
	s.engine.Pause(taskID, p.cause)
	if err := s.m.ApplyTaskPauseOriginReason(ctx, taskID, p.reason, false); err != nil {
		log.Printf("[pause] store the pause of task %s: %v", taskID, err)
	}
	s.cancelTaskChat(taskID, agent.AbortChatPausedWithTask)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: p.kind, IsError: p.isError,
		Summary: p.summary, Detail: p.detail, Metadata: p.metadata})
}

// pauseTaskForBudget pauses a task that reached a limit of its run budget.
func (s *Server) pauseTaskForBudget(taskID, reason string) {
	assert.That(taskID != "" && reason != "", "a budget pause has a task and a reason")
	s.pauseTaskFor(serverContext(s), taskID, taskAutoPause{
		cause:   agent.AbortPausedByBudget,
		reason:  pauseReasonBudget,
		kind:    "budget",
		summary: "The task reached its run budget and is paused: " + reason,
		detail: "To continue, raise the limit in the LANTERN_RUN_BUDGET file and resume the task. " +
			"Lantern reads the file again when it changes.",
	})
}
