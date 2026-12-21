package server

import (
	"encoding/json"
	"fmt"
	"log"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/refusal"
)

// pauseReasonRefusal is the stored pause reason of a task whose model declined a request.
const pauseReasonRefusal = "paused_by_refusal"

// refusalAudit is the activity metadata of a declined request.
type refusalAudit struct {
	Role        string `json:"role"`
	Model       string `json:"model"`
	Category    string `json:"category,omitempty"`
	Explanation string `json:"explanation,omitempty"`
	RequestID   string `json:"request_id,omitempty"`
}

// noteRefusal pauses the task when err holds a refusal. Lantern does not send a
// declined request again: the same conversation gets the same answer, and each
// attempt costs money.
func (r *taskLLMRuntime) noteRefusal(err error) {
	assert.That(r != nil, "the runtime must not be nil")
	ref := refusal.From(err)
	if ref == nil || r.s == nil {
		return
	}
	r.s.pauseTaskForRefusal(r.taskID, r.agentKey, ref)
}

// pauseTaskForRefusal pauses a running task and records the refusal in its activity.
func (s *Server) pauseTaskForRefusal(taskID, role string, ref *refusal.Error) {
	assert.That(s != nil && ref != nil, "server and refusal must not be nil")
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
	log.Printf("[llm] task %s is paused: the %s role: %v", taskID, role, ref)
	s.engine.Pause(taskID, agent.AbortPausedByRefusal)
	if err := s.m.ApplyTaskPauseOriginReason(taskID, pauseReasonRefusal, false); err != nil {
		log.Printf("[llm] store the pause of task %s: %v", taskID, err)
	}
	s.cancelTaskChat(taskID, agent.AbortChatPausedWithTask)
	metadata, err := json.Marshal(refusalAudit{Role: role, Model: ref.Model, Category: ref.Category,
		Explanation: ref.Explanation, RequestID: ref.RequestID})
	if err != nil {
		log.Printf("[llm] encode the refusal of task %s: %v", taskID, err)
	}
	summary := fmt.Sprintf("The model declined a request of the %s role; the task is paused", role)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_refusal", IsError: true,
		Summary: summary, Detail: ref.Error(), Metadata: metadata})
}
