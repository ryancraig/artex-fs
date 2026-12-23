package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// validateFindingReportPreconditions loads the finding and checks that the
// reporter can run. A nonzero status and a message tell why it cannot.
func (s *Server) validateFindingReportPreconditions(id int64) (f *db.Finding, status int, errMsg string) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return nil, http.StatusInternalServerError, err.Error()
	}
	if f == nil {
		return nil, http.StatusNotFound, "finding not found"
	}
	if f.NodeID == nil || *f.NodeID <= 0 {
		return nil, http.StatusConflict, "the finding has no usable exploration node; reproduction steps cannot be generated"
	}
	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		return nil, http.StatusInternalServerError, err.Error()
	}
	if reporter == nil || !reporter.Enabled {
		return nil, http.StatusConflict, "report agent is not enabled; enable reporter in Agent management"
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: reporter.Key}) == nil {
		return nil, http.StatusServiceUnavailable, s.chatUnavailableReason()
	}
	if s.ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable, "server is shutting down"
	}
	assert.That(f.NodeID != nil && *f.NodeID > 0, "finding node id must be positive")
	return f, 0, ""
}

// generateFindingReport starts the reporter workflow for a saved finding.
// This stays separate from report_finding because a restart can keep a finding
// while the one-shot trigger conversation is gone.
func (s *Server) generateFindingReport(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	f, status, msg := s.validateFindingReportPreconditions(id)
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	var taskID int64
	var taskDesc, taskGoal string
	if f.TaskID != nil {
		taskID = *f.TaskID
		if task := s.m.ResolveTask(strconv.FormatInt(taskID, 10)); task != nil {
			taskDesc, taskGoal = task.Description, task.Goal
		}
	}
	message := manualFindingReportMessage(f, taskID)
	conversation, err := s.m.pg.CreateConversation("reporter", fmt.Sprintf("Finding report · finding#%d", f.ID), nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to create the report conversation: "+err.Error())
		return
	}
	if err := s.m.pg.SetFindingReportConversationID(f.ID, conversation.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to link the report conversation: "+err.Error())
		return
	}
	s.StartTriggeredRunWithConversation(
		"reporter",
		fmt.Sprintf("Manual steps and report · finding#%d", f.ID),
		message,
		taskID,
		false,
		taskDesc,
		taskGoal, conversation.ID,
	)
	assert.That(conversation.ID > 0, "conversation id must be positive")
	writeJSON(w, http.StatusAccepted, map[string]any{
		"queued":          true,
		"agent_key":       "reporter",
		"finding_id":      f.ID,
		"finding_node_id": *f.NodeID,
		"conversation_id": conversation.ID,
	})
}

// manualFindingReportMessage writes the reporter prompt for a saved finding.
func manualFindingReportMessage(f *db.Finding, taskID int64) string {
	assert.That(f != nil && f.NodeID != nil, "finding and node id must not be nil")
	var b strings.Builder
	b.WriteString("[Manual regeneration of steps and report] This finding is already recorded. Generate its structured reproduction steps and a complete detailed report; do not create a new finding record, and do not modify or delete the original evidence.\n")
	fmt.Fprintf(&b, "Standalone finding record ID (finding_id)=%d; exploration node ID (finding_node_id)=%d.\n", f.ID, *f.NodeID)
	if taskID > 0 {
		fmt.Fprintf(&b, "Source task ID=%d.\n", taskID)
	}
	b.WriteString("First read the current evidence list and its version with get_finding_traffic(finding_id), then read the node detail and the task execution records; use only the requests, responses and execution evidence that were actually saved, and do not invent steps or packets.\n")
	b.WriteString("The report must include \"Overview\", \"Impact and risk\", \"Affected scope\", \"Reproduction steps\", \"Root cause analysis\" and \"Remediation\", and the reproduction steps must be written out in full as \"Step 1, Step 2 …\". Packets may only reference real traffic already bound to this finding.\n")
	b.WriteString("Finally call update_finding_report: finding_id takes the exploration node ID and evidence_version takes the evidence version just read; save the report body as Markdown.")
	assert.That(b.Len() > 0, "report prompt must not be empty")
	return b.String()
}
