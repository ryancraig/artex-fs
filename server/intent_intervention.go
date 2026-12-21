package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const maxWorkerMessageBytes = 64 << 10

// validWorkerMessageRequestID reports if id has 1 to 128 safe characters.
func validWorkerMessageRequestID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == ':' {
			continue
		}
		return false
	}
	return true
}

// decodeWorkerMessageRequest reads the message and the request ID of the body.
// A nonzero status and a message describe a bad request.
func decodeWorkerMessageRequest(w http.ResponseWriter, r *http.Request) (message, requestID string, status int, errMsg string) {
	assert.That(w != nil && r != nil, "writer and request must not be nil")
	var req struct {
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if decErr := decodeBody(w, r, maxWorkerMessageBytes, "#WorkerMessageRequest", &req); decErr != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(decErr, &tooLarge) {
			return "", "", http.StatusRequestEntityTooLarge, "request body too large"
		}
		return "", "", http.StatusBadRequest, "bad json: " + decErr.Error()
	}
	message = strings.TrimSpace(req.Message)
	requestID = strings.TrimSpace(req.RequestID)
	if message == "" {
		return "", "", http.StatusBadRequest, "message must not be empty"
	}
	if len([]rune(message)) > 4000 {
		return "", "", http.StatusBadRequest, "message must not exceed 4000 characters"
	}
	if !validWorkerMessageRequestID(requestID) {
		return "", "", http.StatusBadRequest, "request_id must be 1-128 characters of letters, digits, -, _, . or :"
	}
	assert.That(message != "" && requestID != "", "decoded message and request id must not be empty")
	return message, requestID, 0, ""
}

// validateWorkerMessageState checks that the worker of the intent can get a message.
// A nonzero status and a message tell why it cannot.
func (s *Server) validateWorkerMessageState(t *Task, iid int64) (status int, errMsg string) {
	assert.That(s != nil && t != nil && iid > 0, "server, task, and intent id must be valid")
	if s.engine.IsDeleting(t.ID) {
		return http.StatusConflict, "task is being deleted; cannot send a message to the Worker"
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return http.StatusConflict, "task is paused; resume the task before sending a message to the Worker"
	case lifecycle.Queued:
		return http.StatusConflict, "cannot send a message to the Worker of a queued task"
	case isTerminalStatus(lifecycle.Status):
		return http.StatusConflict, "cannot send a message to the Worker of a task in a terminal state"
	case s.engine.isSettling(t.ID):
		return http.StatusConflict, "task is wrapping up; cannot send a message to the Worker"
	}
	node, err := t.Store.GetNode(iid)
	if err != nil {
		return http.StatusInternalServerError, err.Error()
	}
	if node == nil {
		if inherited, sourceErr := t.Store.GetNodeWithSources(iid); sourceErr == nil && inherited != nil && inherited.Inherited {
			return http.StatusConflict, "inherited intents are read-only; cannot send a Worker message"
		}
		return http.StatusNotFound, "intent not found"
	}
	if node.Kind != db.KindIntent {
		return http.StatusConflict, "node is not an intent"
	}
	if node.State != "paused" {
		return http.StatusConflict, "only a paused Worker can be sent a message; pause it first"
	}
	assert.That(node.State == "paused", "validated intent node must be paused")
	return 0, ""
}

// sendWorkerMessage continues a paused worker intent with an operator message.
// The server runs the intent on a separate goroutine so pool load does not block it.
func (s *Server) sendWorkerMessage(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad intent id")
		return
	}
	message, requestID, status, msg := decodeWorkerMessageRequest(w, r)
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	if stateStatus, stateMsg := s.validateWorkerMessageState(t, iid); stateStatus != 0 {
		writeErr(w, stateStatus, stateMsg)
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, message)
	if !ok {
		return
	}
	if runErr := s.startDetachedIntent(t, iid, requestID, message, agentMessage); runErr != nil {
		if errors.Is(runErr, db.ErrIntentStateConflict) {
			writeErr(w, http.StatusConflict, runErr.Error())
		} else {
			writeErr(w, http.StatusInternalServerError, runErr.Error())
		}
		return
	}
	assert.That(iid > 0, "accepted intent id must be positive")
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         iid,
		"state":      "running",
		"accepted":   true,
		"request_id": requestID,
	})
}

// startDetachedIntent runs the intent on the server context, because the run
// continues after the HTTP request ends.
func (s *Server) startDetachedIntent(t *Task, iid int64, requestID, message, agentMessage string) error {
	assert.That(s != nil && s.engine != nil && s.ctx != nil, "server engine and context must not be nil")
	return s.engine.runDetachedIntent(s.ctx, t, iid, requestID, message, agentMessage)
}
