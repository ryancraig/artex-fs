package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
)

// mainSessions lists the task's main-agent conversation segments (newest-first) and
// the current one. The frontend renders these as switchable sessions under Main agent.
func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq // newest-first
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

// newMainSession starts a fresh main-agent conversation segment. Only the segment
// counter advances. The exploration graph, assets and goal of the task stay as they
// are. So the main agent continues over the same task with a clean transcript.
func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot start a new session")
		return
	}
	m, err := t.Store.NewMainSession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

// chatRequest is the body of a main-agent chat turn.
type chatRequest struct {
	Message     string           `json:"message"`
	Attachments []chatAttachment `json:"attachments,omitempty"` // files uploaded via method 1 (paths relative to the task work dir)
	Seg         *int             `json:"seg,omitempty"`         // target main-session segment; default = the newest segment
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot send new messages")
		return
	}
	// Note: a paused task does not block main-agent chat. The control session of
	// the main agent does not depend on the planner and worker pause. So chat can
	// continue during a pause. A pause only aborts the round in progress; see control().
	var req chatRequest
	if err := decodeBody(w, r, maxFileBodyBytes, "#ChatRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	ctx, cancel, msg := s.beginTaskChat(r.Context(), t.ID, req.Message)
	if msg != "" {
		writeErr(w, 409, msg)
		return
	}
	segPtr := s.chatTurnSegment(t, req.Seg)

	// Persist + broadcast the human turn so the main agent's control session
	// survives page reloads and updates live. The conversation lives in the activity
	// stream as worker="mainagent" (the per-task activity table, replayed via SSE).
	// With attachments, the Detail of the activity has {text, attachments}, so the
	// transcript shows file cards.
	humanTurn := userActivityWithAttachments("mainagent", req.Message, req.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	var ma *agent.MainAgent
	if s.taskRuntimeAvailable(t, "mainagent") {
		ma = s.agentsForTask(t).main
	}
	if ma != nil {
		// Run the agent on a cancellable context for each turn (NOT r.Context()). A
		// turn can take minutes (multi-tool loop). A bond to the request lifecycle let
		// a page reload or proxy timeout cancel it mid-run ("context canceled"). The
		// steps and the final answer stream back live via SSE (worker="mainagent"). So
		// the handler returns immediately, and the browser never holds the request.
		go s.runMainChatTurn(ctx, cancel, t, ma, agentMessage, req.Attachments, segPtr)
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	reply := s.fallbackChat(t, req.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	s.finishTaskChat(t.ID, cancel)
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

// beginTaskChat marks the chat of the task busy and returns the context of the
// turn. It returns a message when the task is in a delete or already has a turn.
// The admit step is in series with the chat cancel of a delete. Each chat turn,
// also a rule-mode turn, becomes busy before its first activity or file write.
// If the delete wins the race, the second barrier check rejects this request.
func (s *Server) beginTaskChat(parent context.Context, taskID, message string) (ctx context.Context, cancel context.CancelCauseFunc, msg string) {
	assert.That(s != nil && s.ctx != nil, "server and server context must not be nil")
	assert.That(taskID != "", "task id must not be empty")
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	if s.engine.IsDeleting(taskID) {
		return nil, nil, "task is being deleted; cannot send new messages"
	}
	if s.chatBusy[taskID] {
		return nil, nil, "the main agent is still processing the previous message, please wait"
	}
	// A turn outlives the request: it runs on the server context.
	ctx, cancel = context.WithCancelCause(s.runParentContext(parent))
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: message})
	s.chatBusy[taskID] = true
	s.chatCancel[taskID] = cancel
	return ctx, cancel, ""
}

// chatTurnSegment returns the main-agent segment of the turn. The turn belongs to
// the segment where the user chats (each segment is interactive, like the
// top-level chat conversations). Each mainagent row gets it, so the transcript
// and activity of this turn go to that segment. A request with no seg (older
// clients) uses the newest segment.
func (s *Server) chatTurnSegment(t *Task, seg *int) *int {
	assert.That(s != nil && t != nil, "server and task must not be nil")
	mainSeg := 0
	if seg != nil && *seg >= 0 {
		mainSeg = *seg
	} else {
		var err error
		mainSeg, err = t.Store.CurrentMainSeg()
		if err != nil {
			log.Printf("[chat] task %s: read current main segment: %v", strconv.Quote(t.ID), err)
		}
	}
	return &mainSeg
}

// runMainChatTurn runs one main-agent turn in the background and releases the
// chat of the task at the end.
func (s *Server) runMainChatTurn(ctx context.Context, cancel context.CancelCauseFunc, t *Task, ma *agent.MainAgent, agentMessage string, attachments []chatAttachment, segPtr *int) {
	assert.That(s != nil && t != nil && ma != nil && segPtr != nil, "chat turn inputs must not be nil")
	defer s.finishTaskChat(t.ID, cancel)
	// Emit each step (thinking/tool_use/tool_result/text/result), so the main agent
	// session shows its work live, like worker/planner. The final answer is the
	// captured "result" step. A separate reply emit can duplicate it.
	maTaskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		log.Printf("[chat] task %s: parse task id: %v", strconv.Quote(t.ID), err)
	}
	cb := agent.MainChatCallbacks{
		Emit:       mainChatEmitter{e: s.engine, t: t, seg: segPtr},
		Notify:     taskNotifier{t: t},
		Resume:     mainTaskResumer{s: s, t: t},
		NotifyGoal: taskNotifier{t: t},
		NotifyHint: taskNotifier{t: t},
	}
	// Append the list of uploaded attachments' ABSOLUTE paths to the message sent to the
	// agent, which then opens the files with Read/Bash. taskDir = the agent's work dir
	// (CWD), consistent with where chatUpload writes and with ensureRunDir.
	taskDir := filepath.Join(s.m.dir, "tasks", t.ID)
	agentMsg := composeAgentMessage(agentMessage, attachments, taskDir)
	s.engine.BeginLLMCall(t.ID)
	_, err = ma.Chat(s.withRuntimeHooks(ctx), maTaskID, *segPtr, s.m.Assets(), t.Store, t.Goal, agentMsg, cb)
	s.engine.EndLLMCall(t.ID)
	if err != nil && ctx.Err() == nil {
		s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "(main agent error: " + err.Error() + ")", MainSeg: segPtr})
	}
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	assert.That(s != nil && cause != nil, "server and cancel cause must not be nil")
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if cancel != nil {
		cancel(cause)
	}
	s.chatMu.Unlock()
	return cancel != nil
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	assert.That(s != nil && cancel != nil, "server and cancel func must not be nil")
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	s.chatMu.Unlock()
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy, because a tool or LLM call can run
// for minutes and emit no intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn. The planner and the
// workers continue to run. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat is the human control handler with no LLM: simple commands and a
// summary of the current state. The Chinese prefixes "意图"/"提示" stay as input
// aliases of "intent"/"hint".
func (s *Server) fallbackChat(t *Task, msg string) string {
	assert.That(s != nil && t != nil && t.Store != nil, "server and task store must not be nil")
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(m, "意图") || strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "意图"), "intent"))
		if _, err := t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human"); err != nil {
			log.Printf("[chat] task %s: add intent: %v", strconv.Quote(t.ID), err)
		}
		return "Injected a high-priority intent: " + text
	case strings.HasPrefix(m, "提示") || strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "提示"), "hint"))
		if _, err := t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil); err != nil {
			log.Printf("[chat] task %s: add hint: %v", strconv.Quote(t.ID), err)
		}
		return "Hint recorded; the Planner will read it next time: " + text
	default:
		return s.fallbackChatSummary(t)
	}
}

// fallbackChatSummary returns the rule-mode summary of the assets, the open
// intents and the findings of the task. It logs a failed count and uses zero.
func (s *Server) fallbackChatSummary(t *Task) string {
	assert.That(s != nil && t != nil && t.Store != nil, "server and task store must not be nil")
	assetCounts, err := s.m.Assets().CountsByType()
	if err != nil {
		log.Printf("[chat] task %s: count assets: %v", strconv.Quote(t.ID), err)
	}
	assets := 0
	for _, c := range assetCounts {
		assets += c
	}
	fnd, err := t.Store.ListByKind(db.KindFinding, 1000)
	if err != nil {
		log.Printf("[chat] task %s: list findings: %v", strconv.Quote(t.ID), err)
	}
	fr, err := t.Store.Frontier(1000)
	if err != nil {
		log.Printf("[chat] task %s: read frontier: %v", strconv.Quote(t.ID), err)
	}
	return fmt.Sprintf("(Rule mode, no LLM configured) Current situation: %d assets, %d unclaimed intents, %d confirmed findings.\nAvailable commands: inject an intent with \"intent ...\", give the Planner a hint with \"hint ...\".", assets, len(fr), len(fnd))
}
