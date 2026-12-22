package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/sidequestion"
)

const (
	maxConversationRequestBytes  = 64 << 10
	maxConversationAgentKeyRunes = 120
	maxConversationTitleRunes    = 200
)

func decodeConversationRequest(w http.ResponseWriter, r *http.Request, definition string, value any) bool {
	if err := decodeBody(w, r, maxConversationRequestBytes, definition, value); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return false
	}
	return true
}

// ---------- conversations (chat page) ----------
//
// A conversation is a chat thread for one agent key. It is not part of the
// pentest task graph. Turns run on ChatAgent, and steps go to the
// conversation_activities table. The browser polls ?since=cursor for new steps,
// so a conversation needs no SSE broadcaster.

type conversationListItem struct {
	*db.Conversation
	Running bool `json:"running"`
}

func (s *Server) pgListConversations(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cs, err := pg.ListConversations()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]conversationListItem, 0, len(cs))
	s.chatMu.Lock()
	for _, c := range cs {
		items = append(items, conversationListItem{Conversation: c, Running: s.chatBusy[s.convBusyKey(c.ID)]})
	}
	s.chatMu.Unlock()
	writeJSON(w, 200, map[string]any{"conversations": items})
}

// conversationProfileUsable writes a 400 answer and returns false when the
// conversation cannot use the LLM profile id.
func (s *Server) conversationProfileUsable(w http.ResponseWriter, pg *db.DB, id int64) bool {
	if p, err := pg.ProfileByID(id); err == nil && p != nil && p.Format == "jev" {
		writeErr(w, 400, db.ErrJevProfileJudgeOnly.Error())
		return false
	}
	if _, ok := s.loadProfileConfig(id); !ok {
		writeErr(w, 400, "the specified LLM profile was not found or has no API key set")
		return false
	}
	return true
}

func (s *Server) pgCreateConversation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		AgentKey     string `json:"agent_key"`
		Title        string `json:"title"`
		LLMProfileID *int64 `json:"llm_profile_id"`
	}
	if !decodeConversationRequest(w, r, "#CreateConversationRequest", &req) {
		return
	}
	req.AgentKey = strings.TrimSpace(req.AgentKey)
	if req.AgentKey == "" {
		writeErr(w, 400, "agent_key must not be empty")
		return
	}
	if utf8.RuneCountInString(req.AgentKey) > maxConversationAgentKeyRunes {
		writeErr(w, 400, fmt.Sprintf("agent_key must be at most %d characters", maxConversationAgentKeyRunes))
		return
	}
	a, err := pg.GetAgentByKey(req.AgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeErr(w, 404, "agent not found")
		return
	}
	if req.LLMProfileID != nil && !s.conversationProfileUsable(w, pg, *req.LLMProfileID) {
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "New conversation"
	}
	if utf8.RuneCountInString(title) > maxConversationTitleRunes {
		writeErr(w, 400, fmt.Sprintf("title must be at most %d characters", maxConversationTitleRunes))
		return
	}
	c, err := pg.CreateConversation(req.AgentKey, title, req.LLMProfileID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) pgUpdateConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req struct {
		LLMProfileID *int64 `json:"llm_profile_id"` // null removes the override
	}
	if !decodeConversationRequest(w, r, "#UpdateConversationRequest", &req) {
		return
	}
	if req.LLMProfileID != nil && !s.conversationProfileUsable(w, pg, *req.LLMProfileID) {
		return
	}
	if err := pg.UpdateConversationProfile(c.ID, req.LLMProfileID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// convByID gives the conversation of the {id} path value. It writes 404 if
// the conversation does not exist.
func (s *Server) convByID(w http.ResponseWriter, r *http.Request) (*db.DB, *db.Conversation, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad conversation id")
		return nil, nil, false
	}
	c, err := pg.GetConversation(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, nil, false
	}
	if c == nil {
		writeErr(w, 404, "conversation not found")
		return nil, nil, false
	}
	return pg, c, true
}

func (s *Server) pgRenameConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req struct {
		Title  *string `json:"title"`
		Pinned *bool   `json:"pinned"`
	}
	if !decodeConversationRequest(w, r, "#RenameConversationRequest", &req) {
		return
	}
	if req.Title == nil && req.Pinned == nil {
		writeErr(w, 400, "at least one of title or pinned is required")
		return
	}
	if req.Title != nil {
		title := strings.TrimSpace(*req.Title)
		if title == "" {
			writeErr(w, 400, "title must not be empty")
			return
		}
		if utf8.RuneCountInString(title) > maxConversationTitleRunes {
			writeErr(w, 400, fmt.Sprintf("title must be at most %d characters", maxConversationTitleRunes))
			return
		}
		req.Title = &title
	}
	updated, err := pg.UpdateConversation(c.ID, db.ConversationPatch{Title: req.Title, Pinned: req.Pinned})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if updated == nil {
		writeErr(w, 404, "conversation not found")
		return
	}
	writeJSON(w, 200, updated)
}

func (s *Server) pgDeleteConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	s.cancelConversation(c.ID)
	s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.ConversationID == c.ID })
	if err := pg.DeleteConversation(c.ID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": c.ID})
}

const maxConversationDeleteBatch = 100

type conversationDeleteItem struct {
	ID    int64  `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (s *Server) cancelConversation(id int64) {
	busyKey := s.convBusyKey(id)
	s.chatMu.Lock()
	cancel := s.chatCancel[busyKey]
	s.chatMu.Unlock()
	if cancel != nil {
		cancel(agent.AbortChatStoppedByUser)
	}
}

// pgDeleteConversationsBatch deletes up to 100 selected conversations in one
// database statement. The answer gives each id that does not exist as a
// separate item, so an old list does not hide which conversations it removed.
func (s *Server) pgDeleteConversationsBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var request struct {
		IDs []int64 `json:"ids"`
	}
	if !decodeConversationRequest(w, r, "#DeleteConversationsRequest", &request) {
		return
	}
	ids := make([]int64, 0, len(request.IDs))
	seen := make(map[int64]struct{}, len(request.IDs))
	for _, id := range request.IDs {
		if id <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid conversation id")
			return
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 || len(ids) > maxConversationDeleteBatch {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("number of ids must be 1-%d", maxConversationDeleteBatch))
		return
	}
	for _, id := range ids {
		s.cancelConversation(id)
		s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.ConversationID == id })
	}
	deleted, err := pg.DeleteConversations(ids)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": conversationDeleteItems(ids, deleted)})
}

// conversationDeleteItems gives one answer item for each requested id, in the
// order of the request.
func conversationDeleteItems(ids, deleted []int64) []conversationDeleteItem {
	deletedSet := make(map[int64]struct{}, len(deleted))
	for _, id := range deleted {
		deletedSet[id] = struct{}{}
	}
	items := make([]conversationDeleteItem, 0, len(ids))
	for _, id := range ids {
		_, ok := deletedSet[id]
		item := conversationDeleteItem{ID: id, OK: ok}
		if !ok {
			item.Error = "conversation not found"
		}
		items = append(items, item)
	}
	assert.That(len(items) == len(ids), "each requested id must have one item")
	return items
}

func (s *Server) convBusyKey(id int64) string { return "conv-" + strconv.FormatInt(id, 10) }

// pgConversationMessages gives the steps after ?since=cursor. It also tells
// the client if a turn still runs, so that the client polls again. The items
// have the same shape as the task activity stream, so the frontend uses the
// same transcript code for both.
func (s *Server) pgConversationMessages(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 200)
	s.chatMu.Lock()
	running := s.chatBusy[s.convBusyKey(c.ID)]
	s.chatMu.Unlock()

	// ?since=N gives the steps after id N, from old to new. The live poll and
	// the fetch after a send use it. The cap is large, so a burst of steps
	// stays complete.
	if sv := q.Get("since"); sv != "" {
		since := parseInt64Default(sv, 0)
		items, cursor, err := pg.ConvActivityList(c.ID, since, max(limit, 1000))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor, "running": running, "hasMore": false})
		return
	}

	// History pages go from new to old. Without ?since, the answer is the
	// latest page. With ?before=N, the answer is the page of older steps before
	// id N. When hasMore is false, the client is at the top of the thread.
	before := parseInt64Default(q.Get("before"), 0)
	items, hasMore, err := pg.ConvActivityPage(c.ID, before, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cursor := before
	if n := len(items); n > 0 {
		cursor = items[n-1].ID
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor, "running": running, "hasMore": hasMore})
}

// pgConversationMsgDetail gives the full detail of one step when the client
// asks for it.
func (s *Server) pgConversationMsgDetail(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	seq, ok := pathInt(r, "seq")
	if !ok {
		writeErr(w, 400, "bad seq")
		return
	}
	detail, err := pg.ConvActivityDetail(c.ID, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": detail})
}

// pgStopConversation stops the current run of one conversation. The stop
// button in the chat UI calls it. It cancels only the agent run of this
// session. It does not change the P3 trigger queue, so the next queued fire
// of the agent still starts.
func (s *Server) pgStopConversation(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	cancel := s.chatCancel[busyKey]
	s.chatMu.Unlock()
	if cancel == nil {
		writeJSON(w, 200, map[string]any{"status": "idle"}) // no run to stop
		return
	}
	cancel(agent.AbortChatStoppedByUser)
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// conversationMessageRequest is the body of a message that a person sends to a
// conversation.
type conversationMessageRequest struct {
	Message string `json:"message"`
	// Attachments are the files that the person uploaded. Each path is
	// relative to the work directory of the session.
	Attachments []chatAttachment `json:"attachments,omitempty"`
}

// pgSendConversationMessage keeps the message of the person, then runs the
// agent in the background. The steps go to conversation_activities, and the
// client polls them. A conversation has a maximum of one turn at a time.
func (s *Server) pgSendConversationMessage(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req conversationMessageRequest
	if err := decodeBody(w, r, maxFileBodyBytes, "#ConversationMessageRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" && len(req.Attachments) == 0 {
		writeErr(w, 400, "message must not be empty")
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, msg)
	if !ok {
		return
	}
	// The background run uses the same agent order: the agent binding, then
	// the profile of this conversation, then the global config. So a
	// conversation with a valid LLM works when no global config is active.
	if s.resolveChatAgent(c) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	busyKey := s.convBusyKey(c.ID)
	if !s.markConversationBusy(busyKey) {
		writeErr(w, 409, "this conversation is still processing the previous message, please wait")
		return
	}
	s.saveConversationUserMessage(pg, c, msg, req.Attachments)
	if c.Title == "" || c.Title == "New conversation" || c.Title == "新对话" { // "新对话" is the old default title
		s.titleNewConversation(r.Context(), pg, c, msg, req.Attachments)
	}
	if err := pg.TouchConversation(c.ID); err != nil {
		log.Printf("[conv %d] touch conversation: %v", c.ID, err)
	}

	// The message gets the ABSOLUTE paths of the uploaded files, so that the
	// ChatAgent opens them with its Read and Bash tools. baseDir is the work
	// directory of the session: <workDir>/sessions/conv-<id>/. chatUpload and
	// sessionWorkDir in agent/chat.go use the same directory, because busyKey
	// is "conv-<id>", the session id.
	baseDir := filepath.Join(s.m.dir, "sessions", busyKey)
	s.runConversationContext(r.Context(), c, composeAgentMessage(agentMessage, req.Attachments, baseDir), busyKey, msg)
	writeJSON(w, 202, map[string]any{"status": "accepted"})
}

// markConversationBusy sets the busy mark of a conversation. It returns false
// if a turn of the conversation already runs.
func (s *Server) markConversationBusy(busyKey string) bool {
	assert.That(busyKey != "", "conversation busy key must not be empty")
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	if s.chatBusy[busyKey] {
		return false
	}
	s.chatBusy[busyKey] = true
	return true
}

// saveConversationUserMessage keeps the message of the person and moves the
// conversation to the top. The worker is the agent key and not "user", so the
// transcript keeps one lane without worker chips. The kind "user" shows the
// message as a bubble of a person on the right. With attached files, Detail
// holds a {text, attachments} JSON object, so the transcript shows file
// cards. Without them, Detail holds the full text. Summary is short, so the
// transcript loads Detail to show the full message.
func (s *Server) saveConversationUserMessage(pg *db.DB, c *db.Conversation, msg string, atts []chatAttachment) {
	ua := userActivityWithAttachments(c.AgentKey, msg, atts)
	ua.Summary = firstLine(msg, 200)
	if ua.Detail == "" {
		ua.Detail = msg
	}
	if _, err := pg.AppendConvActivity(c.ID, ua); err != nil {
		log.Printf("[conv %d] append user msg failed: %v", c.ID, err)
	}
}

// titleNewConversation gives a new conversation a title from its first
// message. When the auto title setting is on, a model then writes a better
// title in the background.
func (s *Server) titleNewConversation(ctx context.Context, pg *db.DB, c *db.Conversation, msg string, atts []chatAttachment) {
	title := firstLine(msg, 40)
	if title == "" {
		title = "Attachment message"
	}
	if err := pg.RenameConversation(c.ID, title); err != nil {
		log.Printf("[conv %d] rename conversation: %v", c.ID, err)
	}
	if !s.m.pg.GetBool(db.SettingChatAutoTitle, false) {
		return
	}
	job := autoTitleJob{
		conversationID: c.ID,
		agentKey:       c.AgentKey,
		pinnedProfile:  c.LLMProfileID,
		promptContent:  autoTitlePrompt(msg, atts),
		initialTitle:   title,
	}
	// The title job outlives the request, so it keeps the request values but
	// not its cancel.
	go s.runAutoTitle(context.WithoutCancel(ctx), job)
}

// autoTitleJob holds the data of one background title request.
type autoTitleJob struct {
	conversationID int64
	agentKey       string
	pinnedProfile  *int64
	promptContent  string
	initialTitle   string
}

// autoTitlePrompt gives the text that the title model reads: the message and
// the names of the attached files.
func autoTitlePrompt(msg string, atts []chatAttachment) string {
	var names []string
	for _, attachment := range atts {
		if name := strings.TrimSpace(attachment.Name); name != "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return msg
	}
	promptContent := msg
	if promptContent != "" {
		promptContent += "\n"
	}
	return promptContent + "Attachments: " + strings.Join(names, ", ")
}

// runAutoTitle asks a model for the title of a conversation and keeps it if
// the person did not rename the conversation before.
func (s *Server) runAutoTitle(parent context.Context, job autoTitleJob) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	prov, ok := s.autoTitleProvider(job)
	if !ok {
		log.Printf("[auto-title] conversation %d: no effective profile", job.conversationID)
		return
	}
	generated, err := agent.GenerateAutoTitle(ctx, prov, job.promptContent)
	if err != nil {
		log.Printf("[auto-title] conversation %d: %v", job.conversationID, err)
		return
	}
	if !autoTitleIsUsable(generated) {
		log.Printf("[auto-title] conversation %d: generated title is empty or placeholder", job.conversationID)
		return
	}
	if err := s.m.pg.RenameConversationIfTitle(job.conversationID, generated, job.initialTitle); err != nil {
		log.Printf("[auto-title] conversation %d rename failed: %v", job.conversationID, err)
	}
}

// autoTitleProvider gives the model provider for the title of a conversation.
// It uses the title route of the agent profile, else the active profile.
func (s *Server) autoTitleProvider(job autoTitleJob) (llm.Provider, bool) {
	profileID := s.routedTitleProfile(s.effectiveProfileForAgent(job.agentKey, job.pinnedProfile))
	var prov llm.Provider
	providerOK := false
	if profileID != nil {
		prov, _, providerOK = s.providerForProfile(*profileID)
	}
	if !providerOK {
		if active, activeErr := s.m.pg.ActiveProfile(); activeErr == nil && active != nil {
			profileID = &active.ID
			prov, _, providerOK = s.providerForProfile(active.ID)
		} else if activeErr != nil {
			log.Printf("[auto-title] conversation %d active profile lookup failed: %v", job.conversationID, activeErr)
		}
	}
	return prov, profileID != nil && providerOK && prov != nil
}

// autoTitleMayReplace keeps a later rename of the person. It lets the
// background title replace only the first placeholder or preview title.
func autoTitleMayReplace(current, initial string) bool {
	// "新对话" is the old default title of earlier builds.
	return current == "" || current == "New conversation" || current == "新对话" || current == initial
}

func autoTitleIsUsable(generated string) bool {
	return generated != "" && generated != "New conversation" && generated != "新对话"
}

// runConversation calls runConversationContext with the server context.
// Callers without a context use it.
func (s *Server) runConversation(c *db.Conversation, msg, busyKey string, userMessage ...string) {
	s.runConversationContext(s.ctx, c, msg, busyKey, userMessage...)
}

// runConversationContext runs ONE agent turn of a conversation in a
// background goroutine. Each conversation is independent, so turns of
// different conversations run in parallel. The steps go to
// conversation_activities. The chat HTTP handler and the P3 scheduler use it.
// The end of the run removes the busy mark of busyKey.
func (s *Server) runConversationContext(parent context.Context, c *db.Conversation, msg, busyKey string, userMessage ...string) {
	ctx, cancel := s.conversationRunContext(parent, c.ID, busyKey)
	// Only the handler of a human message gives this value, before it adds
	// the list of attached files. Prompts of the scheduler or of a retest must
	// not show as messages of a person.
	if len(userMessage) == 1 {
		ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: userMessage[0]})
	}
	go s.runConversationTurn(ctx, cancel, c, msg, busyKey)
}

// runConversationSync runs ONE agent turn of a conversation and BLOCKS until
// the run ends and removes the busy mark. The P3 trigger queue calls it
// directly. So the queue waits for the end of the run before it starts the
// next fire of the agent.
func (s *Server) runConversationSync(parent context.Context, c *db.Conversation, msg, busyKey string) {
	ctx, cancel := s.conversationRunContext(parent, c.ID, busyKey)
	s.runConversationTurn(ctx, cancel, c, msg, busyKey)
}

// conversationRunContext gives the context of one run, with its own cancel,
// so that a stop (pgStopConversation) stops only this session. The function
// keeps the cancel under chatMu before the handler returns 202. So an
// immediate stop or delete finds the run, also before its goroutine starts.
func (s *Server) conversationRunContext(parent context.Context, id int64, busyKey string) (context.Context, context.CancelCauseFunc) {
	assert.That(busyKey != "", "conversation busy key must not be empty")
	ctx, cancel := context.WithCancelCause(intercept.WithConvID(s.runParentContext(parent), id))
	s.chatMu.Lock()
	s.chatCancel[busyKey] = cancel
	s.chatMu.Unlock()
	return ctx, cancel
}

// runParentContext gives the parent context of work that outlives the
// request that starts it, such as a conversation run or a task engine. The
// work uses the values and the cancel of the server context. Without a server
// context, the work keeps the values of the caller but not its cancel.
func (s *Server) runParentContext(parent context.Context) context.Context {
	if s.ctx == nil {
		return context.WithoutCancel(parent)
	}
	return s.ctx
}

// conversationTurnResult is the result of one turn. The deferred functions
// that close a review or a retest read it.
type conversationTurnResult struct {
	status string
	reason string
}

func (s *Server) runConversationTurn(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, msg, busyKey string) {
	assert.That(c != nil && c.ID > 0, "conversation must be valid")
	defer s.endConversationRun(cancel, busyKey)
	// Only the first turn runs a historical retest. Later turns can explain the
	// sealed result. The result tool does not overwrite it.
	result := &conversationTurnResult{status: "failed", reason: "agent could not be started"}
	if c.AgentKey == "reporter" {
		manualReview, err := s.isHistoricalFindingReview(ctx, c.ID)
		if err != nil {
			s.failFindingReviewRun(ctx, c.ID, err.Error())
			return
		}
		if manualReview {
			ctx = agent.WithFindingCaseReview(ctx)
		}
		defer s.closeFindingReviewRun(ctx, c.ID, manualReview, result)
	}
	retestID, ok := s.pendingRetestForTurn(ctx, c)
	if !ok {
		return
	}
	if retestID > 0 {
		defer s.closeRetestRun(ctx, retestID, result)
		if !s.startRetestRun(ctx, retestID, result) {
			return
		}
		ctx = s.withRetestTask(ctx, c.ID)
	}
	if ctx.Err() != nil {
		return
	}
	s.chatConversationTurn(ctx, c, msg, result)
}

// endConversationRun cancels the run context and removes the busy mark and
// the cancel of the run.
func (s *Server) endConversationRun(cancel context.CancelCauseFunc, busyKey string) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, busyKey)
	delete(s.chatCancel, busyKey)
	s.chatMu.Unlock()
}

// failFindingReviewRun sets the review run of a conversation to failed. The
// write does not use the cancel of ctx, so it also works after a stop.
func (s *Server) failFindingReviewRun(ctx context.Context, convID int64, reason string) {
	if _, err := s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE finding_case_review_runs SET state='failed',error=$2 WHERE conversation_id=$1`, convID, reason); err != nil {
		log.Printf("[conv %d] fail review run: %v", convID, err)
	}
}

// closeFindingReviewRun sets the state of the running review run of a
// conversation from the result of the turn.
func (s *Server) closeFindingReviewRun(ctx context.Context, convID int64, manualReview bool, result *conversationTurnResult) {
	state := "done"
	reason := ""
	if result.status != "completed" || ctx.Err() != nil {
		state = "failed"
		reason = result.reason
		if ctx.Err() != nil {
			reason = "review was stopped or the service shut down"
		}
	}
	if state == "done" && manualReview {
		if err := s.validateFindingReviewCompletion(ctx, convID); err != nil {
			state, reason = "failed", err.Error()
		}
	}
	if _, err := s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE finding_case_review_runs SET state=$2,error=$3 WHERE conversation_id=$1 AND state='running'`, convID, state, reason); err != nil {
		log.Printf("[conv %d] close review run: %v", convID, err)
	}
}

// pendingRetestForTurn gives the id of the pending retest of a retester
// conversation, or 0 if no retest waits. It returns false when the turn must
// stop.
func (s *Server) pendingRetestForTurn(ctx context.Context, c *db.Conversation) (int64, bool) {
	if c.AgentKey != db.FindingRetestAgentKey {
		return 0, true
	}
	convID := c.ID
	// The read does not use the cancel of the run, so an immediate stop still
	// seals the pending retest.
	r, err := s.m.pg.FindingRetestForConversation(context.WithoutCancel(ctx), convID)
	if err != nil {
		// The seal below needs r.ID, which is not known here. So this code
		// seals the retest by conversation, else the row stays 'pending'.
		log.Printf("[conv %d] load retest: %v", convID, err)
		if err := s.m.pg.FailPendingRetestForConversation(convID, "failed to read the retest state; please start the retest again"); err != nil {
			log.Printf("[conv %d] seal retest: %v", convID, err)
		}
		return 0, false
	}
	if r == nil || r.Status != "pending" {
		return 0, true
	}
	return r.ID, true
}

// startRetestRun sets a pending retest to running. It returns false when the
// turn must stop.
func (s *Server) startRetestRun(ctx context.Context, retestID int64, result *conversationTurnResult) bool {
	if ctx.Err() != nil {
		return false
	}
	started, err := s.m.pg.StartFindingRetest(ctx, retestID)
	if err != nil {
		result.reason = err.Error()
		return false
	}
	return started
}

// closeRetestRun seals a retest with the result of the turn.
func (s *Server) closeRetestRun(ctx context.Context, retestID int64, result *conversationTurnResult) {
	if ctx.Err() != nil {
		result.status, result.reason = "stopped", "retest was stopped or the service shut down"
	}
	s.finishRetest(retestID, result.status, result.reason)
}

// chatConversationTurn runs the chat agent for one turn and keeps the result
// in result.
func (s *Server) chatConversationTurn(ctx context.Context, c *db.Conversation, msg string, result *conversationTurnResult) {
	// The order is the binding of the agent, then the pin of this
	// conversation, then the global config.
	ca := s.resolveChatAgent(c)
	if ca == nil {
		result.reason = s.chatUnavailableReason()
		return
	}
	pg := s.m.pg
	maxTurns := s.agentMaxTurns(c.AgentKey)
	maxDuration := time.Duration(s.agentRunSeconds(c.AgentKey)) * time.Second
	webSearch := false
	if a, err := pg.GetAgentByKey(c.AgentKey); err == nil && a != nil {
		webSearch = a.WebSearch
	}
	sessionID := s.convBusyKey(c.ID) // the "conv-<id>" transcript session
	emit := convActivityEmitter{pg: pg, convID: c.ID}
	// A manual stop cancels ctx, and Chat then writes a clean "manually
	// stopped" step. So this code writes an error step only for a real
	// failure.
	if _, err := ca.Chat(s.withRuntimeHooks(ctx), c.AgentKey, sessionID, msg, maxTurns, maxDuration, webSearch, emit); err != nil {
		result.reason = err.Error()
		if ctx.Err() == nil {
			appendConversationError(pg, c, err)
		}
	} else {
		result.status, result.reason = "completed", ""
	}
	if err := pg.TouchConversation(c.ID); err != nil {
		log.Printf("[conv %d] touch conversation: %v", c.ID, err)
	}
}

// appendConversationError writes an error step to the transcript of a
// conversation.
func appendConversationError(pg *db.DB, c *db.Conversation, err error) {
	if _, appendErr := pg.AppendConvActivity(c.ID, db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
		Summary: "(error: " + err.Error() + ")", Detail: err.Error()}); appendErr != nil {
		log.Printf("[conv %d] append error step: %v", c.ID, appendErr)
	}
}

// triggerBehavior is the cached P3 trigger policy of an agent. The trigger_*
// columns of the agents table hold it. StartTriggeredRun reads it once for
// each fire, so the pump does not read the database while it holds queueMu.
type triggerBehavior struct {
	runMode     string // serial | parallel
	mergeMode   string // by_task | all | none (only for serial: in parallel mode each fire gets its own conversation)
	maxParallel int    // maximum of parallel runs of the agent; <=0 = no limit
}

// readTriggerBehavior reads the policy of an agent. On an error or an
// unknown value, it uses safe defaults (serial / all / 5).
func (s *Server) readTriggerBehavior(agentKey string) triggerBehavior {
	b := triggerBehavior{runMode: "serial", mergeMode: "all", maxParallel: 5}
	if s.m.pg == nil {
		return b
	}
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		return b
	}
	if a.TriggerRunMode == "parallel" {
		b.runMode = "parallel"
	}
	switch a.TriggerMergeMode {
	case "by_task", "all", "none":
		b.mergeMode = a.TriggerMergeMode
	}
	b.maxParallel = a.TriggerMaxParallel
	return b
}

// StartTriggeredRun puts a P3 trigger fire for agentKey in the queue and pumps
// the queue. The policy of the agent sets the number of parallel runs and the
// merge. In serial mode, runs go one at a time, and fires can merge by task,
// all together, or not at all. In parallel mode, each fire runs in its own
// conversation, up to trigger_max_parallel. Different agents always run in
// parallel.
func (s *Server) StartTriggeredRun(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) {
	s.startTriggeredRun(s.ctx, agentKey, title, message, taskID, mergeable, taskDesc, taskGoal, 0)
}

// StartTriggeredRunWithConversation is StartTriggeredRun for a conversation
// that already exists, such as a manual finding review.
func (s *Server) StartTriggeredRunWithConversation(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string, conversationID int64) {
	s.startTriggeredRun(s.ctx, agentKey, title, message, taskID, mergeable, taskDesc, taskGoal, conversationID)
}

func (s *Server) startTriggeredRun(ctx context.Context, agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string, conversationID int64) {
	if s.m.pg == nil || s.chatAgentRef() == nil {
		return
	}
	// A trigger body can be older than a change of the prompts or triggers,
	// if the queue held it over a restart. The retired
	// update_finding_reproduction contract must not go into a new reporter
	// conversation. The function keeps the tool event context after the
	// marker, so the report still has the original finding data.
	if agentKey == "reporter" && strings.Contains(message, "update_finding_reproduction") {
		message = normalizeReporterTriggerMessage(message)
	}
	cfg := s.readTriggerBehavior(agentKey) // read the database BEFORE the lock (never under queueMu)
	s.queueMu.Lock()
	s.triggerCfg[agentKey] = cfg
	s.triggerQ[agentKey] = append(s.triggerQ[agentKey], triggeredRun{conversationID: conversationID, agentKey: agentKey, title: title, message: message, taskID: taskID, taskDesc: taskDesc, taskGoal: taskGoal, mergeable: mergeable})
	s.pumpTriggerQueueLocked(ctx, agentKey)
	s.queueMu.Unlock()
}

func normalizeReporterTriggerMessage(message string) string {
	// The marker must be the same as the tool call trigger context that
	// scheduler.go adds.
	const marker = "[This run was triggered by a tool call]"
	if i := strings.Index(message, marker); i >= 0 {
		return reporterToolCallMessage + message[i:]
	}
	return reporterToolCallMessage
}

// pumpLocked calls pumpTriggerQueueLocked with the server context. Callers
// without a context use it.
func (s *Server) pumpLocked(agentKey string) {
	s.pumpTriggerQueueLocked(s.ctx, agentKey)
}

// pumpTriggerQueueLocked starts queued fires of one agent up to the limit of
// the agent, then returns. The limit is 1 in serial mode and maxParallel in
// parallel mode (<=0 means no limit). Each worker takes the next fire when
// its run ends, so the free slot fills again. The caller holds queueMu.
func (s *Server) pumpTriggerQueueLocked(ctx context.Context, agentKey string) {
	if s.ctx.Err() != nil {
		return
	}
	for item, ok := s.takeTriggerRunLocked(agentKey); ok; item, ok = s.takeTriggerRunLocked(agentKey) {
		go s.runTriggerWorker(ctx, agentKey, item)
	}
}

// triggerRunLimit gives the maximum number of parallel runs for a policy.
func triggerRunLimit(cfg triggerBehavior) int {
	if cfg.runMode != "parallel" {
		return 1
	}
	if cfg.maxParallel <= 0 {
		return math.MaxInt
	}
	return cfg.maxParallel
}

// takeTriggerRunLocked takes the next run of an agent from the queue and
// counts it as active. It returns false when the queue is empty or the agent
// has no free slot. The caller holds queueMu.
func (s *Server) takeTriggerRunLocked(agentKey string) (triggeredRun, bool) {
	cfg := s.triggerCfg[agentKey]
	if s.triggerActive[agentKey] >= triggerRunLimit(cfg) || len(s.triggerQ[agentKey]) == 0 {
		return triggeredRun{}, false
	}
	item := s.nextTriggerRun(agentKey, cfg)
	s.triggerActive[agentKey]++
	return item, true
}

// runTriggerWorker runs fires of one agent until the queue has no fire for
// its slot.
func (s *Server) runTriggerWorker(ctx context.Context, agentKey string, item triggeredRun) {
	for more := true; more; {
		s.runTriggeredRun(ctx, item)
		item, more = s.finishTriggerRun(agentKey)
	}
}

// finishTriggerRun counts the end of one run. When the agent has no active
// run and no queued fire, it removes the maps of the agent. Else it takes the
// next fire for the free slot.
func (s *Server) finishTriggerRun(agentKey string) (triggeredRun, bool) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	s.triggerActive[agentKey]--
	if s.triggerActive[agentKey] <= 0 && len(s.triggerQ[agentKey]) == 0 {
		delete(s.triggerActive, agentKey)
		delete(s.triggerQ, agentKey)
		delete(s.triggerCfg, agentKey)
		return triggeredRun{}, false
	}
	if s.ctx.Err() != nil {
		return triggeredRun{}, false
	}
	return s.takeTriggerRunLocked(agentKey)
}

// nextTriggerRun takes the next run from the queue of the agent. The merge
// mode sets the run:
//
//	parallel / none → the first item, without a merge
//	by_task         → the first item and all queued mergeable fires of the same task, as one run
//	all             → the FULL queue as one run (all tasks and types)
//
// The caller holds queueMu.
func (s *Server) nextTriggerRun(agentKey string, cfg triggerBehavior) triggeredRun {
	q := s.triggerQ[agentKey]
	assert.That(len(q) > 0, "trigger queue must not be empty")
	if q[0].conversationID > 0 || cfg.runMode == "parallel" || cfg.mergeMode == "none" {
		s.triggerQ[agentKey] = q[1:]
		return q[0]
	}
	hasManual := false
	for _, item := range q {
		if item.conversationID > 0 {
			hasManual = true
		}
	}
	if cfg.mergeMode == "all" && !hasManual {
		s.triggerQ[agentKey] = q[:0:0]
		return mergeAllRuns(q)
	}
	// by_task: the first item and the mergeable fires of the same task.
	head := q[0]
	if !head.mergeable || head.taskID == 0 {
		s.triggerQ[agentKey] = q[1:]
		return head
	}
	group := []triggeredRun{head}
	rest := q[:0:0] // keep the other items in order
	for _, it := range q[1:] {
		if it.conversationID == 0 && it.mergeable && it.taskID == head.taskID {
			group = append(group, it)
		} else {
			rest = append(rest, it)
		}
	}
	s.triggerQ[agentKey] = rest
	return mergeTriggeredRuns(group)
}

// taskContextHeader writes the description and goal of a task one time.
// Fires of the same task share this block, so the scheduler does not repeat
// it for each event. Before, a long task goal times N fires made the prompt
// too large. It returns "" for interval or none triggers (taskID==0, no task
// context). The function cuts desc and goal, so one copy also stays small.
func taskContextHeader(taskID int64, desc, goal string) string {
	if desc == "" && goal == "" {
		// No task context: an interval or none fire, or a merged run that has
		// its task headers already and has no values in these fields.
		return ""
	}
	if goal != "" {
		return fmt.Sprintf("[Task #%d %s (goal: %s)]", taskID, trunc(desc, 200), trunc(goal, 500))
	}
	return fmt.Sprintf("[Task #%d %s]", taskID, trunc(desc, 200))
}

// finalTriggerMessage gives the message that the agent gets for a single fire
// (not merged): the task context header, one time, and then the event body.
// Merged runs have their task headers in the message and no taskDesc or
// taskGoal, so the function gives their message without a change.
func finalTriggerMessage(item triggeredRun) string {
	if h := taskContextHeader(item.taskID, item.taskDesc, item.taskGoal); h != "" {
		return h + "\n" + item.message
	}
	return item.message
}

// mergeTriggeredRuns merges some event fires of the same task into one run.
// The run has the shared task context header ONE time and then the event
// body of each fire. So the agent handles the burst of the task in one
// conversation. The long description or goal of the task does not repeat
// for each event.
func mergeTriggeredRuns(items []triggeredRun) triggeredRun {
	assert.That(len(items) > 0, "merge needs at least one run")
	if len(items) == 1 {
		return items[0]
	}
	first := items[0]
	var b strings.Builder
	fmt.Fprintf(&b, "[This session merges task #%d's %d trigger events; handle them together]\n", first.taskID, len(items))
	if h := taskContextHeader(first.taskID, first.taskDesc, first.taskGoal); h != "" {
		fmt.Fprintf(&b, "%s\n", h) // same task, so the task context shows one time
	}
	for i, it := range items {
		fmt.Fprintf(&b, "\n── Trigger %d ──\n%s\n", i+1, it.message)
	}
	return triggeredRun{
		agentKey:  first.agentKey,
		title:     fmt.Sprintf("Merged triggers · task#%d · %d events", first.taskID, len(items)),
		message:   b.String(),
		taskID:    first.taskID,
		mergeable: true,
		// taskDesc and taskGoal stay empty: the message has the header.
	}
}

// mergeAllRuns merges the FULL queued burst into one run
// (merge_mode='all'), for all types. Events go in groups by task. Tasks come
// in the order of their first event, and events keep their order in a task.
// So the context header of each task shows exactly ONE time, also when
// fires of different tasks mix in the queue. The run does not keep the time order across tasks. Event bodies
// have no time stamps, so groups by task are better for the agent.
func mergeAllRuns(items []triggeredRun) triggeredRun {
	assert.That(len(items) > 0, "merge needs at least one run")
	if len(items) == 1 {
		return items[0]
	}
	first := items[0]
	order := []int64{}
	groups := map[int64][]triggeredRun{}
	for _, it := range items {
		if _, seen := groups[it.taskID]; !seen {
			order = append(order, it.taskID)
		}
		groups[it.taskID] = append(groups[it.taskID], it)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[This session merges %d queued trigger events (%d tasks in total); handle them together]\n", len(items), len(order))
	seq := 0
	for _, tid := range order {
		g := groups[tid]
		if h := taskContextHeader(tid, g[0].taskDesc, g[0].taskGoal); h != "" {
			fmt.Fprintf(&b, "\n%s\n", h) // the task context shows one time, also for mixed fires
		}
		for _, it := range g {
			seq++
			fmt.Fprintf(&b, "\n── Trigger %d (task#%d) ──\n%s\n", seq, tid, it.message)
		}
	}
	assert.That(seq == len(items), "the merged run must have each event")
	return triggeredRun{
		agentKey:  first.agentKey,
		title:     fmt.Sprintf("Merged triggers · all · %d events", len(items)),
		message:   b.String(),
		taskID:    first.taskID,
		mergeable: true,
		// taskDesc and taskGoal stay empty: the message has the task headers.
	}
}

// runTriggeredRun makes the conversation for one queued fire, keeps the
// human turn, and runs the turn. It blocks until the run ends. recover stops
// a panic, so the panic does not stop the worker and block the queue of the
// agent.
func (s *Server) runTriggeredRun(ctx context.Context, item triggeredRun) {
	defer s.recoverTriggeredRun(ctx, item)
	c, ok := s.triggeredRunConversation(ctx, item)
	if !ok {
		return
	}
	msg := finalTriggerMessage(item) // add the task context header for a single fire (not merged)
	if _, err := s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: item.agentKey, Kind: "user", Summary: firstLine(msg, 200), Detail: msg}); err != nil {
		log.Printf("[trigger] append msg failed: %v", err)
	}
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	s.runConversationSync(ctx, c, msg, busyKey)
}

// recoverTriggeredRun stops a panic of a triggered run and marks its review
// run as failed. Only a deferred call can use it.
func (s *Server) recoverTriggeredRun(ctx context.Context, item triggeredRun) {
	r := recover()
	if r == nil {
		return
	}
	if item.conversationID > 0 {
		s.failFindingReviewRun(ctx, item.conversationID, fmt.Sprint(r))
	}
	log.Printf("[trigger] run for %s panicked: %v", item.agentKey, r)
}

// triggeredRunConversation gives the conversation of a fire. A fire with a
// conversation id uses that review conversation and sets its review run to
// running. Other fires get a new conversation.
func (s *Server) triggeredRunConversation(ctx context.Context, item triggeredRun) (*db.Conversation, bool) {
	pg := s.m.pg
	var c *db.Conversation
	var err error
	if item.conversationID > 0 {
		c, err = pg.GetConversation(item.conversationID)
		if _, execErr := pg.ExecContext(context.WithoutCancel(ctx), `UPDATE finding_case_review_runs SET state='running' WHERE conversation_id=$1`, item.conversationID); execErr != nil {
			log.Printf("[trigger] start review run of conversation %d: %v", item.conversationID, execErr)
		}
	} else {
		c, err = pg.CreateConversation(item.agentKey, firstLine(item.title, 60), nil)
	}
	if err != nil || c == nil {
		if item.conversationID > 0 {
			s.failFindingReviewRun(ctx, item.conversationID, "review conversation unavailable")
		}
		log.Printf("[trigger] create conversation for %s failed: %v", item.agentKey, err)
		return nil, false
	}
	return c, true
}

// firstLine gives a preview of one line with a maximum length. Summaries use
// it too.
func firstLine(s string, maxRunes int) string {
	assert.That(maxRunes > 0, "preview length must be positive")
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len([]rune(s)) > maxRunes {
		s = string([]rune(s)[:maxRunes]) + "…"
	}
	return s
}
