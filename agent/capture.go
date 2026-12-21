package agent

import (
	"context"
	"log"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/sidequestion"
)

// captureRun runs one prompt on a new session and emits coalesced activity records.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit ActivityEmitter) (string, harness.TerminalReason, error) {
	assert.That(ctx != nil, "context must not be nil")
	s := newAgentSession(opts)
	assert.That(s != nil, "created agent session must not be nil")
	defer func() {
		if closeErr := s.Close(); closeErr != nil {
			log.Printf("[agent] close session: %v", closeErr)
		}
	}()
	return captureRunSession(ctx, s, input, emit)
}

// captureRunSession runs one prompt on an active session so callers can reuse
// chat history across multiple prompts.
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit ActivityEmitter) (string, harness.TerminalReason, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(s != nil, "session must not be nil")
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()

	st := &captureState{
		ctx:        ctx,
		emit:       emit,
		auditTrace: auditTrace,
		toolNames:  map[string]string{},
		lastTool:   &runTrace{startedAt: time.Now()},
	}
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			return st.handleStreamError(err)
		}
		st.handleEvent(ev)
	}
	st.flush()
	assert.That(st.tbuf.Len() == 0, "text buffer must be empty after flush")
	return st.finalText, st.reason, st.rerr
}

type captureState struct {
	ctx        context.Context
	emit       ActivityEmitter
	auditTrace *intercept.Trace
	toolNames  map[string]string
	tbuf       strings.Builder
	tkind      string
	lastTool   *runTrace
	lastUsage  *llm.Usage
	finalText  string
	reason     harness.TerminalReason
	rerr       error
}

func (st *captureState) record(r db.Activity) {
	assert.That(st != nil, "capture state must not be nil")
	assert.That(st.auditTrace != nil, "capture audit trace must not be nil")
	assert.That(r.Kind != "", "activity kind must not be empty")
	if r.Kind == "text" || r.Kind == "tool_result" {
		st.auditTrace.Append(db.InterceptContextEntry{
			Kind:      r.Kind,
			Tool:      r.Tool,
			ToolUseID: r.ToolUseID,
			Text:      r.Detail,
			IsError:   r.IsError,
		})
	}
	if st.emit != nil {
		st.emit.Emit(r)
	}
}

func (st *captureState) flush() {
	assert.That(st != nil, "capture state must not be nil")
	if st.tbuf.Len() == 0 {
		return
	}
	text := strings.TrimSpace(st.tbuf.String())
	kind := st.tkind
	st.tbuf.Reset()
	st.tkind = ""
	if text != "" {
		st.record(db.Activity{Kind: kind, Summary: firstLine(text, 200), Detail: text})
	}
	assert.That(st.tbuf.Len() == 0 && st.tkind == "", "flush must reset text buffer and kind")
}

func (st *captureState) addDelta(kind, text string) {
	assert.That(st != nil, "capture state must not be nil")
	assert.That(kind != "", "delta kind must not be empty")
	if text == "" {
		return
	}
	if st.tkind != "" && st.tkind != kind {
		st.flush()
	}
	st.tkind = kind
	st.tbuf.WriteString(text)
	assert.That(st.tkind == kind, "delta kind mismatch")
	assert.That(st.tbuf.Len() > 0, "delta buffer must not be empty")
}

func (st *captureState) handleStreamError(err error) (string, harness.TerminalReason, error) {
	assert.That(st != nil, "capture state must not be nil")
	assert.That(err != nil, "stream error must not be nil")
	st.flush()
	assert.That(st.tbuf.Len() == 0, "buffer must be empty before recording stream error")
	if st.ctx.Err() != nil {
		sum, detail := terminalText(st.ctx, &harness.Terminal{Reason: st.reason, Err: st.ctx.Err()}, st.lastTool)
		st.record(activityWithUsage(db.Activity{Kind: "result", Summary: firstLine(sum, 400), Detail: detail}, st.lastUsage))
		return st.finalText, st.reason, st.ctx.Err()
	}
	st.record(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: "Execution error: " + err.Error(), Detail: err.Error()}, st.lastUsage))
	return st.finalText, st.reason, err
}

func (st *captureState) handleEvent(ev harness.Event) {
	assert.That(st != nil, "capture state must not be nil")
	assert.That(st.auditTrace != nil, "capture audit trace must not be nil")
	switch ev.Kind {
	case harness.KindToolUse:
		st.handleToolUse(ev.ToolUse)
	case harness.KindToolResult:
		st.handleToolResult(ev.ToolResult)
	case harness.KindText:
		st.addDelta("text", ev.Text)
	case harness.KindThinking:
		st.addDelta("thinking", ev.Text)
	case harness.KindUsage:
		st.handleUsage(ev.Usage)
	case harness.KindResult:
		st.handleResult(ev.Terminal)
	}
}

func (st *captureState) handleToolUse(tu *llm.ContentBlock) {
	assert.That(st != nil, "capture state must not be nil")
	if tu == nil {
		return
	}
	st.flush()
	st.toolNames[tu.ID] = tu.Name
	in := string(tu.Input)
	st.lastTool.start(tu.ID, tu.Name, in)
	st.auditTrace.Start(tu.ID, tu.Name, tu.Input)
	st.record(db.Activity{
		Kind:      "tool_use",
		Tool:      tu.Name,
		ToolUseID: tu.ID,
		Summary:   tu.Name + " " + firstLine(in, 200),
		Detail:    in,
	})
	assert.That(st.toolNames[tu.ID] == tu.Name, "tool name index mismatch")
}

func (st *captureState) handleToolResult(tr *llm.ContentBlock) {
	assert.That(st != nil, "capture state must not be nil")
	if tr == nil {
		return
	}
	st.flush()
	out := blocksText(tr.Content)
	st.lastTool.done(tr.ToolUseID)
	st.auditTrace.Complete(tr.ToolUseID, out, tr.IsError)
	st.record(db.Activity{
		Kind:      "tool_result",
		Tool:      st.toolNames[tr.ToolUseID],
		ToolUseID: tr.ToolUseID,
		IsError:   tr.IsError,
		Summary:   firstLine(out, 200),
		Detail:    out,
	})
	assert.That(st.tbuf.Len() == 0, "buffer must be flushed on tool result")
}

func (st *captureState) handleUsage(usage *llm.Usage) {
	assert.That(st != nil, "capture state must not be nil")
	if usage == nil {
		return
	}
	// Do not flush buffered text here so KindResult can deduplicate final output.
	u := *usage
	st.lastUsage = &u
	st.record(db.Activity{
		Kind:             "usage",
		InputTokens:      &u.InputTokens,
		OutputTokens:     &u.OutputTokens,
		CacheReadTokens:  &u.CacheReadTokens,
		CacheWriteTokens: &u.CacheWriteTokens,
	})
	assert.That(st.lastUsage != nil, "recorded usage must be cached")
}

func (st *captureState) handleResult(term *harness.Terminal) {
	assert.That(st != nil, "capture state must not be nil")
	if term == nil {
		return
	}
	if term.Reason != harness.ReasonAbortedStreaming {
		sidequestion.Finish(st.ctx, term.Messages)
	}
	st.finalText = term.Text
	st.reason = term.Reason
	if st.tkind == "text" && strings.TrimSpace(st.tbuf.String()) == strings.TrimSpace(term.Text) {
		st.tbuf.Reset()
		st.tkind = ""
	}
	st.flush()
	sum, detail := term.Text, term.Text
	if sum == "" || term.Reason == harness.ReasonAbortedTools || term.Reason == harness.ReasonAbortedStreaming {
		sum, detail = terminalText(st.ctx, term, st.lastTool)
	}
	u := term.Usage
	st.record(db.Activity{
		Kind:             "result",
		IsError:          term.Err != nil,
		Summary:          firstLine(sum, 400),
		Detail:           detail,
		InputTokens:      &u.InputTokens,
		OutputTokens:     &u.OutputTokens,
		CacheReadTokens:  &u.CacheReadTokens,
		CacheWriteTokens: &u.CacheWriteTokens,
	})
	if term.Err != nil {
		st.rerr = term.Err
	}
	assert.That(st.tbuf.Len() == 0, "buffer must be empty after terminal result")
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.InputTokens
	activity.OutputTokens = &u.OutputTokens
	activity.CacheReadTokens = &u.CacheReadTokens
	activity.CacheWriteTokens = &u.CacheWriteTokens
	assert.That(activity.InputTokens != nil && activity.OutputTokens != nil, "usage pointers must be attached")
	return activity
}

func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	out := b.String()
	assert.That(len(out) == b.Len(), "block text byte count mismatch")
	return out
}

func firstLine(s string, maxLen int) string {
	assert.That(maxLen >= 0, "max preview runes must be non-negative")
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > maxLen {
		s = string([]rune(s)[:maxLen]) + "…"
	}
	assert.That(!strings.ContainsRune(s, '\n'), "preview must not contain newlines")
	return s
}

// approvalHistory extracts visible text, tool calls, and tool results for audit context.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	assert.That(len(messages) > 0 || len(entries) == 0, "empty messages must yield empty approval history")
	return entries
}
