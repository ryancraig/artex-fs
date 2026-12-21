package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/harness"

	"github.com/infrashift/lantern/internal/assert"
)

type runTrace struct {
	startedAt time.Time
	id        string
	name      string
	input     string
	at        time.Time
	pending   bool
}

func (t *runTrace) start(id, name, input string) {
	assert.That(t != nil, "run trace must not be nil")
	t.id, t.name, t.input, t.at, t.pending = id, name, input, time.Now(), true
	assert.That(t.pending, "started tool trace must be marked pending")
}

func (t *runTrace) done(id string) {
	assert.That(t != nil, "run trace must not be nil")
	if id == t.id {
		t.pending = false
	}
	assert.That(id != t.id || !t.pending, "completed tool trace must clear pending")
}

// terminalText formats a terminal event without final text into a summary and Markdown detail.
func terminalText(ctx context.Context, term *harness.Terminal, tr *runTrace) (summaryText, detailText string) {
	assert.That(ctx != nil && term != nil && tr != nil, "context, terminal event, and trace required")
	reason := term.Reason
	aborted := isAbortedTerminal(ctx, reason)
	sum := buildTerminalSummary(ctx, term, tr, reason, aborted)
	detail := buildTerminalDetail(ctx, term, tr, reason, aborted, sum)
	assert.That(sum != "" && detail != "", "terminal summary and detail must not be empty")
	return sum, detail
}

func isAbortedTerminal(ctx context.Context, reason harness.TerminalReason) bool {
	assert.That(ctx != nil, "context must not be nil")
	if reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools {
		return true
	}
	res := reason == "" && ctx.Err() != nil
	assert.That(!res || reason == "", "context error abort applies only when reason is empty")
	return res
}

func buildTerminalSummary(ctx context.Context, term *harness.Terminal, tr *runTrace, reason harness.TerminalReason, aborted bool) string {
	assert.That(term != nil && tr != nil, "terminal event and trace required")
	if aborted {
		_, short, _, ok := AbortReason(ctx)
		if !ok {
			short = "could not obtain the cancellation cause"
		}
		stage := "execution"
		switch reason {
		case harness.ReasonAbortedStreaming:
			stage = "the model output stage"
		case harness.ReasonAbortedTools:
			stage = "the tool execution stage"
		}
		return "(Run interrupted: " + short + "; stopped during " + stage + progressSuffix(term, tr) + "; incomplete)"
	}
	if reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout {
		return "(Reached the run budget limit (" + string(reason) + "); wrapped up and wrote back facts" + progressSuffix(term, tr) + "; no text summary for this run)"
	}
	hint := terminalReasonHint(reason)
	out := "(No text summary, terminal state " + terminalReasonLabel(reason) + ": " + firstLine(hint, 80) + ")"
	assert.That(out != "", "terminal summary must not be empty")
	return out
}

func buildTerminalDetail(ctx context.Context, term *harness.Terminal, tr *runTrace, reason harness.TerminalReason, aborted bool, sum string) string {
	assert.That(term != nil && tr != nil, "terminal event and trace required")
	var b strings.Builder
	b.WriteString(sum)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "- **Terminal state**: `%s` - %s\n", terminalReasonLabel(reason), terminalReasonHint(reason))
	if aborted {
		writeAbortCauseLine(ctx, &b)
	}
	if term.Err != nil {
		fmt.Fprintf(&b, "- **Underlying error**: `%v`\n", term.Err)
	}
	if aborted && strings.TrimSpace(term.Text) != "" {
		b.WriteString("- **Partial output generated before cancellation**:\n\n")
		b.WriteString(term.Text)
		b.WriteString("\n\n")
	}
	writeTerminalStats(&b, term, tr)
	out := b.String()
	assert.That(strings.HasPrefix(out, sum), "terminal detail must begin with summary")
	return out
}

func writeAbortCauseLine(ctx context.Context, b *strings.Builder) {
	assert.That(b != nil && ctx != nil, "builder and context required")
	before := b.Len()
	if code, _, why, ok := AbortReason(ctx); ok {
		fmt.Fprintf(b, "- **Interruption cause** (`%s`): %s\n", code, why)
		assert.That(b.Len() > before, "abort cause line must append text")
		return
	}
	b.WriteString("- **Interruption cause**: unavailable; the canceller may not have attached a named cause via context.WithCancelCause\n")
	assert.That(b.Len() > before, "fallback abort cause line must append text")
}

func writeTerminalStats(b *strings.Builder, term *harness.Terminal, tr *runTrace) {
	assert.That(b != nil && term != nil && tr != nil, "builder, terminal event, and trace required")
	before := b.Len()
	if term.Turns > 0 {
		fmt.Fprintf(b, "- **Executed**: %d model turns\n", term.Turns)
	}
	if !tr.startedAt.IsZero() {
		fmt.Fprintf(b, "- **Run duration**: %s\n", roundDur(time.Since(tr.startedAt)))
	}
	if u := term.Usage; u.InputTokens+u.OutputTokens+u.CacheReadTokens+u.CacheWriteTokens > 0 {
		fmt.Fprintf(b, "- **Cumulative tokens**: input %d / output %d / cache read %d / cache write %d\n",
			u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens)
	}
	switch {
	case tr.name == "":
		b.WriteString("- **Tool calls**: this run ended before issuing any tool call\n")
	case tr.pending:
		fmt.Fprintf(b, "- **Tool running at interruption**: `%s` (ran for %s, **no result returned**)\n\n  ```json\n  %s\n  ```\n",
			tr.name, roundDur(time.Since(tr.at)), firstLine(tr.input, 300))
	default:
		fmt.Fprintf(b, "- **Last tool before interruption**: `%s` (returned normally)\n", tr.name)
	}
	assert.That(b.Len() > before, "terminal stats must append text")
}

func terminalReasonLabel(reason harness.TerminalReason) string {
	if reason == "" {
		return "context_canceled"
	}
	out := string(reason)
	assert.That(out != "", "terminal reason label must not be empty")
	return out
}

func terminalReasonHint(reason harness.TerminalReason) string {
	switch reason {
	case harness.ReasonCompleted:
		return "The model ended this run normally but left no text summary; the facts and assets are whatever this run's tool call records show"
	case harness.ReasonMaxTurns:
		return "Step limit reached (MaxTurns): the SDK ran the wrap-up and wrote back facts and assets; the intent is marked exhausted so the Planner can continue in a different direction, rather than being treated as a failure"
	case harness.ReasonTimeout:
		return "Per-run wall-clock budget reached (MaxDuration): when time is up the running tool is interrupted and wrap-up starts in place, writing back the facts and assets identified so far; the intent is marked exhausted"
	case harness.ReasonModelError:
		return "The model or API call failed (network, auth, rate limiting, provider 5xx, etc.); once retries are used up the intent is marked blocked - a transport-level failure means this intent was barely explored for real; inspect its execution (get_worker_trace) before deciding whether to re-dispatch it or try another approach"
	case harness.ReasonBlockingLimit:
		return "Context length hit the hard limit and the request was blocked before it was sent; narrow the intent's granularity or compress tool results"
	case harness.ReasonPromptTooLong:
		return "The prompt is too long and the context-compaction retries are used up; the run cannot continue"
	case harness.ReasonImageError:
		return "The current model does not support this turn's multimodal content; switch to a vision-capable model or keep tools from returning images"
	case harness.ReasonStopHookPrevented:
		return "The Stop hook prevented this turn from ending and the run could not continue afterwards; check whether the task's Guard rules are too strict"
	case harness.ReasonHookStopped:
		return "A tool or hook deliberately stopped further execution, e.g. an out-of-scope target or a forbidden command; check the intercept note in the last tool_result"
	case harness.ReasonAbortedStreaming:
		return "The run was cancelled while the model output was streaming"
	case harness.ReasonAbortedTools:
		return "The run was cancelled during tool execution"
	case "":
		return "The run's context was cancelled, but no Terminal event was produced underneath"
	default:
		assert.That(reason != "", "unknown terminal reason must be non-empty")
		return "Unknown terminal state; the harness may have added a new TerminalReason - please extend terminalReasonHint"
	}
}

func progressSuffix(term *harness.Terminal, tr *runTrace) string {
	assert.That(term != nil && tr != nil, "terminal event and trace required")
	var parts []string
	if term.Turns > 0 {
		parts = append(parts, fmt.Sprintf("%d turns", term.Turns))
	}
	if !tr.startedAt.IsZero() {
		parts = append(parts, roundDur(time.Since(tr.startedAt)))
	}
	if len(parts) == 0 {
		return ""
	}
	out := ", ran " + strings.Join(parts, " / ")
	assert.That(strings.HasPrefix(out, ", ran "), "progress suffix prefix mismatch")
	return out
}

func roundDur(d time.Duration) string {
	var out string
	switch {
	case d < time.Minute:
		out = d.Round(100 * time.Millisecond).String()
	case d < time.Hour:
		out = d.Round(time.Second).String()
	default:
		out = d.Round(time.Minute).String()
	}
	assert.That(out != "", "formatted duration must not be empty")
	return out
}
