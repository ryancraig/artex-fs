package server

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// These tests detect and continue empty turns (thinking only, no text and no tool calls); see steerHooks.Stop.

func assistantThinking(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: text, Signature: "sig"},
	}}
}

func TestIsThinkingOnlyTurn(t *testing.T) {
	toolUse := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: "scan the ports first"},
		{Type: llm.BlockToolUse, ID: "t1", Name: "run_nuclei"},
	}}
	cases := []struct {
		name string
		msgs []llm.Message
		want bool
	}{
		{"thinking only", []llm.Message{llm.UserText("start"), assistantThinking("let me think")}, true},
		{"thinking + tool", []llm.Message{llm.UserText("start"), toolUse}, false},
		{"thinking + text", []llm.Message{assistantThinking("let me think"), {
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "x"}, llm.TextBlock("conclusion")},
		}}, false},
		{"text is whitespace only", []llm.Message{{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "x"}, llm.TextBlock("  \n ")},
		}}, true},
		{"completely empty assistant turn", []llm.Message{{Role: llm.RoleAssistant}}, true},
		// A tool result has the user role; the check must walk back to the assistant message before it rather than misjudge the nearest message.
		{"last message is a tool result", []llm.Message{toolUse, {
			Role:    llm.RoleUser,
			Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "t1"}},
		}}, false},
		{"no assistant message", []llm.Message{llm.UserText("start")}, false},
		{"empty history", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isThinkingOnlyTurn(c.msgs); got != c.want {
				t.Fatalf("isThinkingOnlyTurn = %v, want %v", got, c.want)
			}
		})
	}
}

// fakeHooks is a programmable inner HookRunner used to verify that steerHooks respects the inner runner's decisions.
type fakeHooks struct {
	prevent  bool
	blocking []string
	msg      string
}

func (f fakeHooks) PreToolUse(context.Context, string, []byte) (block bool, reason string, rewritten []byte) {
	return false, "", nil
}
func (f fakeHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (f fakeHooks) Stop(context.Context, []llm.Message) (prevent bool, blocking []string, msg string) {
	return f.prevent, f.blocking, f.msg
}

func TestSteerHooksStopNudgesEmptyTurn(t *testing.T) {
	empty := []llm.Message{assistantThinking("I should enumerate subdomains first")}

	t.Run("empty turn injects a continuation instruction", func(t *testing.T) {
		h := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges, label: "worker-1 · #1"}
		prevent, blocking, _ := h.Stop(context.Background(), empty)
		if prevent {
			t.Fatal("an empty turn must not hard-stop")
		}
		if len(blocking) != 1 || blocking[0] != emptyTurnNudge {
			t.Fatalf("blocking = %v, want [emptyTurnNudge]", blocking)
		}
	})

	t.Run("no intervention when there is text or a tool call", steerHooksIgnoreNormalTurn)

	t.Run("lets the run finish once the limit is reached", func(t *testing.T) {
		steerHooksStopAtLimit(t, empty)
	})

	// "Empty response retry count" set to -1 = this layer is off; emptyTurnNudgeLimit resolves to 0.
	t.Run("no intervention when disabled by config", func(t *testing.T) {
		h := steerHooks{nudges: &atomic.Int64{}, limit: 0}
		if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
			t.Fatalf("still injecting although disabled: %v", blocking)
		}
	})

	t.Run("does not stack when inner decides to hard-stop", func(t *testing.T) {
		steerHooksYieldToInnerHardStop(t, empty)
	})

	t.Run("does not stack when inner already wants to continue", func(t *testing.T) {
		h := steerHooks{inner: fakeHooks{blocking: []string{"guard continuation reason"}}, nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
		_, blocking, _ := h.Stop(context.Background(), empty)
		if len(blocking) != 1 || blocking[0] != "guard continuation reason" {
			t.Fatalf("inner continuation message was rewritten: %v", blocking)
		}
	})

	t.Run("behaviour unchanged when no counter is installed", func(t *testing.T) {
		h := steerHooks{limit: defaultEmptyTurnNudges} // e.g. some future call site forgets to pass nudges
		if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
			t.Fatalf("must not inject without a counter: %v", blocking)
		}
	})
}

// steerHooksIgnoreNormalTurn checks that a turn with text does not get a
// nudge and does not use the quota.
func steerHooksIgnoreNormalTurn(t *testing.T) {
	h := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
	normal := []llm.Message{{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("Scan finished, no open ports found")},
	}}
	if _, blocking, _ := h.Stop(context.Background(), normal); blocking != nil {
		t.Fatalf("a normal finish was misjudged as an empty turn: %v", blocking)
	}
	if n := h.nudges.Load(); n != 0 {
		t.Fatalf("must not count when not intervening, got %d", n)
	}
}

// steerHooksStopAtLimit checks that the hooks stop the nudges after the run uses
// all of the quota.
func steerHooksStopAtLimit(t *testing.T, empty []llm.Message) {
	const limit = 5 // the user set the "empty response retry count" to 5
	h := steerHooks{nudges: &atomic.Int64{}, limit: limit}
	for i := 1; i <= limit; i++ {
		if _, blocking, _ := h.Stop(context.Background(), empty); len(blocking) != 1 {
			t.Fatalf("attempt %d should still be within the quota, blocking = %v", i, blocking)
		}
	}
	if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
		t.Fatalf("still injecting beyond the limit: %v", blocking)
	}
}

// steerHooksYieldToInnerHardStop checks that a hard stop of the inner runner
// stays as it is and does not use the quota.
func steerHooksYieldToInnerHardStop(t *testing.T, empty []llm.Message) {
	h := steerHooks{inner: fakeHooks{prevent: true, msg: "guard refuses to finish"}, nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
	prevent, blocking, msg := h.Stop(context.Background(), empty)
	if !prevent || msg != "guard refuses to finish" || blocking != nil {
		t.Fatalf("inner hard-stop was rewritten: prevent=%v blocking=%v msg=%q", prevent, blocking, msg)
	}
	if n := h.nudges.Load(); n != 0 {
		t.Fatalf("must not consume quota when yielding to inner, got %d", n)
	}
}
