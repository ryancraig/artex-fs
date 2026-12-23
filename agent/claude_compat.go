package agent

import (
	"context"
	"iter"
	"strings"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/refusal"
)

// This file changes a request for a Claude model that refuses a setting that
// Lantern sends. Current models refuse a temperature, and some refuse the
// "disabled" and "enabled" thinking types. Without this change, the API
// returns status 400 for the safety judge, titles, compaction and the other
// calls that turn thinking off.

// claudeRules holds the request settings that a Claude model refuses.
type claudeRules struct {
	// dropTemperature removes the temperature from each request.
	dropTemperature bool
	// rewriteOff replaces the "disabled" thinking type with thinkingOff.
	rewriteOff bool
	// thinkingOff is the thinking type that turns thinking off. An empty
	// value omits the thinking field, and the model then thinks adaptively.
	thinkingOff string
	// adaptiveOnly replaces the "enabled" thinking type, which needs a
	// budget that current models refuse, with "adaptive".
	adaptiveOnly bool
}

// newClaudeModels are the model ID prefixes that refuse a temperature and a
// thinking budget. Their requests use adaptive thinking.
func newClaudeModels() []string {
	return []string{"claude-opus-4-7", "claude-opus-4-8", "claude-opus-5", "claude-sonnet-5",
		"claude-haiku-5", "claude-fable-", "claude-mythos-"}
}

// claudeRulesFor returns the rules for model at the reasoning effort of its
// profile. An unknown model gets no rules, so the request does not change.
func claudeRulesFor(model, effort string) claudeRules {
	m := strings.ToLower(strings.TrimSpace(model))
	var r claudeRules
	for _, prefix := range newClaudeModels() {
		if strings.HasPrefix(m, prefix) {
			r.dropTemperature, r.adaptiveOnly = true, true
		}
	}
	highEffort := effort == "xhigh" || effort == "max"
	switch {
	case strings.HasPrefix(m, "claude-sonnet-5-5"):
		// Sonnet 5.5 turns thinking off with between_tools, at effort high or below.
		r.rewriteOff = true
		if !highEffort {
			r.thinkingOff = "between_tools"
		}
	case strings.HasPrefix(m, "claude-opus-5-5"), strings.HasPrefix(m, "claude-fable-"), strings.HasPrefix(m, "claude-mythos-"):
		// These models always think. Omit the field.
		r.rewriteOff = true
	case strings.HasPrefix(m, "claude-opus-5"), strings.HasPrefix(m, "claude-haiku-5-5"):
		// These accept "disabled" only at effort high or below.
		r.rewriteOff = highEffort
	}
	assert.That(!r.rewriteOff || r.thinkingOff != "disabled", "a rewrite must not keep the disabled type")
	return r
}

// thinking returns the thinking type to send for t.
//
// Only Claude Sonnet 5.5, at effort high or below, accepts "between_tools".
// A profile can name it and then change to another model. For that model,
// "between_tools" means the same as "disabled": the turn starts with no
// thinking. Other models return status 400 for it.
func (r claudeRules) thinking(t string) string {
	if t == "between_tools" && r.thinkingOff != "between_tools" {
		t = "disabled"
	}
	switch {
	case t == "disabled" && r.rewriteOff:
		return r.thinkingOff
	case t == "enabled" && r.adaptiveOnly:
		return "adaptive"
	}
	assert.That(t != "disabled" || !r.rewriteOff, "a refused thinking type must not stay")
	return t
}

// claudeCompat changes each request for the rules of its model, and changes a
// declined request into a refusal.Error.
type claudeCompat struct {
	inner llm.Provider
	rules claudeRules
	model string
}

func (c claudeCompat) adjust(req llm.CompletionRequest) llm.CompletionRequest {
	assert.That(c.inner != nil, "the provider must not be nil")
	if c.rules.dropTemperature {
		req.Temperature = nil
	}
	if req.Thinking != "" {
		req.Thinking = c.rules.thinking(req.Thinking)
	}
	assert.That(!c.rules.dropTemperature || req.Temperature == nil, "a refused temperature must not stay")
	return req
}

// Stream sends the changed request. After the event that gives the refusal
// stop reason, it yields a refusal.Error and stops.
func (c claudeCompat) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	assert.That(ctx != nil, "context must not be nil")
	ctx, capture := refusal.WithCapture(ctx)
	inner := c.inner.Stream(ctx, c.adjust(req))
	return func(yield func(llm.StreamEvent, error) bool) { // semscope: allow(NASA-P10-09) iter.Seq2 yield required by llm.Provider
		refused := false
		for ev, err := range inner {
			if !yield(ev, err) || err != nil {
				return
			}
			refused = refused || (ev.Type == llm.SEMessageDelta && ev.StopReason == refusal.StopReason)
		}
		if refused {
			yield(llm.StreamEvent{}, capture.Error(c.model))
		}
	}
}

// Complete sends the changed request. A declined request returns a refusal.Error.
func (c claudeCompat) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	assert.That(ctx != nil, "context must not be nil")
	ctx, capture := refusal.WithCapture(ctx)
	msg, stop, usage, err := c.inner.Complete(ctx, c.adjust(req))
	if err == nil && stop == refusal.StopReason {
		err = capture.Error(c.model)
	}
	return msg, stop, usage, err
}
