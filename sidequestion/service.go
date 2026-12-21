package sidequestion

import (
	"context"
	"errors"
	"strings"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/assert"
)

// Service executes independent side questions without tools or failover chains.
type Service struct{ Provider llm.Provider }

// Answer holds the model text, token counts, and whether the model asked for a tool call.
type Answer struct {
	Text    string
	Usage   llm.Usage
	ToolUse bool
}

// AnswerObserver receives partial Answer snapshots during streaming responses.
type AnswerObserver interface {
	OnAnswer(Answer)
}

// Answer runs a single side-question model call in stream or sync mode.
func (s Service) Answer(ctx context.Context, req llm.CompletionRequest, streaming bool, observer AnswerObserver) (out Answer, err error) {
	assert.That(ctx != nil && s.Provider != nil, "context and provider must not be nil")
	assert.That(req.MaxTokens >= 0, "max tokens must be non-negative")
	if streaming {
		out, err = s.answerStream(ctx, req, observer)
	} else {
		var msg llm.Message
		msg, _, out.Usage, err = s.Provider.Complete(ctx, req)
		out.Text, out.ToolUse = msg.Text(), len(msg.ToolUses()) > 0
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil && strings.TrimSpace(out.Text) == "" {
		if out.ToolUse {
			out.Text = "This side question cannot execute tool operations; please issue the action request in the main conversation."
		} else {
			err = errors.New("the model returned no answer")
		}
	}
	assert.That(err != nil || strings.TrimSpace(out.Text) != "", "successful answer must contain text")
	return out, err
}

func (s Service) answerStream(ctx context.Context, req llm.CompletionRequest, observer AnswerObserver) (out Answer, err error) {
	assert.That(ctx != nil && s.Provider != nil, "context and provider must not be nil")
	complete := false
	for ev, streamErr := range s.Provider.Stream(ctx, req) {
		if streamErr != nil {
			return out, streamErr
		}
		complete = applyStreamEvent(&out, ev, complete)
		if observer != nil {
			observer.OnAnswer(out)
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
	}
	if !complete {
		return out, errors.New("model response was interrupted; please ask again")
	}
	assert.That(complete, "completed stream must set complete flag")
	return out, nil
}

func applyStreamEvent(out *Answer, ev llm.StreamEvent, complete bool) bool {
	assert.That(out != nil, "answer target must not be nil")
	switch ev.Type {
	case llm.SETextDelta:
		out.Text += ev.Text
	case llm.SEToolUseStart:
		out.ToolUse = true
	case llm.SEMessageStart, llm.SEMessageDelta:
		out.Usage.Add(ev.Usage)
	case llm.SEMessageStop:
		complete = true
	}
	assert.That(out.Usage.InputTokens >= 0, "input tokens must be non-negative")
	return complete
}
