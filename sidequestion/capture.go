// Package sidequestion records immutable main-agent checkpoints without an agent session.
package sidequestion

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/assert"
)

// Parent identifies the chat, task, worker, or approval that owns a snapshot.
type Parent struct {
	ConversationID int64 `json:"conversation_id,omitempty"`
	TaskID         int64 `json:"task_id,omitempty"`
	ExplorationID  int64 `json:"exploration_id,omitempty"`
	IntentID       int64 `json:"intent_id,omitempty"`
	ApprovalID     int64 `json:"approval_id,omitempty"`
}

// Key returns a stable string key for this Parent.
func (p Parent) Key() string {
	assert.That(p.ConversationID >= 0 && p.ApprovalID >= 0, "parent IDs must be non-negative")
	if p.ApprovalID > 0 {
		return fmt.Sprintf("approval-%d", p.ApprovalID)
	}
	if p.ConversationID > 0 {
		return fmt.Sprintf("conv-%d", p.ConversationID)
	}
	if p.IntentID > 0 {
		return fmt.Sprintf("task-%d-exp-%d-worker-i%d", p.TaskID, p.ExplorationID, p.IntentID)
	}
	key := fmt.Sprintf("task-%d-exp-%d-main", p.TaskID, p.ExplorationID)
	assert.That(key != "", "parent key must not be empty")
	return key
}

// Model holds model metadata without credentials or proxy URLs.
type Model struct {
	ProfileID    int64  `json:"profile_id"`
	Name         string `json:"name"`
	Format       string `json:"format"`
	Model        string `json:"model"`
	Identity     string `json:"identity"`
	Streaming    bool   `json:"streaming"`
	WindowTokens int    `json:"window_tokens"`
}

// Snapshot stores one immutable checkpoint of a main-agent model request.
type Snapshot struct {
	Parent     Parent                `json:"parent"`
	RunID      int64                 `json:"run_id"`
	Version    int64                 `json:"version"`
	CapturedAt time.Time             `json:"captured_at"`
	Model      Model                 `json:"model"`
	Request    llm.CompletionRequest `json:"request"`
}

// CloneRequest deep-copies a model request through JSON round-trip encoding.
func CloneRequest(req llm.CompletionRequest) (llm.CompletionRequest, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return llm.CompletionRequest{}, err
	}
	assert.That(len(b) > 0, "encoded request must not be empty")
	var out llm.CompletionRequest
	if err := json.Unmarshal(b, &out); err != nil {
		return llm.CompletionRequest{}, err
	}
	assert.That(len(out.Messages) == len(req.Messages), "cloned message count mismatch")
	return out, nil
}

// Publisher receives immutable checkpoints emitted during a main-agent run.
type Publisher interface {
	Publish(Snapshot)
}

type publisherKey struct{}
type captureKey struct{}
type attemptKey struct{}

// WithPublisher attaches publish to ctx for downstream checkpoint capture.
func WithPublisher(ctx context.Context, publish Publisher) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	out := context.WithValue(ctx, publisherKey{}, publish)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// Capture records versioned snapshots for one main-agent run.
type Capture struct {
	mu      sync.Mutex
	parent  Parent
	runID   int64
	version int64
	publish Publisher
	last    *Snapshot
}

// Attach wires checkpoint capture into QueryDeps for the main chat.
func Attach(ctx context.Context, parent Parent, deps harness.QueryDeps, provider llm.Provider) (context.Context, harness.QueryDeps) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(parent.Key() != "", "parent key must not be empty")
	publish, ok := ctx.Value(publisherKey{}).(Publisher)
	if !ok || publish == nil {
		return ctx, deps
	}
	c := &Capture{parent: parent, runID: time.Now().UnixNano(), publish: publish}
	stream, complete := deps.CallModel, deps.CallModelSync
	if stream == nil {
		stream = provider.Stream
	}
	if complete == nil {
		complete = provider.Complete
	}
	deps.CallModel = func(callCtx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		return stream(context.WithValue(callCtx, attemptKey{}, c), req)
	}
	deps.CallModelSync = func(callCtx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return complete(context.WithValue(callCtx, attemptKey{}, c), req)
	}
	outCtx := context.WithValue(ctx, captureKey{}, c)
	assert.That(outCtx != nil, "attached context must not be nil")
	return outCtx, deps
}

func (c *Capture) save(req llm.CompletionRequest, model Model) {
	assert.That(c != nil && c.publish != nil, "capture and publisher must not be nil")
	cloned, err := CloneRequest(req)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.version++
	s := Snapshot{Parent: c.parent, RunID: c.runID, Version: c.version, CapturedAt: time.Now().UTC(), Model: model, Request: cloned}
	c.last = &s
	c.mu.Unlock()
	assert.That(s.Version > 0, "snapshot version must be positive")
	c.publish.Publish(s)
}

// Finish appends final tool results that arrived after the last model request.
func Finish(ctx context.Context, messages []llm.Message) {
	if ctx == nil {
		return
	}
	c, ok := ctx.Value(captureKey{}).(*Capture)
	if !ok || c == nil {
		return
	}
	assert.That(c != nil, "capture must not be nil")
	c.mu.Lock()
	s := c.last
	c.mu.Unlock()
	if s == nil {
		return
	}
	req := s.Request
	var prefix []llm.Message
	if len(req.Messages) > 0 && strings.HasPrefix(req.Messages[0].Text(), "<system-reminder>") {
		prefix = append(prefix, req.Messages[0])
	}
	apiMessages := llm.MessagesForAPI(messages)
	combined := make([]llm.Message, 0, len(prefix)+len(apiMessages))
	combined = append(combined, prefix...)
	combined = append(combined, apiMessages...)
	req.Messages = combined
	assert.That(len(req.Messages) >= len(prefix), "finished messages must retain prefix")
	c.save(req, s.Model)
}

type boundProvider struct {
	inner llm.Provider
	model Model
}

// Bind wraps a concrete llm.Provider with its Model metadata for checkpoint capture.
func Bind(inner llm.Provider, model Model) llm.Provider {
	assert.That(inner != nil, "inner provider must not be nil")
	bp := &boundProvider{inner: inner, model: model}
	assert.That(bp.inner != nil, "bound provider inner must not be nil")
	return bp
}

func (p *boundProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	assert.That(p != nil && p.inner != nil, "bound provider must be initialized")
	assert.That(ctx != nil, "context must not be nil")
	return func(yield func(llm.StreamEvent, error) bool) { // semscope: allow(NASA-P10-09) iter.Seq2 yield required by llm.Provider
		p.runStream(ctx, req, yield)
	}
}

func (p *boundProvider) runStream(ctx context.Context, req llm.CompletionRequest, yield func(llm.StreamEvent, error) bool) { // semscope: allow(NASA-P10-09) iter.Seq2 yield helper
	assert.That(p != nil && p.inner != nil, "bound provider must be initialized")
	c, ok := ctx.Value(attemptKey{}).(*Capture)
	if !ok || c == nil {
		for ev, err := range p.inner.Stream(ctx, req) {
			if !yield(ev, err) {
				return
			}
		}
		return
	}
	assert.That(c != nil, "capture must not be nil")
	c.save(req, p.model)
	acc := llm.NewAccumulator()
	failed, complete := false, false
	for ev, err := range p.inner.Stream(ctx, req) {
		if err != nil {
			failed = true
		} else {
			acc.Add(ev)
			if ev.Type == llm.SEMessageStop {
				complete = true
			}
		}
		if !yield(ev, err) {
			return
		}
	}
	if !failed && complete && ctx.Err() == nil {
		msg := acc.Message()
		req.Messages = llm.MessagesForAPI(append(append([]llm.Message{}, req.Messages...), msg))
		c.save(req, p.model)
	}
}

func (p *boundProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	assert.That(p != nil && p.inner != nil, "bound provider must be initialized")
	assert.That(ctx != nil, "context must not be nil")
	c, ok := ctx.Value(attemptKey{}).(*Capture)
	if ok && c != nil {
		c.save(req, p.model)
	}
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	if ok && c != nil && err == nil && ctx.Err() == nil {
		req.Messages = llm.MessagesForAPI(append(append([]llm.Message{}, req.Messages...), msg))
		c.save(req, p.model)
	}
	return msg, stop, usage, err
}
