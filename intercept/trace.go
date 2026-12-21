package intercept

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const (
	contextLimit = 24
	entryLimit   = 8 * 1024
	promptLimit  = 32 * 1024
	outputLimit  = 64 * 1024
)

type traceKey struct{}
type callKey struct{}

type callCompleter interface {
	Complete(status, output string, truncated bool)
}

type dbCallCompleter struct {
	store     *db.DB
	id        int64
	runID     string
	toolUseID string
}

func (c dbCallCompleter) Complete(status, output string, truncated bool) {
	assert.That(c.store != nil && status != "", "store and status must be set")
	if err := c.store.CompleteIntercept(c.id, c.runID, c.toolUseID, status, output, truncated); err != nil {
		log.Printf("[intercept] complete intercept %d failed: %v", c.id, err)
	}
	assert.That(c.id > 0 || c.toolUseID != "", "intercept completion needs id or tool use id")
}

type tracedCall struct {
	key       string
	audit     db.InterceptAudit
	claimed   bool
	ambiguous bool
	complete  callCompleter
}

// Trace tracks active tool calls for one prompt run so approval records match
// exact tool inputs without a guess across concurrent identical calls.
type Trace struct {
	mu      sync.Mutex
	runID   string
	user    string
	userCut bool
	entries []db.InterceptContextEntry
	cut     bool
	calls   map[string]*tracedCall
}

// WithTrace attaches a fresh Trace with optional prior entries to ctx.
func WithTrace(ctx context.Context, user string, prior []db.InterceptContextEntry) (context.Context, *Trace) {
	assert.That(ctx != nil, "context must not be nil")
	t := &Trace{runID: rand.Text(), calls: make(map[string]*tracedCall)}
	t.user, t.userCut = bounded(user, promptLimit)
	for _, e := range prior {
		t.append(e)
	}
	out := context.WithValue(ctx, traceKey{}, t)
	assert.That(out != nil && t.runID != "", "trace context and run ID must be set")
	return out, t
}

func (t *Trace) append(e db.InterceptContextEntry) {
	assert.That(t != nil, "trace must not be nil")
	var cut bool
	e.Text, cut = bounded(e.Text, entryLimit)
	e.Truncated = e.Truncated || cut
	t.cut = t.cut || e.Truncated
	t.entries = append(t.entries, e)
	if len(t.entries) > contextLimit {
		t.entries = append([]db.InterceptContextEntry(nil), t.entries[len(t.entries)-contextLimit:]...)
		t.cut = true
	}
	assert.That(len(t.entries) <= contextLimit, "trace entries must not exceed limit")
}

// Append adds one context entry to the bounded trace buffer.
func (t *Trace) Append(e db.InterceptContextEntry) {
	assert.That(t != nil, "trace must not be nil")
	t.mu.Lock()
	defer t.mu.Unlock()
	t.append(e)
	assert.That(len(t.entries) <= contextLimit, "trace entries must stay bounded")
}

// Start registers a newly observed tool call in the trace.
func (t *Trace) Start(id, tool string, input []byte) {
	assert.That(t != nil, "trace must not be nil")
	t.mu.Lock()
	defer t.mu.Unlock()
	digest := digestInput(input)
	t.calls[id] = &tracedCall{
		key: tool + ":" + digest,
		audit: db.InterceptAudit{
			RunID:            t.runID,
			ToolUseID:        id,
			Correlation:      "exact",
			InputDigest:      digest,
			UserMessage:      t.user,
			UserTruncated:    t.userCut,
			CapturedAt:       time.Now().UTC(),
			Context:          append([]db.InterceptContextEntry{}, t.entries...),
			ContextTruncated: t.cut,
		},
	}
	t.append(db.InterceptContextEntry{Kind: "tool_use", Tool: tool, ToolUseID: id, Text: string(input)})
	assert.That(t.calls[id] != nil, "started call must exist in trace")
}

// WithCall claims the exact trace entry before model review starts.
func WithCall(ctx context.Context, tool string, input []byte) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	t, ok := ctx.Value(traceKey{}).(*Trace)
	a := db.InterceptAudit{Correlation: "unavailable", InputDigest: digestInput(input), CapturedAt: time.Now().UTC()}
	if ok && t != nil {
		a = t.claimCall(tool, a)
	}
	out := context.WithValue(ctx, callKey{}, a)
	assert.That(out != nil, "call context must not be nil")
	return out
}

func (t *Trace) claimCall(tool string, a db.InterceptAudit) db.InterceptAudit {
	assert.That(t != nil, "trace must not be nil")
	t.mu.Lock()
	defer t.mu.Unlock()
	var candidates []*tracedCall
	wantKey := tool + ":" + a.InputDigest
	for _, c := range t.calls {
		if !c.claimed && c.key == wantKey {
			candidates = append(candidates, c)
		}
	}
	if len(candidates) == 1 && !candidates[0].ambiguous {
		candidates[0].claimed = true
		assert.That(candidates[0].audit.Correlation == "exact", "single unclaimed candidate must be exact")
		return candidates[0].audit
	}
	a.RunID, a.UserMessage, a.UserTruncated = t.runID, t.user, t.userCut
	if len(candidates) > 0 {
		a.Correlation = "ambiguous"
		for _, c := range candidates {
			c.ambiguous = true
		}
	}
	assert.That(a.Correlation == "unavailable" || a.Correlation == "ambiguous", "non-exact claim must mark correlation")
	return a
}

func (t *Trace) bind(id string, c callCompleter) {
	assert.That(t != nil, "trace must not be nil")
	t.mu.Lock()
	defer t.mu.Unlock()
	if call := t.calls[id]; call != nil {
		call.complete = c
	}
	assert.That(t.calls != nil, "trace call map must be initialized")
}

// Complete records the final status and output of a traced tool call.
func (t *Trace) Complete(id, output string, isError bool) {
	assert.That(t != nil, "trace must not be nil")
	t.mu.Lock()
	c := t.calls[id]
	delete(t.calls, id)
	t.mu.Unlock()
	if c == nil || c.complete == nil {
		return
	}
	status := "succeeded"
	if isError {
		status = "failed"
	}
	out, cut := bounded(output, outputLimit)
	assert.That(len(out) <= outputLimit, "bounded tool output must respect limit")
	c.complete.Complete(status, out, cut)
}

// Finish marks unfinished tool calls as unknown rather than succeeded.
func (t *Trace) Finish() {
	assert.That(t != nil, "trace must not be nil")
	t.mu.Lock()
	calls := t.calls
	t.calls = make(map[string]*tracedCall)
	t.mu.Unlock()
	for _, c := range calls {
		if c.complete != nil {
			c.complete.Complete("unknown", "execution ended without receiving a tool result", false)
		}
	}
	assert.That(calls != nil, "finished trace calls map must be non-nil")
}

func auditFor(ctx context.Context, dec Decision, input []byte, status string) *db.InterceptAudit {
	assert.That(ctx != nil, "context must not be nil")
	a, ok := ctx.Value(callKey{}).(db.InterceptAudit)
	if !ok {
		a = db.InterceptAudit{Correlation: "unavailable", InputDigest: digestInput(input), CapturedAt: time.Now().UTC()}
	}
	a.InitialAction, a.InitialReason = dec.Action, dec.Message
	a.ModelFallback = dec.ModelFallback
	a.ModelInput, a.ModelInputDigest = dec.ModelInput, dec.ModelInputDigest
	a.RuleName, a.ConfigDigest, a.ProfileID = dec.RuleName, dec.ConfigDigest, dec.ProfileID
	a.ExecutionStatus = "not_started"
	if status == "allowed" {
		a.EffectiveAction, a.ExecutionStatus = "allow", "awaiting_result"
		if a.Correlation != "exact" {
			a.ExecutionStatus = "unknown"
		}
		// Keep model input for every model verdict and clear raw audit history.
		a.UserMessage, a.UserTruncated = "", false
		a.Context, a.ContextTruncated = nil, false
	}
	if status == "denied" {
		a.EffectiveAction, a.ExecutionStatus = "deny", "not_executed"
	}
	assert.That(a.ExecutionStatus != "", "audit execution status must be set")
	return &a
}

func (i *Interceptor) bindResult(ctx context.Context, id int64, audit *db.InterceptAudit) {
	assert.That(i != nil && audit != nil, "interceptor and audit must not be nil")
	t, ok := ctx.Value(traceKey{}).(*Trace)
	if !ok || t == nil || audit.Correlation != "exact" || audit.ToolUseID == "" {
		return
	}
	t.bind(audit.ToolUseID, dbCallCompleter{
		store:     i.db,
		id:        id,
		runID:     audit.RunID,
		toolUseID: audit.ToolUseID,
	})
	assert.That(audit.ToolUseID != "", "bound audit must carry tool use ID")
}

func digestInput(input []byte) string {
	var value any
	d := json.NewDecoder(bytes.NewReader(input))
	d.UseNumber()
	if d.Decode(&value) == nil {
		if canonical, err := json.Marshal(value); err == nil {
			input = canonical
		}
	}
	h := sha256.Sum256(input)
	out := hex.EncodeToString(h[:])
	assert.That(len(out) == 64, "SHA-256 hex digest must be 64 characters")
	assert.That(out != "", "input digest must not be empty")
	return out
}

func bounded(s string, limit int) (string, bool) {
	assert.That(limit >= 0, "limit must be non-negative")
	if len(s) <= limit {
		assert.That(len(s) <= limit, "short string fits within limit")
		return s, false
	}
	end := limit
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	out := s[:end]
	assert.That(len(out) <= limit, "bounded string must respect byte limit")
	return out, true
}
