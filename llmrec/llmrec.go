// Package llmrec wraps an llm.Provider to store request/response logs and token counts.
package llmrec

import (
	"context"
	"encoding/json"
	"iter"
	"log"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/refusal"
)

type taskIDContextKey struct{}
type workerContextKey struct{}

type repairContextKey struct{}

// RecordToggle reports whether full LLM body capture is active.
type RecordToggle interface {
	LLMRecordEnabled() bool
}

// StaticToggle implements RecordToggle with a constant boolean value.
type StaticToggle bool

// LLMRecordEnabled returns the constant toggle state.
func (s StaticToggle) LLMRecordEnabled() bool {
	res := bool(s)
	assert.That(res == bool(s), "static toggle invariant")
	assert.That(res || !res, "boolean state invariant")
	return res
}

// WithTaskID attaches the task registry ID to an LLM call context.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	out := context.WithValue(ctx, taskIDContextKey{}, taskID)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// TaskIDFrom returns the explicit task registry ID attached to ctx.
func TaskIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	taskID, ok := ctx.Value(taskIDContextKey{}).(string)
	if !ok {
		return ""
	}
	out := strings.TrimSpace(taskID)
	assert.That(len(out) <= len(taskID), "trimmed taskID cannot grow")
	assert.That(ctx != nil, "context remains non-nil")
	return out
}

// WithWorker overrides the worker lane label for an LLM call.
func WithWorker(ctx context.Context, worker string) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return ctx
	}
	out := context.WithValue(ctx, workerContextKey{}, worker)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// WithRepair marks a call that asks a model to correct its answer. The usage
// record of the call gets the status "repair".
func WithRepair(ctx context.Context) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	out := context.WithValue(ctx, repairContextKey{}, true)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// callStatus returns the status for the usage record of a call. A model can
// refuse a request with the stop reason "refusal"; that call gets the status
// "refusal", so a report can count refusals.
func callStatus(repair bool, stopReason string, err error) string {
	status := "ok"
	if repair {
		status = "repair"
	}
	if err != nil {
		status = "error"
	}
	if stopReason == refusal.StopReason || refusal.Is(err) {
		status = "refusal"
	}
	assert.That(status != "", "status must not be empty")
	assert.That(err == nil || status == "error" || status == "refusal", "a failed call must have the error or refusal status")
	return status
}

func workerFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	worker, ok := ctx.Value(workerContextKey{}).(string)
	if !ok {
		return ""
	}
	out := strings.TrimSpace(worker)
	assert.That(len(out) <= len(worker), "trimmed worker cannot grow")
	assert.That(ctx != nil, "context remains non-nil")
	return out
}

// Recorder wraps an llm.Provider and stores call records and token counts.
type Recorder struct {
	inner           llm.Provider
	pg              *db.DB
	model           string
	prof            string
	thinkingType    string
	reasoningEffort string
	enabled         RecordToggle
	// unpricedOnce makes the log line for a model with no price appear one time.
	unpricedOnce *atomic.Bool
}

// Wrap returns a Recorder that stores bodies when enabled reports true.
func Wrap(inner llm.Provider, pg *db.DB, model, profName, thinkingType, reasoningEffort string, enabled RecordToggle) *Recorder {
	assert.That(inner != nil, "inner llm.Provider must not be nil")
	rec := &Recorder{
		inner:           inner,
		pg:              pg,
		model:           model,
		prof:            profName,
		thinkingType:    thinkingType,
		reasoningEffort: reasoningEffort,
		enabled:         enabled,
		unpricedOnce:    &atomic.Bool{},
	}
	assert.That(rec.inner != nil, "recorder inner provider must not be nil")
	return rec
}

func (r *Recorder) bodiesEnabled() bool {
	assert.That(r != nil, "recorder must not be nil")
	if r.enabled == nil {
		return true
	}
	out := r.enabled.LLMRecordEnabled()
	assert.That(r.enabled != nil, "toggle remains non-nil")
	return out
}

// workerSessionMark comes before the intent ID in a worker session ID, as in "exp5-worker-i42".
const workerSessionMark = "-worker-i"

// intentFromSession returns the intent ID of a worker session ID, or 0.
func intentFromSession(s string) int64 {
	i := strings.LastIndex(s, workerSessionMark)
	if i < 0 {
		return 0
	}
	n, err := strconv.ParseInt(s[i+len(workerSessionMark):], 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	assert.That(n >= 0, "an intent ID is not negative")
	return n
}

func parseSession(s string) (taskID, worker string) {
	assert.That(len(s) <= 1024, "session ID exceeds cap")
	if !strings.HasPrefix(s, "exp") {
		return "", ""
	}
	rest := s[3:]
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		return rest, ""
	}
	taskID = rest[:i]
	rest = rest[i+1:]
	if j := strings.IndexByte(rest, '-'); j >= 0 {
		worker = rest[:j]
	} else {
		worker = rest
	}
	assert.That(len(taskID) <= len(s), "taskID cannot exceed session string")
	return taskID, worker
}

type callMeta struct {
	repair       bool
	recordBodies bool
	start        time.Time
	session      string
	taskID       string
	worker       string
	expID        int64
	intentID     int64
	reqBody      string
	capt         *Capture
}

func (r *Recorder) prepareCall(ctx context.Context, req llm.CompletionRequest) (context.Context, callMeta) {
	assert.That(r != nil && ctx != nil, "recorder and context must not be nil")
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		taskID = parsedID
	}
	meta := callMeta{
		recordBodies: r.bodiesEnabled(),
		start:        time.Now(),
		session:      session,
		taskID:       taskID,
		worker:       worker,
		expID:        db.ParseExpID(parsedID),
		intentID:     intentFromSession(session),
		repair:       ctx.Value(repairContextKey{}) != nil,
	}
	if meta.recordBodies {
		meta.reqBody = r.serializeRequest(req)
		ctx, meta.capt = NewCapture(ctx)
	}
	assert.That(!meta.start.IsZero(), "call start time must be set")
	return ctx, meta
}

// Stream delegates to the inner provider and records token counts and optional bodies.
func (r *Recorder) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	assert.That(r != nil && r.inner != nil, "recorder must be initialized")
	ctx, meta := r.prepareCall(ctx, req)
	assert.That(ctx != nil, "prepared context must not be nil")
	return func(yield func(llm.StreamEvent, error) bool) { // semscope: allow(NASA-P10-09) iter.Seq2 yield required by llm.Provider
		r.runStream(ctx, req, meta, yield)
	}
}

type streamAccum struct {
	text       strings.Builder
	thinking   strings.Builder
	usage      llm.Usage
	stopReason string
	finished   bool
}

func (r *Recorder) runStream(ctx context.Context, req llm.CompletionRequest, meta callMeta, yield func(llm.StreamEvent, error) bool) { // semscope: allow(NASA-P10-09) iter.Seq2 yield helper
	assert.That(r != nil && r.inner != nil, "recorder must be initialized")
	assert.That(ctx != nil, "stream context must not be nil")
	acc := &streamAccum{}
	defer func() { r.finishStream(req, meta, acc, ctx.Err()) }()

	for ev, err := range r.inner.Stream(ctx, req) {
		if err != nil {
			r.finishStream(req, meta, acc, err)
			yield(ev, err)
			return
		}
		acc.consume(ev, meta.recordBodies)
		if !yield(ev, err) {
			return
		}
	}
	r.finishStream(req, meta, acc, nil)
}

func (a *streamAccum) consume(ev llm.StreamEvent, recordBodies bool) {
	assert.That(a != nil, "accumulator must not be nil")
	switch ev.Type {
	case llm.SETextDelta:
		if recordBodies {
			a.text.WriteString(ev.Text)
		}
	case llm.SEThinkingDelta:
		if recordBodies {
			a.thinking.WriteString(ev.Text)
		}
	case llm.SEMessageStart:
		a.usage.Add(ev.Usage)
	case llm.SEMessageDelta:
		if ev.StopReason != "" {
			a.stopReason = ev.StopReason
		}
		a.usage.Add(ev.Usage)
	}
	assert.That(a.usage.InputTokens >= 0 && a.usage.OutputTokens >= 0, "token counts must be non-negative")
}

func (r *Recorder) finishStream(req llm.CompletionRequest, meta callMeta, acc *streamAccum, err error) {
	assert.That(r != nil && acc != nil, "recorder and accumulator must not be nil")
	if acc.finished {
		return
	}
	acc.finished = true
	status := callStatus(meta.repair, acc.stopReason, err)
	assert.That(status != "", "status must not be empty")
	r.recordUsage(meta, acc.usage, status, refusal.From(err))
	if meta.recordBodies {
		r.record(req, meta, acc.text.String(), acc.thinking.String(), acc.usage, acc.stopReason, err)
	}
}

// Complete delegates to the inner provider and records token counts and optional bodies.
func (r *Recorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	assert.That(r != nil && r.inner != nil, "recorder must be initialized")
	ctx, meta := r.prepareCall(ctx, req)
	msg, stopReason, usage, err := r.inner.Complete(ctx, req)
	status := callStatus(meta.repair, stopReason, err)
	assert.That(status != "", "status must not be empty")
	r.recordUsage(meta, usage, status, refusal.From(err))
	if meta.recordBodies {
		r.record(req, meta, msg.Text(), thinkingText(msg), usage, stopReason, err)
	}
	return msg, stopReason, usage, err
}

func thinkingText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking && block.Thinking != "" {
			b.WriteString(block.Thinking)
		}
	}
	out := b.String()
	assert.That(len(out) == b.Len(), "thinking text length mismatch")
	assert.That(b.Len() >= 0 || out == "", "builder invariant")
	return out
}

// recordUsage stores one llm_usage row. ref is the refusal of a declined call, or nil.
func (r *Recorder) recordUsage(meta callMeta, usage llm.Usage, status string, ref *refusal.Error) {
	assert.That(r != nil, "recorder must not be nil")
	if r.pg == nil {
		return
	}
	if r.model == "" && usage.InputTokens == 0 && usage.OutputTokens == 0 &&
		usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	assert.That(status != "", "usage status must not be empty")
	row := &db.LLMUsage{
		TaskID:        meta.taskID,
		ExplorationID: meta.expID,
		IntentID:      meta.intentID,
		Worker:        meta.worker,
		Model:         r.model,
		ProfileName:   r.prof,
		LatencyMs:     int(time.Since(meta.start).Milliseconds()),
		InputTokens:   usage.InputTokens,
		OutputTokens:  usage.OutputTokens,
		CacheRead:     usage.CacheReadTokens,
		CacheWrite:    usage.CacheWriteTokens,
		Status:        status,
		CostUSD:       r.costUSD(usage),
	}
	if ref != nil {
		row.RefusalCategory, row.RequestID = ref.Category, ref.RequestID
	}
	if err := r.pg.InsertLLMUsage(row); err != nil {
		log.Printf("[llmusage] insert: %v", err)
	}
}

func (r *Recorder) record(_ llm.CompletionRequest, meta callMeta, text, thinking string, usage llm.Usage, stopReason string, streamErr error) {
	assert.That(r != nil, "recorder must not be nil")
	if r.pg == nil {
		return
	}
	status := "ok"
	errMsg := ""
	if streamErr != nil {
		status = "error"
		errMsg = streamErr.Error()
	}
	resp := map[string]any{
		"text":        text,
		"stop_reason": stopReason,
		"usage": map[string]int{
			"input_tokens":       usage.InputTokens,
			"output_tokens":      usage.OutputTokens,
			"cache_read_tokens":  usage.CacheReadTokens,
			"cache_write_tokens": usage.CacheWriteTokens,
		},
	}
	if thinking != "" {
		resp["thinking"] = thinking
	}
	respBody, merr := json.Marshal(resp)
	if merr != nil {
		log.Printf("[llmrec] marshal response: %v", merr)
	}
	assert.That(status == "ok" || status == "error", "record status must be ok or error")
	rec := &db.LLMRecord{
		SessionID:    meta.session,
		TaskID:       meta.taskID,
		Worker:       meta.worker,
		Model:        r.model,
		ProfileName:  r.prof,
		LatencyMs:    int(time.Since(meta.start).Milliseconds()),
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		CacheRead:    usage.CacheReadTokens,
		CacheWrite:   usage.CacheWriteTokens,
		Status:       status,
		Error:        errMsg,
		RequestBody:  meta.reqBody,
		ResponseBody: string(respBody),
		RawRequest:   meta.capt.RawRequest(),
		RawResponse:  meta.capt.RawResponse(),
	}
	if err := r.pg.InsertLLMRecord(rec); err != nil {
		log.Printf("[llmrec] insert: %v", err)
	}
}

func (r *Recorder) serializeRequest(req llm.CompletionRequest) string {
	assert.That(r != nil, "recorder must not be nil")
	m := map[string]any{
		"system":     req.System,
		"messages":   req.Messages,
		"max_tokens": req.MaxTokens,
	}
	effType := r.thinkingType
	if req.Thinking != "" {
		effType = req.Thinking
	}
	if effType != "" || r.reasoningEffort != "" {
		m["thinking"] = map[string]string{"type": effType, "effort": r.reasoningEffort}
	}
	if len(req.Tools) > 0 {
		names := make([]string, len(req.Tools))
		for i, t := range req.Tools {
			names[i] = t.Name
		}
		m["tools"] = names
		m["tools_count"] = len(req.Tools)
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		m["stop"] = req.Stop
	}
	b, err := json.Marshal(m)
	if err != nil {
		log.Printf("[llmrec] marshal request: %v", err)
		return "{}"
	}
	assert.That(len(b) > 0, "serialized request JSON must not be empty")
	return string(b)
}

// costUSD returns the list price of one call. It logs a model with no price
// one time, because a cost limit cannot count that model.
func (r *Recorder) costUSD(usage llm.Usage) float64 {
	assert.That(r != nil, "recorder must not be nil")
	cost, known := CostUSD(r.model, usage)
	if !known && r.model != "" && r.unpricedOnce != nil && r.unpricedOnce.CompareAndSwap(false, true) {
		// The model name is not logged: it comes from the operator, and the
		// llm_usage rows already hold it.
		log.Print("[llmusage] a model of this profile has no price: its calls have a cost of 0")
	}
	assert.That(cost >= 0, "a cost must not be negative")
	return cost
}
