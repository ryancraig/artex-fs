package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/refusal"
	"github.com/infrashift/lantern/llmrec"
)

type taskAgentBundle struct {
	runtime        *taskLLMRuntime // the runtime that splits the goal
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
	pinnedWorkers  map[int64]*agent.Worker
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
}

type llmTransitionAudit struct {
	Mode     string           `json:"mode"` // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}

type taskLLMRuntime struct {
	s            *Server
	taskID       string
	agentKey     string
	pinProfileID *int64
	// routeKind names the kind of work in the model routing, such as
	// routeCompaction. A routed profile acts as a pin.
	routeKind string
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaExhaustedError is strict on purpose. A generic 429, an auth error, a
// network failure or a 5xx does not change the provider. The answer must
// clearly tell that the quota, the credits or the balance is empty, or that
// the account must pay.
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	revision  int64
	provider  llm.Provider
	// retry holds the retry parameters of the profile that this call selected
	// (profile override, then global policy, then built-in default). The
	// same-provider retries in the safety window obey it, so a profile change
	// also changes the retry rate.
	retry agent.RetryConfig
}

// taskLLMHooks gives the failover steps that Stream and Complete share: read
// the current profile selection, mark it as quota exhausted, and emit a
// failover change.
type taskLLMHooks interface {
	selectProvider() (taskLLMSelection, error)
	markQuotaExhausted(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error)
	reportTransition(selection taskLLMSelection, transition db.TaskLLMTransition, cause error)
}

// maxTaskLLMFailovers is the upper bound of the profile rounds of one call.
// Each round calls one provider, so a real profile chain is much shorter.
const maxTaskLLMFailovers = 64

// current gets the provider of this role. A pinned worker uses only its own
// profile. The other task agents use the first available source of these:
// agent binding, task LLM profile chain, global or environment configuration.
//
// A binding is stronger than the task chain: a role with a model of its own
// keeps that model. Only when the role has no binding, or the build of its
// provider fails, does the role use the task chain. When the task chain is
// empty, the role uses the global configuration.
//
// Only the task chain path returns a profile ID that is not zero.
// streamTaskLLM uses it to decide if a quota error moves the failover state of
// the task. The binding and global paths do not change the task chain state.
func (r *taskLLMRuntime) current() (taskLLMSelection, error) {
	if pin := r.profilePin(); pin != nil {
		// A pinned worker runtime uses only its profile: get the profile before
		// the bindings or the task failover state. A profile that is not there,
		// or a bad profile, is an error. It never lets the worker use a different model.
		prov, cfg, ok := r.s.providerForProfile(*pin)
		if !ok {
			return taskLLMSelection{}, fmt.Errorf("LLM profile #%d is missing or invalid", *pin)
		}
		return taskLLMSelection{task: r.managedTask(), provider: prov, retry: cfg.Retry}, nil
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	sel := taskLLMSelection{task: r.managedTask(), revision: pt.LLMChainRevision}
	if prov, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID == nil {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
		}
		sel.profileID = *pt.ActiveLLMProfileID
		prov, cfg, ok := r.s.providerForProfile(sel.profileID)
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d is missing or invalid", sel.profileID)
		}
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	prov, cfg, ok := r.s.globalProvider()
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	return sel, nil
}

// managedTask returns the task of the runtime that the manager holds, or nil.
func (r *taskLLMRuntime) managedTask() *Task {
	t, ok := r.s.m.Task(r.taskID)
	if !ok {
		return nil
	}
	return t
}

// activeCfg gets the LLM configuration that the task uses now, in the same
// order as current(): agent binding, then the active chain profile, then
// global. It only reads, and it returns ok=false when it finds nothing; then
// the caller uses its own default for each setting. A failover to a different
// profile has an effect at the next agent run, because captureRun makes a new
// Session for each run.
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	if pin := r.profilePin(); pin != nil {
		_, cfg, ok := r.s.providerForProfile(*pin)
		return cfg, ok
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg, true
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		if _, cfg, ok := r.s.providerForProfile(*pt.ActiveLLMProfileID); ok {
			return cfg, true
		}
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// nonStreaming reports if the active LLM source of the task does not stream.
// When it finds no source it returns false (stream), the safe default.
func (r *taskLLMRuntime) nonStreaming() bool {
	cfg, ok := r.activeCfg()
	return ok && !cfg.Stream
}

// maxTokens returns the output limit for each reply of the active source.
// When it finds no source it returns 0: send no limit, as before the setting.
func (r *taskLLMRuntime) maxTokens() int {
	cfg, ok := r.activeCfg()
	if !ok {
		return 0
	}
	return cfg.MaxTokens
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// selectProvider returns the current profile selection of the runtime.
func (r *taskLLMRuntime) selectProvider() (taskLLMSelection, error) {
	return r.current()
}

// markQuotaExhausted marks the profile of selection as quota exhausted at the
// chain version of selection. Then it loads the new LLM state of the task.
func (r *taskLLMRuntime) markQuotaExhausted(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return db.TaskLLMTransition{}, err
	}
	transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, selection.profileID, selection.revision, cause.Error())
	if err != nil {
		return transition, err
	}
	if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
		r.s.syncTaskLLMState(pt)
	}
	return transition, nil
}

// reportTransition emits the activity of a failover change.
func (r *taskLLMRuntime) reportTransition(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
	r.s.emitTaskLLMTransition(selection.task, transition, cause)
}

// Stream streams one model call of the task, with same-provider retries and
// profile failover.
func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	inner := streamTaskLLM(ctx, r.taskID, req, r)
	return func(yield func(llm.StreamEvent, error) bool) { // semscope: allow(NASA-P10-09) iter.Seq2 yield required by llm.Provider
		for event, err := range inner {
			if err != nil {
				r.noteRefusal(ctx, err)
			}
			if !yield(event, err) {
				return
			}
		}
	}
}

// Complete is the non-streaming form of Stream. A non-streaming call is
// atomic: it never gives a part of the output. So the runtime can retry each
// failure on the same provider, or go to the next profile, and not repeat
// model output or tool calls. The streaming path needs to know if it
// committed output; this path does not.
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	msg, stop, usage, err := completeTaskLLM(ctx, r.taskID, req, r)
	if err != nil {
		r.noteRefusal(ctx, err)
	}
	return msg, stop, usage, err
}

// errTaskLLMFailoverLimit is the error when the profile rounds of one call reach maxTaskLLMFailovers.
func errTaskLLMFailoverLimit(taskID string) error {
	return fmt.Errorf("task %s LLM failover did not stop after %d profile rounds", taskID, maxTaskLLMFailovers)
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMHooks) (llm.Message, string, llm.Usage, error) {
	for round := 0; round < maxTaskLLMFailovers; round++ {
		selection, err := hooks.selectProvider()
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		msg, sr, usage, callErr := completeOnProvider(ctx, taskID, req, selection)
		if callErr == nil {
			return msg, sr, usage, nil
		}
		// profileID=0: the user cleared the explicit chain. A non-quota error goes to the caller.
		// Neither changes the failover state of the task.
		if selection.profileID == 0 || !isQuotaExhaustedError(callErr) {
			return llm.Message{}, "", llm.Usage{}, callErr
		}
		next, failErr := quotaFailover(hooks, taskID, selection, callErr, false)
		if !next {
			return llm.Message{}, "", llm.Usage{}, failErr
		}
		// The caller got no output, so the same request can go again on the next profile.
	}
	return llm.Message{}, "", llm.Usage{}, errTaskLLMFailoverLimit(taskID)
}

// completeOnProvider makes one non-streaming call on the provider of selection,
// with the same-provider retries in the safety window. A non-streaming call
// passes or fails as a whole and gives no part of the output. So the runtime
// can retry each temporary failure with the same request.
func completeOnProvider(ctx context.Context, taskID string, req llm.CompletionRequest, selection taskLLMSelection) (llm.Message, string, llm.Usage, error) {
	retries, backoff := sameProviderRetryPolicy(selection.retry)
	var (
		msg     llm.Message
		sr      string
		usage   llm.Usage
		callErr error
	)
	for attempt := 0; attempt <= retries; attempt++ {
		msg, sr, usage, callErr = selection.provider.Complete(ctx, req)
		if callErr == nil || ctx.Err() != nil || attempt >= retries || !isRetryableStreamError(callErr) {
			break
		}
		wait := backoff.of(attempt)
		log.Printf("[task-llm] task %s non-streaming call failed, retrying on the same provider in %v (%d/%d): %v",
			taskID, wait, attempt+1, retries, callErr)
		if sleepCtx(ctx, wait) {
			break // the context stopped during the wait, so stop the retries
		}
	}
	return msg, sr, usage, callErr
}

// quotaFailover marks the profile of selection as quota exhausted after cause.
// It returns true when the caller can send the same request to the next
// profile. Else it returns the error for the caller. committed tells if the
// caller already got output.
func quotaFailover(hooks taskLLMHooks, taskID string, selection taskLLMSelection, cause error, committed bool) (bool, error) {
	transition, markErr := hooks.markQuotaExhausted(selection, cause)
	if markErr != nil {
		err := fmt.Errorf("mark profile quota exhausted after %w: %w", cause, markErr)
		if committed {
			// The output can already have caused tool calls. Report the failure to
			// keep the state, but as an error that the router handled. So the worker
			// does not run the full intent again and repeat those side effects.
			return false, &taskLLMError{taskID: taskID, cause: err}
		}
		return false, err
	}
	if transition.Advanced && !transition.Stale {
		hooks.reportTransition(selection, transition, cause)
	}
	if committed || (!transition.Stale && transition.NextProfileID == nil) {
		return false, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: cause}
	}
	return true, nil
}

// taskLLMStream holds the state of one streamTaskLLM call.
type taskLLMStream struct {
	taskID string
	req    llm.CompletionRequest
	hooks  taskLLMHooks
	yield  func(llm.StreamEvent, error) bool // semscope: allow(NASA-P10-09) iter.Seq2 yield required by llm.Provider
}

// taskLLMStreamAttempt is the result of one stream call on one provider.
type taskLLMStreamAttempt struct {
	committed bool
	pending   []llm.StreamEvent
	err       error
	stopped   bool // the caller stopped the iteration
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { // semscope: allow(NASA-P10-09) iter.Seq2 yield required by llm.Provider
		st := &taskLLMStream{taskID: taskID, req: req, hooks: hooks, yield: yield}
		st.run(ctx)
	}
}

// run streams the call on the selected profile, and on the next profile after
// a quota error that occurs before the stream commits output.
func (st *taskLLMStream) run(ctx context.Context) {
	for round := 0; round < maxTaskLLMFailovers; round++ {
		selection, err := st.hooks.selectProvider()
		if err != nil {
			st.yield(llm.StreamEvent{}, err)
			return
		}
		attempt := st.streamOnProvider(ctx, selection)
		if attempt.stopped || !st.finishAttempt(selection, attempt) {
			return
		}
		// No event got to the caller, so a new call of the same request on the
		// next profile cannot repeat model output or tool calls.
	}
	st.yield(llm.StreamEvent{}, errTaskLLMFailoverLimit(st.taskID))
}

// streamOnProvider streams the call on the provider of selection, with the
// same-provider retries in the safety window. Before the stream commits output,
// the caller has no output. Then the runtime can send the same request again
// and not repeat model output or tool calls. After a commit, a stop of the
// context, or a fixed or quota error, the failover logic decides.
func (st *taskLLMStream) streamOnProvider(ctx context.Context, selection taskLLMSelection) taskLLMStreamAttempt {
	retries, backoff := sameProviderRetryPolicy(selection.retry)
	var attempt taskLLMStreamAttempt
	for n := 0; n <= retries; n++ {
		attempt = st.streamOnce(ctx, selection.provider)
		if attempt.stopped || attempt.err == nil || attempt.committed || ctx.Err() != nil ||
			n >= retries || !isRetryableStreamError(attempt.err) {
			return attempt
		}
		wait := backoff.of(n)
		log.Printf("[task-llm] task %s stream failed before commit, retrying on the same provider in %v (%d/%d): %v",
			st.taskID, wait, n+1, retries, attempt.err)
		if sleepCtx(ctx, wait) {
			return attempt // the context stopped during the wait, so stop the retries
		}
	}
	return attempt
}

// streamOnce makes one stream call on provider. It keeps the events until the
// first event that commits output, and then sends them all to the caller.
func (st *taskLLMStream) streamOnce(ctx context.Context, provider llm.Provider) taskLLMStreamAttempt {
	var attempt taskLLMStreamAttempt
	for event, err := range provider.Stream(ctx, st.req) {
		if err != nil {
			attempt.err = err
			break
		}
		if !attempt.committed && !streamEventCommitsOutput(event) {
			attempt.pending = append(attempt.pending, event)
			continue
		}
		if !attempt.committed {
			if !st.flush(attempt.pending) {
				attempt.stopped = true
				return attempt
			}
			attempt.pending = nil
			attempt.committed = true
		}
		if !st.yield(event, nil) {
			attempt.stopped = true
			return attempt
		}
	}
	return attempt
}

// flush sends events to the caller. It returns false when the caller stops the iteration.
func (st *taskLLMStream) flush(events []llm.StreamEvent) bool {
	for _, event := range events {
		if !st.yield(event, nil) {
			return false
		}
	}
	return true
}

// finishAttempt sends the result of a stream try to the caller. It returns
// true when the call must go again on the next profile.
func (st *taskLLMStream) finishAttempt(selection taskLLMSelection, attempt taskLLMStreamAttempt) bool {
	if attempt.err == nil {
		st.flush(attempt.pending)
		return false
	}
	// profileID=0 tells that the user cleared the explicit chain while this
	// task bundle was in use. Errors of the agent or global source keep the old
	// behaviour and never change the failover state of the task.
	if selection.profileID == 0 || !isQuotaExhaustedError(attempt.err) {
		if st.flush(attempt.pending) {
			st.yield(llm.StreamEvent{}, attempt.err)
		}
		return false
	}
	next, err := quotaFailover(st.hooks, st.taskID, selection, attempt.err, attempt.committed)
	if !next {
		st.yield(llm.StreamEvent{}, err)
	}
	return next
}

func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// sameProviderStreamRetries is the DEFAULT number of retries on the same
// provider in the safety window before the commit. The doStream function of
// the SDK retries only the connect phase, before the 200 comes. After the
// stream starts, a temporary fault goes up as model_error with no retry.
// Examples are a disconnect in the stream, an overload, or a 429 in the stream. While the caller
// has no token (!committed), the same request again cannot repeat model output
// or tool side effects. So this layer adds same-provider retries with a wait,
// before the full intent must run again. An LLM profile retry override or the
// global retry policy can replace this value.
const sameProviderStreamRetries = 2

// sameProviderRetryBackoff is the DEFAULT wait before a retry: 0.5s, 1s, and so
// on, to 4s at most. It is like the exponential ladder of the SDK, but with a
// lower limit. So it does not delay the wrap-up or the cancel answer of the worker.
func sameProviderRetryBackoff(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// sameProviderBackoff gives the wait before a same-provider retry.
type sameProviderBackoff struct {
	fixed time.Duration // a value above 0 replaces the exponential ladder
}

// of returns the wait before the retry with that index.
func (b sameProviderBackoff) of(attempt int) time.Duration {
	if b.fixed > 0 {
		return b.fixed
	}
	return sameProviderRetryBackoff(attempt)
}

// sameProviderRetryPolicy gets the same-provider retry parameters of this
// call. A count in the configuration applies as it is (a negative count turns
// this retry layer off). An interval in the configuration replaces the
// exponential wait with a fixed interval. With neither, the result is the same
// as before the retries had settings.
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff sameProviderBackoff) {
	retries = sameProviderStreamRetries
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		backoff.fixed = r.StreamInterval
	}
	return retries, backoff
}

// isRetryableStreamError decides if a stream failure before the commit can
// go again on the same provider. A temporary transport stop, a provider
// overload or a rate limit stops by itself, so a retry is safe. These three
// classes get no retry:
//   - quota exhausted: profile failover handles it, so a retry here only uses time
//   - context too long: the same request does not help; the reactive compaction of the harness is the fallback
//   - a fixed 4xx refusal (400/401/403/404/422): it fails the same way on each provider
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if isQuotaExhaustedError(err) || refusal.Is(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	for _, code := range []string{"status 400", "status 401", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// All other errors are temporary and can get a retry. Examples are a
	// transport reset, EOF or timeout, a 408/429/5xx, or an error event in the
	// stream such as the anthropic overloaded_error.
	return true
}

// CompactionWindow uses the same order of sources as current(), so the context
// window always agrees with the provider that the role streams on.
func (r *taskLLMRuntime) CompactionWindow() int {
	if pin := r.profilePin(); pin != nil {
		if _, cfg, ok := r.s.providerForProfile(*pin); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionWindow()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	chain, err := r.s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	if len(chain) == 0 {
		if _, cfg, ok := r.s.globalProvider(); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	minimum := 0
	for _, entry := range chain {
		if cfg, ok := r.s.loadProfileConfig(entry.ProfileID); ok {
			window := cfg.CompactionWindow()
			if minimum == 0 || window < minimum {
				minimum = window
			}
		}
	}
	if minimum == 0 {
		return (agent.Config{}).CompactionWindow()
	}
	return minimum
}

// agentBindingProvider gets the profile that the role has as its binding
// (agents.llm_profile_id). For task agents this level comes first. It returns
// ok=false when the role has no binding, or when the profile build fails.
// Then the caller uses the task chain. Only the bound profile serves the role, unless
// llm_pool_bind_fallback is on; poolForBinding applies this rule.
func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, bool) {
	id := s.effectiveProfileForAgent(agentKey, nil)
	if id == nil {
		return nil, agent.Config{}, false
	}
	prov, cfg, ok := s.providerForProfile(*id)
	if !ok {
		return nil, agent.Config{}, false
	}
	return s.poolForBinding(*id, prov, cfg), cfg, true
}

// globalProvider returns the provider of the process (the saved active profile
// or the environment configuration). A role uses it last, when it has no
// binding and no task chain.
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// taskRuntimeAvailable reports if each role in the list can get a provider.
// It uses the order of current(): the binding of the role, the task chain, then global.
// As in current(), an exhausted chain stops a role without a binding. The role
// does not go to global without a message.
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	unboundReady := false
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID != nil {
			_, _, unboundReady = s.providerForProfile(*state.ActiveID)
		}
	} else {
		_, _, unboundReady = s.globalProvider()
	}
	for _, key := range agentKeys {
		if _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !unboundReady {
			return false
		}
	}
	return true
}

func (s *Server) invalidateTaskAgents() {
	s.taskAgentMu.Lock()
	s.taskAgents = map[string]*taskAgentBundle{}
	s.taskAgentMu.Unlock()
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		return bundle
	}
	goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
	plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
	mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	window := workerRuntime.CompactionWindow()
	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
	wk.SetFindingRecorder(s.evidenceStore())
	wk.SetCompactionWindowResolver(taskRuntimeCompactionWindow{r: workerRuntime})
	wk.SetNonStreaming(taskRuntimeNonStreaming{r: workerRuntime})
	wk.SetMaxTokens(taskRuntimeMaxTokens{r: workerRuntime})
	wk.SetNoaEnabled(managerNoaEnabled{m: s.m})
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	wk.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	wk.SetProxyProvider(managerProxyAddr{m: s.m})
	wk.SetWebSearch(s.webSearchFor("worker"))
	wk.SetConstraintInject(constraintInjectResolver{s: s, worker: true})
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetFindingRecorder(s.evidenceStore())
	pl.SetCompactionWindowResolver(taskRuntimeCompactionWindow{r: plannerRuntime})
	pl.SetNonStreaming(taskRuntimeNonStreaming{r: plannerRuntime})
	pl.SetMaxTokens(taskRuntimeMaxTokens{r: plannerRuntime})
	pl.SetNoaEnabled(managerNoaEnabled{m: s.m})
	pl.SetKillWork(engineWorkController{e: s.engine})
	pl.SetSteerWork(engineWorkController{e: s.engine})
	pl.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	pl.SetProxyProvider(managerProxyAddr{m: s.m})
	pl.SetWebSearch(s.webSearchFor("planner"))
	pl.SetConstraintInject(constraintInjectResolver{s: s, worker: false})
	// cold-digest §7: the background compaction of cold nodes. The engine drives
	// this planner of the task (agentsForTask) through the authoritative resolver,
	// so the Compactor must connect here. It uses the planner provider of the task
	// (§4: the same model as the agent, from the task LLM chain). The compaction
	// makes the body in one call with Complete.
	compactRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner", routeKind: routeCompaction}
	pl.SetCompactor(agent.NewCompactor(compactRuntime, "task-router"))
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetFindingRecorder(s.evidenceStore())
	main.SetCompactionWindowResolver(taskRuntimeCompactionWindow{r: mainRuntime})
	main.SetNonStreaming(taskRuntimeNonStreaming{r: mainRuntime})
	main.SetMaxTokens(taskRuntimeMaxTokens{r: mainRuntime})
	main.SetNoaEnabled(managerNoaEnabled{m: s.m})
	main.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	main.SetProxyProvider(managerProxyAddr{m: s.m})
	main.SetWebSearch(s.webSearchFor("mainagent"))
	main.SetSteerWork(engineWorkController{e: s.engine})
	bundle := &taskAgentBundle{
		runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
		mainRuntime: mainRuntime, pl: pl, wk: wk, main: main, pinnedWorkers: map[int64]*agent.Worker{},
	}
	s.taskAgents[t.ID] = bundle
	return bundle
}

func (s *Server) workerForTaskSlot(t *Task, slot WorkerSlot) (*agent.Worker, error) {
	if slot.ProfileID <= 0 {
		return nil, errors.New("worker slot is not pinned")
	}
	_, cfg, ok := s.providerForProfile(slot.ProfileID)
	if !ok {
		return nil, fmt.Errorf("LLM profile #%d is missing or invalid", slot.ProfileID)
	}
	s.taskAgentMu.Lock()
	bundle := s.taskAgents[t.ID]
	s.taskAgentMu.Unlock()
	if bundle == nil {
		bundle = s.agentsForTask(t)
	}
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if current := s.taskAgents[t.ID]; current != nil {
		bundle = current
	}
	if bundle.pinnedWorkers == nil {
		bundle.pinnedWorkers = make(map[int64]*agent.Worker)
	}
	if worker := bundle.pinnedWorkers[slot.ProfileID]; worker != nil {
		return worker, nil
	}
	id := slot.ProfileID
	runtime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker", pinProfileID: &id}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	worker := agent.NewWorker(runtime, cfg.Model, s.m.dir, tx, runtime.CompactionWindow(), s.agentMaxTurns("worker"))
	worker.SetFindingRecorder(s.evidenceStore())
	worker.SetCompactionWindowResolver(taskRuntimeCompactionWindow{r: runtime})
	worker.SetNonStreaming(taskRuntimeNonStreaming{r: runtime})
	worker.SetMaxTokens(taskRuntimeMaxTokens{r: runtime})
	worker.SetNoaEnabled(managerNoaEnabled{m: s.m})
	worker.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	worker.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	worker.SetProxyProvider(managerProxyAddr{m: s.m})
	worker.SetWebSearch(s.webSearchFor("worker"))
	worker.SetConstraintInject(constraintInjectResolver{s: s, worker: true})
	bundle.pinnedWorkers[id] = worker
	return worker, nil
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	s.m.mu.Lock()
	if task := s.m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	s.m.mu.Unlock()
}

func (s *Server) emitTaskLLMTransition(t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfile(*transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s has insufficient quota", llmAuditProfileLabel(previous))
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf("; subsequent calls switch to %s", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += "; the profile chain is exhausted"
	}
	metadata := llmTransitionMetadata(llmTransitionAudit{
		Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

// llmTransitionMetadata encodes the activity metadata of an LLM change. When
// the encode fails, it logs the error and the activity has no metadata.
func llmTransitionMetadata(audit llmTransitionAudit) json.RawMessage {
	metadata, err := json.Marshal(llmActivityMetadata{LLMTransition: audit})
	if err != nil {
		log.Printf("[llm-failover] encode the activity metadata: %v", err)
		return nil
	}
	return metadata
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("Profile #%d", id)}
	}
	return &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "default profile"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("Profile #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("The user manually switched the task LLM from %s to %s", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata := llmTransitionMetadata(llmTransitionAudit{
		Mode: "manual", Reason: "The user manually switched the task LLM", Previous: previous, Next: next,
	})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}
