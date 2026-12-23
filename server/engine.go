package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/refusal"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503), for example an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason gives the class of the error that stopped an activity write. The
// log can then group the dropped records by cause and not by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503, parent exploration not found)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// preview puts spaces in place of line breaks and cuts s to n runes. A log
// line then does not get a summary or detail of many KB.
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// A work can end in model_error. This is a provider or API fault after the LLM
// layer used all its short retries, or a stream that broke. This is
// not a real failure of the intent but a fault outside it. The engine runs such
// an intent again a small number of times, with a wait before each run, so the
// provider has time to recover. A pause, kill or cancel during these retries
// stops them at once.
const (
	modelErrorRetries      = 2               // more runs after a model_error end
	modelErrorRetryBackoff = 3 * time.Second // wait before each of these runs
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict") // semscope: allow(NASA-P10-06) internal sentinel error

// retryableWorkerModelError excludes errors that the task router already
// handles. For example, a quota error after a part of the stream moves the task
// cursor for the next LLM call. It must not run this full intent again on the
// backup profile.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err) && !refusal.Is(err)
}

// Engine drives the event-driven exploration loop with real LLM agents (docs
// §4.3/§4.4). When the asset or exploration graph changes, it wakes the planner
// after a short delay. The planner reads the route, queries assets, judges goals
// and adds intents. N work agents claim intents and do them at the same time.
// The engine has no mode without a model: it needs an LLM provider. The server
// can install the planner and worker while it runs, when the user sets an LLM in
// the UI. The loops always run, but they stay idle until the user sets an LLM.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run starts the loops of a task one time only
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user pause (planner and workers idle, loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new writes that the task owns)
	dropCnt  sync.Map // taskID -> *int64, count of activity records that the engine could not write

	// deleteMu makes two steps atomic: install the delete barrier, and record a
	// new task operation. After BeginDelete returns, inflight counts each admitted
	// writer, and BeginDelete refuses each later writer.
	deleteMu sync.RWMutex

	// Each long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one context of the task. A delete that succeeds cancels that
	// context, waits for all goroutines, then releases each Engine reference of the task.
	runtimeMu   sync.Mutex
	runtimes    map[string]*taskRuntime
	workerPools sync.Map // taskID -> *taskWorkerPool; each pool puts claims and size changes in sequence

	// Each planner.Plan and worker.Execute runs under the context of its task.
	// A pause can then CANCEL a run that is in progress, not only skip the next
	// one. The engine makes a new context on resume, because a cancel works one
	// time only. Each cancel carries a named cause, so the activity trace shows
	// which control path started it.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Work control lets the planner kill a worker, and lets the UI pause or cancel
	// one intent without a pause of the full task. The done channel closes only
	// after runWorkerStep stops its writes and commits its last state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox holds the planner messages that change the course of a running
	// work (the key is the intent id). The PreToolUse hook of the worker takes
	// the next message before its next tool call. It stops that call and gives
	// the message to the model, so the model plans again. No kill is necessary.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	// budget reads LANTERN_RUN_BUDGET. budgetUse caches usage readings by
	// "task/intent". budgetHold marks the tasks that wait to pause for their
	// budget. budgetPause pauses such a task.
	budget      agent.BudgetSource
	budgetUse   sync.Map
	budgetHold  sync.Map
	budgetPause func(taskID, reason string) // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state
	// tierWorker returns the worker for an intent tier, or nil to keep the slot's worker.
	tierWorker func(t *Task, tier string) (*agent.Worker, error) // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)
	// stalled counts the planner rounds in a row that ended with an open goal,
	// no new intent and no open or running intent (taskID -> int).
	stalled sync.Map

	// Task-level timeout (see the design document of the task-level timeout and wrap-up):
	settling     sync.Map // taskID -> bool, the task is in its wrap-up sequence (it starts and claims no new intents)
	deadline     sync.Map // taskID -> int64 unix, absolute deadline (set on the first run; 0 or no value = no limit)
	stamped      sync.Map // taskID -> bool, the engine set first_run_at (one time in each process)
	inflight     sync.Map // taskID -> *int64, count of planner.Plan and worker.Execute calls in progress (for drain)
	coordStarted sync.Map // taskID -> bool, the deadline coordinator started (Run and reload start it one time only)

	// resolver returns the planner and worker of a task. The server installs it
	// as the task router, which has the authority. A nil,nil result means that
	// the task cannot run now (for example, its failover chain has no profile
	// left). There is no fallback to the global pair. The pointer is atomic, so
	// a resolver can change while the loops of a task read it.
	resolver      atomic.Pointer[agentResolver]
	workerResolve func(t *Task, slot WorkerSlot) (*agent.Worker, error) // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state
	slotState     sync.Map                                              // task/slot -> slotAvailability
	slotPlans     sync.Map                                              // task -> snapshot of slot name/profile routing that does not change
	// readiness reports whether the user set a global LLM provider. Ready() and
	// the llm_configured indicator use it. The server sets it one time at startup;
	// nil means not ready.
	readiness    func() bool                    // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state
	proxyFailure func(taskID string, err error) // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state
}

// bumpDrop adds one to the count of activity records of a task that the engine
// could not write, and returns the new count. The planner and the workers can
// write at the same time, so the count is an atomic in a sync.Map. The count in
// the log shows the size of the loss, so no one must count log lines.
func (e *Engine) bumpDrop(taskID string) int64 {
	return atomic.AddInt64(taskCounter(&e.dropCnt, taskID), 1)
}

// taskCounter returns the *int64 counter of the task in m. It adds a counter at
// 0 when m has no counter for the task.
func taskCounter(m *sync.Map, taskID string) *int64 {
	fresh := new(int64)
	v, loaded := m.LoadOrStore(taskID, fresh)
	if !loaded {
		return fresh
	}
	counter, ok := v.(*int64)
	assert.That(ok && counter != nil, "task counter must be an *int64")
	return counter
}

// SetProxyFailureHandler installs the callback that the engine calls when a
// planner run fails because of the proxy.
func (e *Engine) SetProxyFailureHandler(fn func(string, error)) { e.proxyFailure = fn } // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state

type slotAvailability struct {
	available bool
	lastEmit  time.Time
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
}

// complete sends the last error of the work to a control handler that waits.
// A nil run has no handler, so complete does nothing for it.
func (run *workExecution) complete(err error) {
	if run != nil {
		run.done <- err
	}
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	n := 1
	if v, ok := e.plannerRound.Load(taskID); ok {
		prev, isInt := v.(int)
		assert.That(isInt, "planner round must be an int")
		n = prev + 1
	}
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task. It marks the task as paused AND cancels each planner or
// worker run of the task that is in progress. If not, a long worker.Execute
// continues until it ends.
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// BeginDelete installs a barrier that stops all runs before the server removes
// the data and files of the task. This temporary pause is not a user pause. The
// server puts this step in sequence with the lifecycle checks. If the cleanup
// fails, the server tells AbortDelete whether the stored task has a pause or a
// queue mark.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

// AbortDelete removes the delete barrier after a delete that failed. When
// keepPaused is false, it also removes the pause and wakes the task.
func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Wake()
		}
	}
}

// IsDeleting reports whether the delete barrier of the task is in place.
func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for read, so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	assert.That(count > 0, "the engine must reserve at least one task routine")
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

// runTaskRoutine runs fn in a new goroutine under the context of the task
// runtime, and marks the routine as done when fn returns.
func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) { // semscope: allow(NASA-P10-09) the routine body is a closure that the task runtime starts in a goroutine
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopTask stops each long-lived goroutine of a deleted task for all time, and
// removes all Engine state of the task. The delete barrier stays in place until
// the cleanup ends, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.forgetTaskState(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// forgetTaskState removes the entries of the task from each per-task map of
// the engine.
func (e *Engine) forgetTaskState(taskID string) {
	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.stalled.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.slotPlans.Delete(taskID)
	e.workerPools.Delete(taskID)
	e.slotState.Range(func(key, _ any) bool {
		keyText, ok := key.(string)
		if ok && strings.HasPrefix(keyText, taskID+"/") {
			e.slotState.Delete(key)
		}
		return true
	})
}

// cancelExec cancels the current context of the task, and with it each
// planner.Plan or worker.Execute in progress. Pause and the last-resort drain
// of the settle sequence both use it.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume removes the pause of a task and starts a new planner round. The next
// run of the task gets a new context that is not cancelled.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier after a delete starts. A resume at the
	// same time must never clear it. If it did, a planner or worker could start
	// again while the cleanup waits for the task operations to stop.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	t.Wake()
}

// execContextFor returns a live context of the task, derived from parent. It
// makes a new one if a previous pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never give a live context during a pause (this stops the race between claim and Execute)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task has a user pause.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	if !ok {
		return false
	}
	paused, isBool := v.(bool)
	assert.That(isBool, "paused flag must be a bool")
	return paused
}

// Started reports whether the engine loops of a task run.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity of a
// task (0 if there is no activity yet).
func (e *Engine) LastActivity(taskID string) int64 {
	v, ok := e.lastAct.Load(taskID)
	if !ok {
		return 0
	}
	at, isInt := v.(int64)
	assert.That(isInt, "last activity time must be an int64")
	return at
}

// BeginLLMCall counts the start of an actual provider call. BeginLLMCall and
// EndLLMCall count these calls apart from the task-operation counter of the
// scheduler. A task can have live loops that all wait for a trigger, and the UI
// must then show the task as idle.
func (e *Engine) BeginLLMCall(taskID string) {
	atomic.AddInt64(taskCounter(&e.llmCalls, taskID), 1)
}

// EndLLMCall counts the end of an actual provider call. The count does not go
// below 0.
func (e *Engine) EndLLMCall(taskID string) {
	v, ok := e.llmCalls.Load(taskID)
	if !ok {
		return
	}
	p, isCounter := v.(*int64)
	assert.That(isCounter && p != nil, "LLM call counter must be an *int64")
	if atomic.AddInt64(p, -1) <= 0 {
		atomic.StoreInt64(p, 0)
	}
}

// ActiveLLMCalls returns the number of provider calls of the task in progress.
func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	v, ok := e.llmCalls.Load(taskID)
	if !ok {
		return 0
	}
	p, isCounter := v.(*int64)
	assert.That(isCounter && p != nil, "LLM call counter must be an *int64")
	return atomic.LoadInt64(p)
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

// NewEngine returns an Engine for the tasks of m, with empty task state.
func NewEngine(m *Manager) *Engine {
	e := &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
	if m != nil {
		m.SetWorkerConfigChangedCallback(e.ReconcileDefaultWorkers)
	}
	return e
}

// registerWork records the cancel for the work that runs intentID now.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	assert.That(cancel != nil, "work cancel function must not be nil")
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle after Execute returns. The caller
// must call complete on the returned run after the last write of the intent
// state. A cancel handler that waits can then delete the blackboard output of
// the worker, and no late write can race it.
func (e *Engine) detachWork(intentID int64) (action string, run *workExecution) {
	e.workMu.Lock()
	run = e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no effect if the work is already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop the steer messages that a finished work did not get
	e.steerMu.Unlock()
	return action, run
}

// ControlWork asks for a pause or a cancel that the user can see, and waits
// until the worker stops all its writes. The API handler does the cancel
// cleanup after ControlWork returns. runWorkerStep commits the pause state itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	assert.That(ctx != nil, "work control context must not be nil")
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: intent %d has no running work at the moment (it may have finished or was never claimed)", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: intent %d is already executing a %s operation", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d %s to wrap up: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d %s to wrap up: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl removes only the hold of this caller when its wait stops.
// The work context stays cancelled. runWorkerStep knows the named cancel cause
// and puts the intent in the paused state, from which it can recover. This
// occurs also when the HTTP caller is gone.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

// transitionIntentState moves the intent from the expected state to state. It
// returns db.ErrIntentStateConflict when the intent is no longer in the
// expected state.
func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	changed, err := store.CompareAndSetIntentState(intentID, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: intent %d is no longer in the %s state", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

// SteerWork adds a message that changes the course of the work that runs
// intentID (the steer_work tool of the planner). The worker gives it to the
// model before its next tool call, and the model plans again. No kill is
// necessary. SteerWork returns an error if no work runs that intent now.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("steering message must not be empty")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("intent %d has no running work at the moment (it may have finished or was never claimed)", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer removes and returns the oldest steer message for intentID (FIFO),
// if there is one.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the hook runner of the guard, so the planner can steer a
// running work. Before each tool call, it takes the next steer message (if any)
// and stops the call. The model gets the message and plans its next step again,
// and does not run the tool. With no message, the guard works as before. The
// hooks also continue empty turns; see Stop.
type steerHooks struct {
	inner harness.HookRunner
	// steer holds the steer messages, and intentID is the intent of this work.
	// A nil steer gives no steer messages.
	steer    *Engine
	intentID int64
	// failLoop finds the same tool failure again and again in one worker run.
	// It stops the next same retry with a message to try a different path.
	failLoop *agent.FailLoopGuard
	// nudges counts the empty-turn messages that the hooks added for this
	// intent, up to limit. It is a pointer, because the harness keeps a copy of
	// steerHooks and all copies must share the count.
	nudges *atomic.Int64
	// limit is the maximum number of empty-turn messages. Engine.emptyTurnNudgeLimit()
	// gets it from the "empty response retry count". A value of 0 or less turns
	// this layer off (the user set it so).
	limit int
	// label has the form "worker-1 · #42", and only the log uses it.
	label string
	// budget returns why this intent or its task must stop, or "". budgetCalls
	// counts the tool calls after that. A pointer, for the same reason as nudges.
	budget      func() string // semscope: allow(NASA-P10-09) the worker and the tests give the budget source as a closure
	budgetCalls *atomic.Int64
}

// defaultEmptyTurnNudges is the default number of messages for an empty turn
// (thinking only, with no text and no tool call). It is equal to the default of
// the empty-response retry of the SDK (emptyResponseRetries in
// norma/llm/openai.go). The two layers share one setting, so their defaults
// agree. Engine.emptyTurnNudgeLimit gets the value.
//
// This number is the total for one intent, not N in a row. The stopHookActive
// of the harness already limits a row of empty turns to one message. If the turn
// after the message is empty again, the harness does not call the Stop hook and
// the run ends. The count starts again only after a real tool turn
// (norma/harness/query.go:534). So this gate stops the loop "tool, empty,
// message, tool, empty", which can use all of the intent budget.
const defaultEmptyTurnNudges = 2

// emptyTurnNudge is the message that the hooks add on an empty turn.
//
// For the harness such a turn is a normal end (stop_reason=end_turn with no
// tool_use). None of the five LLM retry layers applies: it is not an error, and
// the model thought but did not act. The empty-response retry of the SDK cannot
// find it either. That retry looks for a turn with no events, and a thinking
// delta is an event (SEThinkingDelta in norma/llm/openai.go). Also, that layer
// sends the full prompt again with no change. When the context causes the empty
// turn, the same prompt only makes the model think again. So these hooks add a
// message, and the model continues from its thinking. Only a different input
// gives the model a reason to act differently.
const emptyTurnNudge = "[Empty-turn reminder] Your previous turn only output your thinking: you gave no text reply and called no tool, " +
	"so that turn produced nothing. Go straight to the next step you just decided on: either call a tool or write out your conclusion. Do not repeat your thinking."

// isThinkingOnlyTurn reports whether the last assistant turn gave no text and
// no tool call, so the model used all of the round for thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

// PreToolUse gives a steer message to the model in place of the tool call, or
// stops the call for the budget or a failure loop. If not, it asks the inner hooks.
func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (block bool, reason string, rewritten []byte) {
	if h.steer != nil {
		if msg, ok := h.steer.drainSteer(h.intentID); ok {
			return true, "[Real-time steering from the Planner] " + msg +
				"\n(This is an immediate instruction from the Planner for this intent; this tool call was NOT executed, so adjust your next step accordingly. If it conflicts with what you currently intend to do, this instruction takes precedence.)", nil
		}
	}
	if blocked, msg := h.checkBudget(name); blocked {
		return true, msg, nil
	}
	if h.failLoop != nil {
		if blocked, msg := h.failLoop.Check(name, input); blocked {
			log.Printf("[work %s] blocking repeated failing tool call %s", h.label, name)
			return true, msg, nil
		}
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

// PostToolUse records the tool result for the failure loop guard, then calls
// the inner hooks.
func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.failLoop != nil {
		h.failLoop.Record(name, input, result, isErr)
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop adds one more layer on top of the guard: it continues an empty turn.
// When the model gives only thinking, with no text and no tool call, the
// harness takes this as a normal end. It then ends with an empty summary
// (ReasonCompleted and asst.Text() in query.go). An intent that is not done
// then stops halfway. So Stop adds a message, and the model continues from its
// thinking.
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (prevent bool, blocking []string, msg string) {
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// If inner stops the run, or adds its own message, keep its result and add
	// nothing. A limit of 0 or less means that the user set the "empty response
	// retry count" to -1 and turned this layer off.
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || h.budgetReached() || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] empty turn (thinking only, no text, no tool) reached the continuation limit %d, letting the run finish", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] empty turn (thinking only, no text, no tool), injecting a continuation instruction (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the work that runs intentID (the kill_work tool of the
// planner). The agent-core session of the work stops soon after its ctx stops.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("intent %d has no running work at the moment (it may have finished or was never claimed)", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster gives the live activity pub/sub of the engine (the SSE handler uses it).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity stores one step AND sends it to the live subscribers. One
// function does both, so the store and the SSE stream always agree.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// The engine must not drop a record without a log line. A lost record
		// breaks the link between a command and its result in the trace. A
		// tool_use without its tool_result shows as running for all time. A lost
		// 'result' or 'round' record leaves the session with no summary. One
		// error line has all the data for a root-cause check. It has the reason
		// class, a summary preview and the count of lost records of the task. On
		// the FK case, it also has a live check of the parent exploration.
		n := e.bumpDrop(t.ID)
		diag := ""
		if isFKViolation(err) {
			diag = e.fkDiagnostic(t)
		}
		log.Printf("[activity] task %s dropped an activity record (drop #%s for this task) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%s: %s%s",
			strconv.Quote(t.ID), strconv.FormatInt(n, 10), strconv.Quote(r.Worker), strconv.Quote(r.Kind), strconv.Quote(r.Tool), strconv.Quote(r.ToolUseID), dropReason(err), strconv.Quote(preview(r.Summary, 80)), strconv.Quote(err.Error()), diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// fkDiagnostic reads the live database after an FK-parent failure (23503). The
// log then records WHY the engine cannot reach the exploration (row gone, or
// wrong expID), and not only the failure.
func (e *Engine) fkDiagnostic(t *Task) string {
	storeID := t.Store.ID()
	exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID)
	if dErr != nil {
		return fmt.Sprintf(" | FK diagnostic query failed (store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
	}
	return fmt.Sprintf(" | FK diagnostics: store.expID=%d task.ExpID=%d exploration_exists=%v tasks_referencing_it=%d MAX(exploration.id)=%d",
		storeID, t.ExpID, exists, refs, maxID)
}

// appendActivity stores one activity row. It tries again a small number of
// times when the write fails. The planner and the workers can insert into the
// activity log of the same exploration at the same time, and some of these
// inserts fail. Two quick retries recover most of them. The log shows each
// failure with its database error, so a root-cause check is possible.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s write succeeded on retry %d (worker=%s kind=%s tool=%s)",
					strconv.Quote(t.ID), attempt, strconv.Quote(r.Worker), strconv.Quote(r.Kind), strconv.Quote(r.Tool))
			}
			return id, nil
		}
		log.Printf("[activity] task %s write failed (attempt %s/3, worker=%s kind=%s tool=%s expID=%s): %s",
			strconv.Quote(t.ID), strconv.Itoa(attempt), strconv.Quote(r.Worker), strconv.Quote(r.Kind), strconv.Quote(r.Tool), strconv.FormatInt(t.Store.ID(), 10), strconv.Quote(err.Error()))
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness installs the global test "the user set an LLM provider" (Ready()
// and the llm_configured indicator read it). The server calls it one time at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn } // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state

// SetAgentResolver installs a planner/worker resolver for each task (the server
// gives it). The server calls it one time at startup, before a task loop runs,
// so the reads need no lock.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) { // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state
	assert.That(e != nil, "engine must not be nil")
	e.resolver.Store(&agentResolver{fn: fn})
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// go to the global provider. Failover chains of a task use it, so a chain with
// no profile left cannot go around its limit without a sign.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) { // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state
	assert.That(e != nil, "engine must not be nil")
	e.resolver.Store(&agentResolver{fn: fn, authoritative: true})
}

// agentResolver is a planner/worker resolver and whether its nil result is
// final. The engine keeps both in one value, so a reader never sees the
// function of one resolver with the flag of another.
type agentResolver struct {
	fn            func(t *Task) (*agent.Planner, *agent.Worker) // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state
	authoritative bool
}

// resolverAuthoritative reports whether the installed resolver is authoritative.
func (e *Engine) resolverAuthoritative() bool {
	r := e.resolver.Load()
	return r != nil && r.authoritative
}

// SetWorkerResolver installs the resolver that gives the worker of a slot with
// a pinned LLM profile.
func (e *Engine) SetWorkerResolver(fn func(t *Task, slot WorkerSlot) (*agent.Worker, error)) { // semscope: allow(NASA-P10-09) the server installs this callback at startup because it closes over the server state
	e.workerResolve = fn
}

// reportSlotAvailability records whether the pinned profile of a slot is
// available, and adds an activity when this changes. It repeats the
// unavailable activity at most one time in 5 minutes.
func (e *Engine) reportSlotAvailability(t *Task, slot WorkerSlot, err error) {
	key := t.ID + "/" + slot.Name
	now := time.Now()
	value, loaded := e.slotState.LoadOrStore(key, slotAvailability{available: err == nil, lastEmit: now})
	state, ok := value.(slotAvailability)
	assert.That(ok, "slot state must be a slotAvailability")
	if err == nil {
		if loaded && !state.available {
			e.slotState.Store(key, slotAvailability{available: true, lastEmit: now})
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: fmt.Sprintf("LLM profile #%d bound to %s is available again; it can resume claiming work", slot.ProfileID, slot.Name)})
		}
		return
	}
	switch {
	case loaded && state.available:
		state.available = false
		state.lastEmit = now
		e.slotState.Store(key, state)
	case loaded && now.Sub(state.lastEmit) < 5*time.Minute:
		return
	default:
		state = slotAvailability{available: false, lastEmit: now}
		e.slotState.Store(key, state)
	}
	summary := fmt.Sprintf("LLM profile #%d bound to %s is unavailable (deleted or invalid); this session stops claiming work and does not fall back to the default model", slot.ProfileID, slot.Name)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: summary, Detail: err.Error()})
	log.Printf("[worker %s] task %s pinned profile #%d unavailable: %v", slot.Name, t.ID, slot.ProfileID, err)
}

// snapshotFor returns the planner and worker of a task, from the resolver of
// the task router. A nil,nil result means that the task cannot run now (for
// example, its failover chain has no profile left). There is no fallback to
// the global pair.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if r := e.resolver.Load(); r != nil && r.fn != nil {
		p, w := r.fn(t)
		if (p != nil && w != nil) || r.authoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether the user set a global LLM provider (the server gives
// the readiness test at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a task can get a planner/worker pair. A task can
// have its own profile chain that runs when the user set no global default provider.
// So the task status must not use Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop and N worker loops of a task. The loops always
// run, but do nothing until the user sets an LLM. So a task that the user
// makes with no LLM starts itself when the user sets one in the UI.
func (e *Engine) Run(ctx context.Context, t *Task) {
	assert.That(t != nil && t.Store != nil, "task and its store must not be nil")
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Wake() // the loops run already: only start a planner round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	pool := &taskWorkerPool{runtime: rt, task: t, loops: make(map[string]*workerSlotRuntime)}
	e.workerPools.Store(t.ID, pool)
	e.deleteMu.RUnlock()
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	e.ReconcileWorkers(t)
	e.startDeadlineCoordinator(ctx, t) // timer of the task-level timeout (only when timeout>0; one per task)
	// Start the first planner round only when the task has no active intents
	// (open or running). Seed intents are open, or the workers above claimed them
	// already. In both cases there is work to do, so the first planner round
	// does not start. The workers claim the seed intents, and NotifyDone or the
	// heartbeat wakes the planner when they end.
	// ⚠️ Do not use Frontier, which counts only open intents. A worker claim
	// (open→running) races with this check and can cause a wrong start. After a
	// restart, only running intents can stay, and the same rule applies to them.
	has, err := t.Store.HasActiveIntent()
	if err != nil {
		log.Printf("[engine] task %s active intent check failed: %v", t.ID, err)
	}
	if !has {
		t.Wake() // start the first planner round (the planner acts when the LLM is ready)
	}
}

// workerSlotsForTask keeps a worker count that the task sets itself. Tasks
// with the global default get its model pools and their pinned profiles.
func workerSlotsForTask(t *Task, pools []WorkerPool, global int) ([]WorkerSlot, error) {
	if t != nil && t.lifecycleSnapshot().WorkerCount > 0 {
		return ExpandWorkerSlots(nil, workerCountForTask(t, global))
	}
	return ExpandWorkerSlots(pools, global)
}

// workerCountForTask returns the worker count of the task, up to
// db.MaxTaskWorkerCount, or global when the task sets no count.
func workerCountForTask(t *Task, global int) int {
	if t != nil {
		if count := t.lifecycleSnapshot().WorkerCount; count > 0 {
			if count > db.MaxTaskWorkerCount {
				return db.MaxTaskWorkerCount
			}
			return count
		}
	}
	return global
}

// plannerHeartbeatInterval returns the planner heartbeat interval of the task.
// db.CreateTask already sets a value below 600 to 600. This is one more check
// against bad values in memory.
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // lower bound = default = 600 (10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer sets a Timer again, also when it fired already (the usual
// Stop, drain, Reset pattern).
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// plannerLoop runs a planner round for each wake-up and each heartbeat of the
// task, until ctx stops.
func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// The loop sets the heartbeat timer when it starts, so the time counts from
	// the task start. A seed task skips the first planner round (Run does not
	// start it when the frontier has intents) and waits here. The heartbeat
	// still starts the first planner round at "task start + interval". After
	// that, each wake-up (edge or heartbeat) sets the timer again. So the time
	// counts from the last planner trigger of any kind.
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			e.runPlannerRound(ctx, t, "edge") // worker done / finding / kill / resume / first round of a seed task
		case <-heartbeat.C:
			// Safety net at intervals: it stops a deadlock, wakes the planner to
			// watch the workers in progress (steer/kill), and checks again.
			e.runPlannerRound(ctx, t, "heartbeat")
		}
		// Set the heartbeat again after each wake-up (edge or heartbeat): each
		// planner trigger starts this idle timer again.
		resetPlannerTimer(heartbeat, interval)
	}
}

// debouncePlanner waits for the debounce time and takes all wake-ups in that
// time, so a burst of changes gives one planner round.
func (e *Engine) debouncePlanner(t *Task) {
	timer := time.NewTimer(e.debounce)
	for waiting := true; waiting; {
		select {
		case <-t.notify:
		case <-timer.C:
			waiting = false
		}
	}
}

// plannerHeld reports whether the task must not plan now.
func (e *Engine) plannerHeld(t *Task) bool {
	if e.IsPaused(t.ID) {
		return true // user pause: do not plan
	}
	if e.isBudgetHeld(t.ID) || e.taskOverBudget(t.ID) {
		return true // the task reached its run budget: it pauses when its work ends
	}
	if e.IsDeleting(t.ID) {
		return true
	}
	// A terminal task (all goals met, so done, or failed) has no more runs. A
	// resume or a wake-up must NOT plan again, for example the auto-resume of
	// the active task after a restart. A new round uses an LLM round and only
	// checks a result that is already final.
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return true
	}
	// The wrap-up of the task-level timeout is in progress. Drop the usual
	// wake-ups: the wrap-up writes of workers and the wake-up of Resume start no
	// usual planner rounds now. The coordinator (settleTask) starts the last
	// round itself, and that round does not come here.
	return e.isSettling(t.ID)
}

// runPlannerRound runs one planner round, with the debounce and the guards.
// src only tells the trigger sources apart in the log.
func (e *Engine) runPlannerRound(ctx context.Context, t *Task, src string) {
	e.debouncePlanner(t)
	planner := e.finalRoundPlanner(t)
	if planner == nil {
		return // idle until the user sets an LLM
	}
	if e.plannerHeld(t) || e.finishGoallessTask(t) {
		return
	}
	if e.stopIdleSearch(ctx, t) || e.stopStalledSearch(ctx, t) {
		return
	}
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)
	if err := e.m.StartTaskRunSegment(t.ID); err != nil {
		log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
	}
	e.stampFirstRun(t) // first real planner round: set first_run_at and the deadline (only for tasks with a timeout)
	e.touch(t.ID)
	emit := engineProxyAwareEmitter{e: e, t: t}
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t) // a pause can cancel it; it carries the task deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		return
	}
	log.Printf("[planner] task %s planning... (triggered by %s)", t.ID, src)
	// Round marker: each Plan() is one planner round. Add a boundary, so the UI
	// can show the rounds apart in the transcript (kind='round').
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("Planning round %d", e.nextPlannerRound(t.ID))})
	// The triggers of this round (worker done or finding). The debounce can join
	// a burst, so there can be more than one. Time and heartbeat wake-ups have none.
	triggers := t.drainTriggers()
	taskID := taskIDNumber(t)
	intentsBefore := e.intentCount(t)
	e.BeginLLMCall(t.ID)
	met, reason, err := planner.Plan(ectx, taskID, e.m.assets, t.Store, t.Goal, triggers, emit)
	e.EndLLMCall(t.ID)
	e.applyPlanResult(t, met, reason, err, ectx.Err() != nil)
	if !met && err == nil && ectx.Err() == nil {
		e.noteStalledRound(t, intentsBefore)
	}
	e.touch(t.ID)
}

// finishGoallessTask handles a task with no open goals (the user gave the
// intents directly), and reports whether it did. The planner does not run for
// such a task. If it ran, it could judge the goals met, call cancelExec, and
// kill the intents of the user. The frontier tells whether the task ends: with
// open or running intents, the task stays running and waits. With no intents
// left, the task ends as done. This part is pure Go: it makes no LLM call and adds
// no round marker.
func (e *Engine) finishGoallessTask(t *Task) bool {
	open, err := t.Store.HasOpenGoal()
	if err != nil || open {
		return false
	}
	t.drainTriggers() // drop the done/finding triggers, so they do not grow without limit in a long goalless session
	active, err := t.Store.HasActiveIntent()
	if err != nil || active {
		return true
	}
	// The frontier is empty and no intent runs, so wrap up. The Guarded call is
	// a compare-and-set, so it does not overwrite a pause, delete or timeout
	// wrap-up that changes the state at the same time.
	won, err := e.m.SetTaskStatusGuarded(t.ID, "done")
	if err != nil {
		log.Printf("[goalless] task %s failed to write done at wrap-up: %v", t.ID, err)
		return true
	}
	if won {
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: "All goals are met and the directly submitted intents have finished; task complete"})
	}
	return true
}

// applyPlanResult logs the result of a planner round. When the planner judged
// all goals met, it stores the done status and stops the running workers.
// cancelled tells that the round context stopped before Plan returned.
func (e *Engine) applyPlanResult(t *Task, met bool, reason string, err error, cancelled bool) {
	switch {
	case err != nil && !cancelled:
		log.Printf("[planner] task %s planning failed: %v", t.ID, err)
		if e.proxyFailure != nil && isProxyFailure(err) {
			e.proxyFailure(t.ID, err)
		}
	case met:
		log.Printf("[planner] task %s judged goals met: %s", t.ID, reason)
		// All goals are met: store the done status (the DTO of the frontend shows
		// this terminal state first).
		if err := e.m.SetTaskStatus(t.ID, "done"); err != nil {
			log.Printf("[planner] task %s failed to persist the done status: %v", t.ID, err)
		}
		// The planner judged the task complete, so cancel the running workers at
		// once: their current intents do not matter now. On the next loop, the
		// workers stop at the terminal-state gate and claim no new intents. The
		// cancelled runs go to the "task already complete" branch of
		// settleStoppedIntent, which marks them stopped (not blocked).
		e.cancelExec(t.ID, agent.AbortGoalMet)
	default:
		log.Printf("[planner] task %s planning finished", t.ID)
	}
}

// taskIDNumber returns the numeric id of the task. It logs an id that is not a
// number.
func taskIDNumber(t *Task) int64 {
	n, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		log.Printf("[engine] task %s has an id that is not a number: %v", strconv.Quote(t.ID), err)
	}
	return n
}

// workerLoop claims intents for one worker slot and runs them, until the slot
// stops (retire, delete or task stop).
func (e *Engine) workerLoop(ctx context.Context, t *Task, slot WorkerSlot, control *workerSlotRuntime) {
	for !workerRetired(control) {
		worker := e.slotWorker(t, slot)
		nap, stop := e.workerNap(t, worker)
		if stop {
			return
		}
		if nap > 0 {
			if idleWait(control, nap) {
				return
			}
			continue
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		intent := e.claimForSlot(t, slot.Name, control)
		if intent != nil {
			log.Printf("[worker %s] task %s claimed intent #%d", slot.Name, t.ID, intent.ID)
			run := worker
			if slot.ProfileID == 0 {
				run = e.workerForTier(t, intent, worker)
			}
			e.runIntent(ctx, t, slot.Name, run, intent, "", "")
		}
		e.decInflight(t.ID)
		if intent == nil && idleWait(control, 800*time.Millisecond) {
			return
		}
	}
}

// workerRetired reports whether the slot stopped its idle waits (retire, or
// the end of the task runtime).
func workerRetired(control *workerSlotRuntime) bool {
	return control.idleCtx.Err() != nil
}

// idleWait waits d in the idle context of the slot, and reports whether that
// context stopped before the end of the wait.
func idleWait(control *workerSlotRuntime, d time.Duration) bool {
	return sleepCtx(control.idleCtx, d)
}

// slotWorker returns the worker of the slot, or nil when the slot cannot work
// now. A slot with a pinned profile uses only that profile.
func (e *Engine) slotWorker(t *Task, slot WorkerSlot) *agent.Worker {
	if slot.ProfileID <= 0 {
		_, worker := e.snapshotFor(t)
		return worker
	}
	worker, err := e.pinnedSlotWorker(t, slot)
	e.reportSlotAvailability(t, slot, err)
	if err != nil {
		return nil
	}
	return worker
}

// pinnedSlotWorker returns the worker of the pinned profile of the slot.
func (e *Engine) pinnedSlotWorker(t *Task, slot WorkerSlot) (*agent.Worker, error) {
	if e.workerResolve == nil {
		return nil, errors.New("pinned worker resolver unavailable")
	}
	worker, err := e.workerResolve(t, slot)
	if worker == nil && err == nil {
		return nil, errors.New("pinned worker resolver returned no worker")
	}
	return worker, err
}

// workerNap returns how long a worker must wait before its next claim, or 0
// when it can claim now. stop is true when the worker loop must end.
func (e *Engine) workerNap(t *Task, worker *agent.Worker) (nap time.Duration, stop bool) {
	if worker == nil {
		return 1500 * time.Millisecond, false
	}
	if e.IsPaused(t.ID) {
		return 1000 * time.Millisecond, false // user pause: do not claim or run intents
	}
	if e.isBudgetHeld(t.ID) || e.taskOverBudget(t.ID) {
		return 1000 * time.Millisecond, false // the task reached its run budget: claim no new intents
	}
	if e.IsDeleting(t.ID) {
		return 0, true
	}
	if e.isSettling(t.ID) {
		// The task timeout wrap-up is in progress: claim no new intents. The
		// running intents wrap up themselves, and the coordinator waits for them.
		return 1000 * time.Millisecond, false
	}
	if isTerminalStatus(e.m.TaskStatus(t.ID)) {
		// The task is terminal (done/failed/timeout): claim no intents that stay,
		// and do not spin on the frontier after the task ends.
		return 1000 * time.Millisecond, false
	}
	return 0, false
}

// claimForSlot claims the next open intent for the slot. A resize and the next
// claim share the pool lock. After a retire request, this slot cannot claim
// again. The run itself keeps the task context.
func (e *Engine) claimForSlot(t *Task, name string, control *workerSlotRuntime) *db.Node {
	control.pool.mu.Lock()
	defer control.pool.mu.Unlock()
	if workerRetired(control) {
		return nil
	}
	return e.claimNext(t, name)
}

// intentRun holds the data of one run of a claimed intent.
type intentRun struct {
	t         *Task
	name      string
	worker    *agent.Worker
	intent    *db.Node
	requestID string
	message   string
	taskID    int64
	hooks     steerHooks
	emit      engineProxyAwareEmitter
}

// intentResult is the result of the last worker run of an intent.
type intentResult struct {
	reason harness.TerminalReason
	wrote  agent.WriteCounts
	err    error
}

// runIntent runs one intent that a worker claimed (state=running), and writes
// its last state. The worker loop of the pool calls it. The handler of human
// messages calls it too, through runDetachedIntent, in its own goroutine out of
// the pool. So the logic for the run, the retry and the state write is in one
// place. A message that is not empty goes to ExecuteWithMessage as the input of
// this turn. requestID is the key of the transcript marker, so a model_error
// retry does not add the message again. The caller must hold one task operation
// for the full sequence. A delete then cannot see the task as quiet between the
// LLM return and the last database writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	assert.That(t != nil && worker != nil && intent != nil, "task, worker and intent must not be nil")
	e.stampFirstRun(t) // first real run: set first_run_at and the deadline (only for tasks with a timeout)
	e.touch(t.ID)
	run := &intentRun{t: t, name: name, worker: worker, intent: intent, requestID: requestID, message: message,
		emit: engineProxyAwareEmitter{e: e, t: t}}
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t) // a pause can cancel it; it carries the task deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to roll back after claim: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	if err := e.m.StartTaskRunSegment(t.ID); err != nil {
		log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
	}
	// A child context for each work, so the kill_work of the planner can stop
	// only this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, workCancel)
	// The hooks wrap the guard hooks. steer_work can then change the course of
	// THIS intent while it runs (the worker gets it before its next tool call).
	label := fmt.Sprintf("%s · #%d", name, intent.ID)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, engineTaskEmitter{nodeID: intent.ID, worker: name, emit: run.emit})
	run.hooks = e.newSteerHooks(t, intent.ID, label)
	defer e.forgetBudget(t.ID, intent.ID)
	run.taskID = taskIDNumber(t)
	res := e.executeIntent(workCtx, ectx, run)
	e.settleIntent(workCtx, ectx, run, res)
	return true
}

// newSteerHooks returns the hooks of one intent run. The engine makes the
// nudges count once for each intent, out of the model_error retry loop. The
// empty-turn limit is a total for the intent, and a retry must not reset it.
func (e *Engine) newSteerHooks(t *Task, intentID int64, label string) steerHooks {
	return steerHooks{
		inner:    t.Guard.Hooks(),
		steer:    e,
		intentID: intentID,
		failLoop: agent.NewFailLoopGuard(0),
		nudges:   &atomic.Int64{},
		limit:    e.emptyTurnNudgeLimit(),
		label:    label,
		budget: func() string {
			reason, taskWide := e.budgetReason(t.ID, intentID)
			// checkBudget stops a tool call only for a reason that is not
			// empty, so a stop of the full task must have a reason.
			assert.That(reason != "" || !taskWide, "a task-wide budget stop must have a reason")
			return reason
		},
		budgetCalls: &atomic.Int64{},
	}
}

// executeIntent runs the worker on the intent. After a model_error end, it runs
// the worker again a small number of times, with a wait before each run. It
// tries again only while the intent belongs to this work, and the task has no
// pause, kill, cancel or wrap-up. If not, the branches of settleIntent handle
// the stop. No retries occur during the wrap-up, so the wait does not use the
// wrap-up time of the other workers.
func (e *Engine) executeIntent(workCtx, ectx context.Context, run *intentRun) intentResult {
	t := run.t
	e.BeginLLMCall(t.ID)
	res := e.executeOnce(workCtx, run)
	if res.err != nil && e.proxyFailure != nil && isProxyFailure(res.err) {
		e.proxyFailure(t.ID, res.err)
	}
	e.EndLLMCall(t.ID)
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(res.reason, res.err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s intent #%d ended in model_error, retrying in %v (%d/%d)",
			run.name, t.ID, run.intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // a kill or pause during the wait: the branches of settleIntent handle it
		}
		e.BeginLLMCall(t.ID)
		res = e.executeOnce(workCtx, run)
		e.EndLLMCall(t.ID)
	}
	return res
}

// executeOnce runs the worker one time on the intent. With a chat message, the
// message is the input of this turn.
func (e *Engine) executeOnce(workCtx context.Context, run *intentRun) intentResult {
	var res intentResult
	notifyFinding := taskNotifier{t: run.t}
	if run.message != "" {
		res.reason, res.wrote, res.err = run.worker.ExecuteWithMessage(workCtx, run.name, run.taskID, e.m.assets, run.t.Store, run.intent, run.hooks, run.emit, e.m.enrich, notifyFinding, run.requestID, run.message)
	} else {
		res.reason, res.wrote, res.err = run.worker.Execute(workCtx, run.name, run.taskID, e.m.assets, run.t.Store, run.intent, run.hooks, run.emit, e.m.enrich, notifyFinding)
	}
	return res
}

// settleIntent writes the last state of the intent after its run, and then
// tells a control handler that waits that the work is complete.
func (e *Engine) settleIntent(workCtx, ectx context.Context, run *intentRun, res intentResult) {
	// Read the kill state before detachWork cancels workCtx. A kill means that
	// the planner (kill_work) cancelled the ctx of this work while the TASK ctx
	// still runs. A pause cancels the task ctx (ectx). After detachWork,
	// workCtx.Err() is always set (detachWork cancels it), and each complete
	// work then gets the wrong stopped mark.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, work := e.detachWork(run.intent.ID)
	// A caller can stop its wait and release its hold in memory before the
	// agent stops. The named context cause stays the authority, and still puts
	// the stopped run in a state from which it can recover.
	if action == "" {
		action = userWorkAction(workCause)
	}
	if action == "pause" || action == "cancel" {
		work.complete(e.parkControlledIntent(run, action))
		return
	}
	if !e.settleStoppedIntent(ectx, run, res.wrote, killed) {
		e.finishIntent(run, res)
	}
	work.complete(nil)
}

// userWorkAction returns the user action ("pause" or "cancel") that the cancel
// cause of a work names, or "".
func userWorkAction(cause error) string {
	switch {
	case errors.Is(cause, agent.AbortWorkPausedByUser):
		return "pause"
	case errors.Is(cause, agent.AbortWorkCancelledByUser):
		return "cancel"
	}
	return ""
}

// parkControlledIntent puts the intent of a work that the user paused or
// cancelled in the paused state. For a cancel, the API handler does the cleanup
// after that. If the request stops after the cancel, the intent can recover,
// and a later cancel can end the cleanup. No running row stays without a work.
func (e *Engine) parkControlledIntent(run *intentRun, action string) error {
	t, intent, name := run.t, run.intent, run.name
	err := transitionIntentState(t.Store, intent.ID, "running", "paused")
	if action == "pause" {
		if err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the paused state: %v", name, t.ID, intent.ID, err)
			return err
		}
		log.Printf("[worker %s] task %s intent #%d paused", name, t.ID, intent.ID)
	} else {
		if err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the cancel fence: %v", name, t.ID, intent.ID, err)
			return err
		}
		log.Printf("[worker %s] task %s intent #%d stopped, awaiting cancel cleanup", name, t.ID, intent.ID)
	}
	e.touch(t.ID)
	return nil
}

// settleStoppedIntent writes the state of an intent whose run stopped before
// its end (task pause, timeout wrap-up, task done, or planner kill). It reports
// whether the run stopped so.
func (e *Engine) settleStoppedIntent(ectx context.Context, run *intentRun, wrote agent.WriteCounts, killed bool) bool {
	t, intent, name := run.t, run.intent, run.name
	// A pause cancelled this run. Put the intent back in the frontier, so a
	// worker claims it again on resume. The worker then continues the previous
	// LLM conversation from its transcript, and does not start again from zero.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to roll back on task pause: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// The last-resort cancel of the task timeout wrap-up (not a pause, not a
	// kill) stopped this run. Mark it exhausted (wrapped up), not blocked. The
	// worker usually wrote its results back in the wrap-up time.
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the timeout wrap-up state: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d ended by the task timeout wrap-up (exhausted), wrote back %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// The planner judged the task complete (done in the usual path), and its
	// cancelExec stopped this run. The result of the intent does not matter now.
	// Mark it stopped (not blocked), so the intent states of a done task stay clean.
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the terminal stop: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d cancelled because the task is complete (stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// The planner killed it: mark it stopped (write back no results, and do not
	// claim it again).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the planner stop: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d killed (stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Wake()
		return true
	}
	return false
}

// finishIntent writes the terminal state of an intent whose run ended, and
// wakes the planner.
func (e *Engine) finishIntent(run *intentRun, res intentResult) {
	t, intent, name := run.t, run.intent, run.name
	if res.err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, res.err)
	}
	state := intentEndState(name, intent.ID, res)
	if state == "blocked" && isTaskLLMChainExhausted(res.err) {
		if err := t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist the LLM quota block: %v", name, t.ID, intent.ID, err)
		}
	} else if stateErr := transitionIntentState(t.Store, intent.ID, "running", state); stateErr != nil {
		log.Printf("[worker %s] task %s intent #%d failed to persist terminal state %s: %v", name, t.ID, intent.ID, state, stateErr)
	}
	log.Printf("[worker %s] task %s intent #%d finished: %s (wrote back %s)", name, t.ID, intent.ID, state, res.wrote)
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // the results changed the graph: wake the planner (with the id of the intent that ended)
}

// intentEndState returns the terminal state of an intent from the result of
// its run. The step limit is not done: max_turns gives exhausted. The planner
// then knows that a worker tried this path but did not end it, and needs a
// different angle. It does not take the path as covered and skip it for all
// time. An error gives blocked, and a normal end gives done.
func intentEndState(name string, intentID int64, res intentResult) string {
	switch {
	case res.err != nil:
		return "blocked"
	case res.reason == harness.ReasonMaxTurns:
		log.Printf("[worker %s] intent %d hit the step limit (exhausted), wrote back %s this run", name, intentID, res.wrote)
		return "exhausted"
	case res.reason == harness.ReasonTimeout:
		log.Printf("[worker %s] intent %d run timed out (exhausted), wrote back %s after wrap-up", name, intentID, res.wrote)
		return "exhausted"
	}
	return "done"
}

// runDetachedIntent runs one paused intent OUT of the worker pool, in its own
// goroutine (the path of human messages). It moves the intent from paused to
// running itself (never through 'open'). The pool claims only 'open', so it
// can never race this run. The rule "one run at most for each intent" stays
// true: the CAS is the only entry, and the pause cleared work[intentID] when
// it ended. This run does not wait for a frontier slot. So a user message
// continues the worker at once, also when all pool slots are busy. The chat
// handler of the main agent starts its run directly in the same way. The new
// goroutine owns one task operation for the full run. Its context comes from
// ctx: give the server root, never the HTTP request. A lost connection then
// cannot leave the run without an owner, and a task pause, delete or shutdown
// still stops it. runDetachedIntent returns an error if it cannot start the
// run, and then does not change the intent.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	worker, err := e.detachedWorker(t, node.Owner)
	if err != nil {
		return err
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: intent is no longer in the paused state", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts. It then
	// comes before each worker step, and never shows when the run does not
	// occur. Keep the UI text short. ExecuteWithMessage writes the reference
	// snapshot that the server found into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // the goroutine now owns the task operation
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage)
	}()
	return nil
}

// detachedWorker returns the worker for a detached run of an intent of owner.
// It uses the pinned profile of the owner slot if there is one, and if not
// the worker of the task.
func (e *Engine) detachedWorker(t *Task, owner string) (*agent.Worker, error) {
	worker, err := e.pinnedOwnerWorker(t, owner)
	if err != nil {
		return nil, err
	}
	if worker == nil {
		_, worker = e.snapshotFor(t)
		if worker == nil {
			return nil, fmt.Errorf("worker is not ready yet")
		}
	}
	return worker, nil
}

// pinnedOwnerWorker returns the worker of the pinned profile of the owner
// slot. It returns nil and no error when the slot has no pinned profile.
func (e *Engine) pinnedOwnerWorker(t *Task, owner string) (*agent.Worker, error) {
	value, ok := e.slotPlans.Load(t.ID)
	if !ok {
		return nil, nil
	}
	plan, ok := value.(map[string]int64)
	if !ok {
		return nil, nil
	}
	profileID, pinned := plan[owner]
	if !pinned || profileID <= 0 {
		return nil, nil
	}
	if e.workerResolve == nil {
		return nil, fmt.Errorf("the intent's LLM profile #%d is unavailable: pinned worker resolver unavailable", profileID)
	}
	worker, err := e.workerResolve(t, WorkerSlot{Name: owner, ProfileID: profileID})
	if err == nil && worker == nil {
		err = errors.New("worker resolver returned no worker")
	}
	if err != nil {
		return nil, fmt.Errorf("the intent's LLM profile #%d is unavailable: %w", profileID, err)
	}
	return worker, nil
}

// taskExecutionPaused reports whether cause is a pause of the full task (and
// not a kill or a user action on one work).
func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_schedule", "paused_by_user", "paused_by_orchestrator", "paused_by_proxy", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted":
		return true
	default:
		return false
	}
}

// sleepCtx waits d, and reports whether ctx stopped before the end of the wait.
func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// claimNext claims the first open intent of the frontier that it can get for
// the worker name.
func (e *Engine) claimNext(t *Task, name string) *db.Node {
	fr, err := t.Store.Frontier(20)
	if err != nil {
		log.Printf("[worker %s] task %s failed to read the frontier: %v", name, t.ID, err)
		return nil
	}
	for _, in := range fr {
		ok, err := t.Store.ClaimIntent(in.ID, name)
		if err != nil {
			log.Printf("[worker %s] task %s failed to claim intent #%d: %v", name, t.ID, in.ID, err)
			continue
		}
		if ok {
			return in
		}
	}
	return nil
}

// engineTaskEmitter adds the intent node and the worker name to each activity
// that the intercept layer gives, and sends it to emit.
type engineTaskEmitter struct {
	nodeID int64
	worker string
	emit   agent.ActivityEmitter
}

// EmitActivity sets the node and worker of a, and sends it on.
func (e engineTaskEmitter) EmitActivity(a db.Activity) {
	nid := e.nodeID
	a.NodeID, a.Worker = &nid, e.worker
	if e.emit != nil {
		e.emit.Emit(a)
	}
}
