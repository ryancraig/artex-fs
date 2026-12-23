package server

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared sequence after the server makes a task through ANY path
// (HTTP createTask or the spawn_task tool of the main agent). So the two paths do not copy the same code:
//  1. seed the root assets for the event-driven loop;
//  2. optional seed intents, so that the workers start at once and do not wait for the first planner round;
//  3. split the goal in the background. This emits a "Round 0 · Goal decomposition" round,
//     the LLM steps, and each goal, and the page shows all of them. Then engine.Run starts
//     the engine only when the goal nodes are ready, so the planner cannot run before the goals.
//
// The function is asynchronous (a goroutine), so the caller returns at once and the two paths do the same thing.
// The task is there at once, and the split of the goal occurs in the background.
func (s *Server) launchTask(ctx context.Context, t *Task, seedText string, seedFirstIntent bool) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seed(t, seedText)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(ctx, t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s failed to start: %v", t.ID, err)
	}
}

func (s *Server) startTaskEngine(ctx context.Context, t *Task) {
	// The engine outlives the request that starts it, so it runs on the server context.
	run := s.runParentContext(ctx)
	ctx = s.engine.execContextFor(run, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: "Round 0 · Goal decomposition"})
	goals := s.createGoals(ctx, t, engineActivityEmitter{e: s.engine, t: t})
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.Run(run, t)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	// A delete pauses the Engine for a short time, but the delete is not committed yet.
	// Keep the slot of the task until the PostgreSQL delete succeeds. If not, a FIFO start
	// in the drain window can admit too many tasks. This occurs when the delete stops later
	// and the server puts back the stored running task.
	if s.engine.IsDeleting(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

// admitTask is the single path that admits new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a new task and resume otherwise.
func (s *Server) admitTask(ctx context.Context, t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(ctx, t, mode, false)
}

func (s *Server) admitTaskWhen(ctx context.Context, t *Task, mode string, requirePaused bool) (bool, error) {
	return s.admitTaskWhenScheduled(ctx, t, mode, requirePaused, false)
}
func (s *Server) admitTaskWhenScheduled(ctx context.Context, t *Task, mode string, requirePaused, scheduled bool) (queued bool, err error) {
	return s.admitTaskWhenScheduledWithReason(ctx, t, mode, requirePaused, scheduled, "", false)
}

// admitTaskWhenScheduledWithReason is the shared gate that admits a task.
// The function checks a non-empty requiredReason after it gets concMu, together with the paused and
// terminal checks. So the proxy recovery cannot revive a task that a user paused again
// while the probe was in flight. preserveSchedule keeps the calendar state
// and never makes schedule_manual_until (the proxy recovery uses it).
func (s *Server) admitTaskWhenScheduledWithReason(ctx context.Context, t *Task, mode string, requirePaused, scheduled bool, requiredReason string, preserveSchedule bool) (queued bool, err error) {
	return s.admitTaskWhenScheduledWithGenerationChecked(ctx, t, mode, requirePaused, scheduled, requiredReason, preserveSchedule, 0, false)
}

// admissionRequest holds the conditions of one admit call.
type admissionRequest struct {
	mode               string
	requirePaused      bool
	scheduled          bool
	requiredReason     string
	preserveSchedule   bool
	requiredGeneration uint64
	checkGeneration    bool
}

// admissionState holds the state of the task before the admit call changes it.
type admissionState struct {
	lifecycle       taskLifecycleState
	wasTerminal     bool
	wasPaused       bool
	wasQueued       bool
	engineWasPaused bool
	enabled         bool
	limit           int
	ready           bool
}

func (s *Server) admitTaskWhenScheduledWithGenerationChecked(ctx context.Context, t *Task, mode string, requirePaused, scheduled bool, requiredReason string, preserveSchedule bool, requiredGeneration uint64, checkGeneration bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	req := admissionRequest{mode: mode, requirePaused: requirePaused, scheduled: scheduled, requiredReason: requiredReason,
		preserveSchedule: preserveSchedule, requiredGeneration: requiredGeneration, checkGeneration: checkGeneration}
	manualSchedule := requirePaused && !scheduled && !preserveSchedule
	if manualSchedule {
		// Use the same lock order as the calendar tick: scheduleMu before concMu. The
		// override must commit before another tick can decide to pause this task.
		s.scheduleMu.Lock()
		defer s.scheduleMu.Unlock()
	}
	if req.mode != "bootstrap" {
		req.mode = "resume"
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Delete also installs its barrier under concMu. Find the task again after this function gets
	// the lock. So a request that kept a task pointer from before a successful delete
	// cannot revive that old handle after StopTask clears its Engine maps.
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	defer s.engine.decInflight(t.ID)
	if scopeErr := s.requireTaskScope(t.scope.Load()); scopeErr != nil {
		return false, scopeErr
	}
	return s.admitLockedTask(ctx, t, req, manualSchedule)
}

// admitLockedTask admits t while the caller holds concMu and an operation of the task.
func (s *Server) admitLockedTask(ctx context.Context, t *Task, req admissionRequest, manualSchedule bool) (bool, error) {
	lifecycle := t.lifecycleSnapshot()
	mode, err := s.checkAdmission(ctx, t, lifecycle, req)
	if err != nil {
		return false, err
	}
	var manualUntil *time.Time
	if manualSchedule {
		manualUntil, err = s.taskManualScheduleEnd(t.ID, time.Now())
		if err != nil {
			return false, err
		}
	}
	st := admissionState{
		lifecycle:   lifecycle,
		wasTerminal: isTerminalStatus(lifecycle.Status),
		wasPaused:   lifecycle.Paused || s.engine.IsPaused(t.ID),
		wasQueued:   lifecycle.Queued,
	}
	st.engineWasPaused = s.engine.IsPaused(t.ID)
	st.enabled, st.limit = s.m.ConcurrencyLimit()
	st.ready = s.engine.ReadyFor(t)

	// Work that the server adds to a task that is already admitted needs only a wake-up. This
	// is important when a user set the limit below the current count of running tasks.
	// A task that runs must not mark itself queued while its planner and workers are still live.
	// Still compare and commit the stored status: a terminal change at the same time must win.
	// It must not show as a successful follow-up admit.
	if !st.wasTerminal && !st.wasPaused && !st.wasQueued && s.engine.Started(t.ID) && (!st.enabled || st.ready) {
		if applyErr := s.m.ApplyTaskAdmission(ctx, t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false); applyErr != nil {
			return false, applyErr
		}
		s.startAdmittedTask(ctx, t, "resume")
		return false, nil
	}
	return s.commitAdmission(ctx, t, queuedAdmissionMode(s, t, st, mode), st, manualUntil, req.preserveSchedule)
}

// checkAdmission checks the conditions of req on the task and returns the mode to use.
func (s *Server) checkAdmission(ctx context.Context, t *Task, lifecycle taskLifecycleState, req admissionRequest) (string, error) {
	if req.scheduled {
		var managed bool
		if err := s.m.pg.QueryRowContext(context.WithoutCancel(ctx), `SELECT schedule_paused FROM tasks WHERE id=$1`, t.ID).Scan(&managed); err != nil {
			return "", err
		}
		if !managed {
			return "", fmt.Errorf("manual pause takes priority; the schedule cannot resume the task")
		}
	}
	if !req.requirePaused {
		return req.mode, nil
	}
	if isTerminalStatus(lifecycle.Status) {
		return "", fmt.Errorf("a task in a terminal state cannot be resumed")
	}
	if !lifecycle.Paused {
		return "", fmt.Errorf("only a paused task can be resumed")
	}
	if req.requiredReason != "" && lifecycle.PauseReason != req.requiredReason {
		return "", fmt.Errorf("the task pause reason has changed")
	}
	if req.requiredReason == "paused_by_proxy" && req.checkGeneration && lifecycle.ReconnectGeneration != req.requiredGeneration {
		return "", fmt.Errorf("the task proxy reconnect generation has changed")
	}
	return s.resumeAdmissionMode(t), nil
}

// queuedAdmissionMode keeps the mode of the first run when the server admits a queued task again.
// Old queued rows have an empty queue_mode, so the function gets bootstrap from their graph.
func queuedAdmissionMode(s *Server, t *Task, st admissionState, mode string) string {
	if !st.wasQueued {
		return mode
	}
	switch st.lifecycle.QueueMode {
	case "bootstrap":
		return "bootstrap"
	case "":
		return s.resumeAdmissionMode(t)
	}
	return mode
}

// commitAdmission stores the admit decision, and then either queues the task or starts it.
func (s *Server) commitAdmission(ctx context.Context, t *Task, mode string, st admissionState, manualUntil *time.Time, preserveSchedule bool) (bool, error) {
	readyBacklog := st.enabled && s.hasReadyQueuedTask(t.ID)
	atCapacity := st.enabled && s.runningTaskCount(t.ID) >= st.limit
	shouldQueue := st.enabled && (!st.ready || readyBacklog || atCapacity)

	// Install the barrier before the task revives from a terminal or paused state. If not,
	// its worker loops that run can claim the new open intent in the gap between
	// status=running and queued=true.
	if shouldQueue || st.wasTerminal || st.wasPaused || st.wasQueued {
		s.engine.Pause(t.ID, agent.Causef("queued_for_admission", "Task is waiting for run admission",
			"The task is waiting for the concurrency queue or for its admission state to be committed; this execution has stopped, and intents will only be claimed again once a run slot is obtained"))
	}

	status := st.lifecycle.Status
	if st.wasTerminal {
		status = "running"
	}
	if err := s.m.applyTaskAdmissionWithSchedule(ctx, t.ID, st.lifecycle.Status, status, shouldQueue, mode, st.wasQueued, manualUntil, preserveSchedule); err != nil {
		if !st.engineWasPaused && !st.wasPaused && !st.wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	if st.lifecycle.Status == "timeout" && status == "running" {
		// ApplyTaskAdmission reset the stored clock of this timed-out run. Clear the
		// related Engine gates before the task goes into the FIFO queue or starts work.
		// If not, the old settle flag makes each worker skip the work for all time.
		s.engine.resetTimeoutRevival(t.ID)
	} else if st.wasTerminal {
		// A last settle round can finish as done. The revival must also release its
		// worker and planner barrier, but keep its deadline and checkpoint.
		s.engine.settling.Delete(t.ID)
	}
	if shouldQueue {
		if !st.wasQueued {
			s.emitQueuedActivity(t, st, readyBacklog)
		}
		return true, nil
	}
	s.startAdmittedTask(ctx, t, mode)
	return false, nil
}

// emitQueuedActivity tells the activity feed of the task why the task is in the queue.
func (s *Server) emitQueuedActivity(t *Task, st admissionState, readyBacklog bool) {
	summary := fmt.Sprintf("Queued: concurrency limit %d reached; will start automatically when a slot frees up", st.limit)
	switch {
	case !st.ready:
		summary = "Queued: no runnable LLM profile at the moment; will start automatically once a profile is available again"
	case readyBacklog:
		summary = "Queued: earlier tasks are already waiting to run; will start automatically in FIFO order"
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(ctx context.Context, t *Task, mode string) {
	if s.engine.ReadyFor(t) {
		if err := s.m.StartTaskRunSegment(t.ID); err != nil {
			log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
		}
	}
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return
		}
		// A task on its first run can keep the Engine pause barrier while it waits
		// in the concurrency queue. Clear it only after the operation admit. If not,
		// the first execContextFor call of startTaskEngine returns a cancelled
		// context, and the task that left the queue stops with no message.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(ctx, t)
		}()
		return
	}
	s.engine.Run(s.runParentContext(ctx), t)
	s.engine.Resume(t)
	// Run returns early for a task that started before. So make sure that a timeout
	// coordinator is there after the resume. resetTimeoutRevival cleared the marker of the
	// completed coordinator, and the next real call puts a new deadline on it.
	s.engine.startDeadlineCoordinator(s.runParentContext(ctx), t)
}

// queuedTask is a task in the FIFO queue and its state.
type queuedTask struct {
	task      *Task
	lifecycle taskLifecycleState
}

func (s *Server) reconcileConcurrency(ctx context.Context) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	enabled, limit := s.m.ConcurrencyLimit()
	if enabled {
		s.queueUnavailableTasks(ctx)
	}
	queued := s.queuedTasksInOrder()
	slots := len(queued)
	if enabled {
		slots = limit - s.runningTaskCount("")
	}
	s.startQueuedTasks(ctx, queued, enabled, slots)
}

// queueUnavailableTasks puts the running tasks that have no available provider chain into the queue.
// Such a task cannot do useful work, and it must not keep a limited running slot for all time.
// So keep it in the queue. A later profile edit or recovery can then admit it through the same FIFO path.
func (s *Server) queueUnavailableTasks(ctx context.Context) {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Queued || lifecycle.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
			isTerminalStatus(lifecycle.Status) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
			continue
		}
		mode := s.resumeAdmissionMode(task)
		s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM unavailable, task moved to the wait queue",
			"The task currently cannot resolve a runnable Planner/Worker LLM, so its concurrency slot was released; it will continue in queue order once a profile is available again"))
		if err := s.m.EnqueueTask(ctx, task.ID, mode); err != nil {
			s.engine.Resume(task)
			log.Printf("[concurrency] task %s failed to enqueue after LLM became unavailable: %v", task.ID, err)
			continue
		}
		s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
			Summary: "Queued: no runnable LLM profile at the moment; will start automatically once a profile is available again"})
	}
}

// queuedTasksInOrder returns the queued tasks that are not terminal, the oldest first.
func (s *Server) queuedTasksInOrder() []queuedTask {
	queued := []queuedTask{}
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	sort.SliceStable(queued, func(i, j int) bool {
		return queuedTaskBefore(queued[i], queued[j])
	})
	return queued
}

// queuedTaskBefore tells if left must leave the queue before right.
func queuedTaskBefore(left, right queuedTask) bool {
	leftAt, rightAt := left.lifecycle.QueuedAt, right.lifecycle.QueuedAt
	if leftAt == 0 {
		leftAt = left.task.CreatedAt * int64(1e9)
	}
	if rightAt == 0 {
		rightAt = right.task.CreatedAt * int64(1e9)
	}
	if leftAt != rightAt {
		return leftAt < rightAt
	}
	// Old rows can have no queued_at, and the memory keeps the time when the server made a task
	// only to the second. The task IDs increase in order, so they give the oldest task first for those ties.
	leftID, leftErr := strconv.ParseInt(left.task.ID, 10, 64)
	rightID, rightErr := strconv.ParseInt(right.task.ID, 10, 64)
	if leftErr == nil && rightErr == nil {
		return leftID < rightID
	}
	return left.task.ID < right.task.ID
}

// startQueuedTasks starts the queued tasks in FIFO order, up to slots tasks.
func (s *Server) startQueuedTasks(ctx context.Context, queued []queuedTask, enabled bool, slots int) {
	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task := entry.task
		lifecycle := task.lifecycleSnapshot()
		// Keep the FIFO order, but do not use a concurrency slot for a task
		// whose explicit chain or global provider is not available. The server tries it again
		// after the user sets or resets its LLM chain.
		if lifecycle.Paused || (enabled && !s.engine.ReadyFor(task)) {
			continue
		}
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(ctx, task.ID, lifecycle.Status, lifecycle.Status, false, mode, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.startAdmittedTask(ctx, task, mode)
		s.engine.decInflight(task.ID)
		slots--
	}
}

// reviveTask starts a stopped task again. It pulls a terminal state (done, failed or timeout) back to
// running, unpauses the task, and (re)starts the engine loops and wakes them. For a task that runs
// and is not paused, only the single Wake in Run occurs, which has almost no side effects.
// Two places use it: "the main agent adds goals through set_goals" and "run a blocked intent again".
//
// The revival must be explicit. The terminal-state gate of the planner and worker loops (engine.go)
// ignores the usual wake calls. A change of the graph and a Wake alone cannot wake a task that the engine
// marked complete. After a restart, the goroutines of a terminal task can also be gone, so Run is necessary too.
func (s *Server) reviveTask(ctx context.Context, t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(ctx, t, "resume"); err != nil {
		log.Printf("[revive] task %s failed to revive: %v", t.ID, err)
	}
}

// createGoals makes the goal nodes under the task root (rel objective).
// The LLM does ALL of the goal split (the project requires an LLM). There is
// no rule-based fallback splitter: it gave only bad results (broken URLs,
// meaningless 2-way splits). If the LLM gives nothing (an error), the function uses
// the raw task goal as a single goal. So the task still has a goal to judge against.
// It returns the seeded specs, so that callers can emit activity records for them.
// When emit is not nil, the function gives it to DecomposeGoals, so the UI shows the LLM steps.
func (s *Server) createGoals(ctx context.Context, t *Task, emit agent.ActivityEmitter) []goalSpec {
	if t == nil {
		return nil
	}
	// Use the SAME LLM as the task (its pinned profile, else the active profile),
	// NOT agent.FromEnv(). The user sets the LLM in the UI (DB profile), not in env vars.
	// So FromEnv returned empty, and each task fell back to the crude rule splitter with no message.
	// That splitter broke URLs and made meaningless 2-way splits.
	var specs []goalSpec
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		log.Printf("[goals] task %s: the task ID is not a number, the goal split uses task ID 0: %v", t.ID, err)
	}
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	decomposed := agent.DecomposeGoalsWithProvider(s.withRuntimeHooks(ctx), goalRuntime, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), emit)
	s.engine.EndLLMCall(t.ID)
	for _, g := range decomposed {
		if strings.TrimSpace(g.Text) != "" {
			specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
		}
	}
	if len(specs) == 0 {
		specs = s.addOriginalGoal(t)
	}
	return specs
}

// addOriginalGoal writes the raw task goal as the single goal when the LLM split gave no goals
// (an LLM error or no provider). So the task still has a goal to judge against.
// Only this path writes here: the tool already stores the goals of a split.
func (s *Server) addOriginalGoal(t *Task) []goalSpec {
	g := strings.TrimSpace(t.Goal)
	if g == "" {
		return nil
	}
	assert.That(t.Store != nil, "task store must not be nil")
	log.Printf("[goals] task %s: LLM goal decomposition produced nothing; falling back to \"original goal as the single goal\"", t.ID)
	origin, err := t.Store.OriginFactID()
	if err != nil {
		log.Printf("[goals] task %s: read of the origin fact failed: %v", t.ID, err)
	}
	id, err := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
	if err != nil {
		log.Printf("[goals] task %s: add of the original goal failed: %v", t.ID, err)
	}
	if origin > 0 && id > 0 {
		// The goal comes from the task root (the origin fact).
		if linkErr := t.Store.Link(origin, db.RelSpawns, id); linkErr != nil {
			log.Printf("[goals] task %s: link of the original goal failed: %v", t.ID, linkErr)
		}
	}
	return []goalSpec{{Text: g}}
}
