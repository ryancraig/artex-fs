package agent

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/infrashift/lantern/internal/assert"
)

// AbortCause names why an agent run context ended.
// Every cancel site attaches an AbortCause or AbortCode so traces name the initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

// Error returns the full reason text.
func (c *AbortCause) Error() string {
	assert.That(c != nil, "abort cause receiver must not be nil")
	assert.That(c.Text != "" || c.Code != "", "abort cause must have text or code")
	return c.Text
}

// Causef builds a cause with runtime detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	assert.That(code != "", "abort cause code must not be empty")
	out := &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
	assert.That(out.Code == code, "abort cause code mismatch")
	return out
}

// AbortCode identifies a built-in cancel cause as an immutable constant error.
type AbortCode string

const (
	// AbortPausedBySchedule marks a task paused when its schedule window closes.
	AbortPausedBySchedule AbortCode = "paused_by_schedule"
	// AbortPausedByProxy marks a task paused after global egress proxy failure.
	AbortPausedByProxy AbortCode = "paused_by_proxy"
	// AbortPausedByUser marks a task paused by an operator request.
	AbortPausedByUser AbortCode = "paused_by_user"
	// AbortPausedByOrchestrator marks a task paused by the orchestrator tool.
	AbortPausedByOrchestrator AbortCode = "paused_by_orchestrator"
	// AbortTaskDeleted marks a run stopped because the task delete barrier ran.
	AbortTaskDeleted AbortCode = "task_deleted"
	// AbortPausedOnReload marks a run stopped during paused-state reload.
	AbortPausedOnReload AbortCode = "paused_on_reload"
	// AbortPausedByRefusal marks a task paused after the model declined a request.
	AbortPausedByRefusal AbortCode = "paused_by_refusal"
	// AbortPausedByBudget marks a task paused after it reached a token or cost limit.
	AbortPausedByBudget AbortCode = "paused_by_budget"
	// AbortGoalMet marks workers stopped after the planner declared the goal met.
	AbortGoalMet AbortCode = "goal_met"
	// AbortNoResultStop marks a run stopped after the no-result grace window ended.
	AbortNoResultStop AbortCode = "no_result_stop"
	// AbortSettleDrainTimeout marks a run stopped after the timeout drain grace window ended.
	AbortSettleDrainTimeout AbortCode = "settle_drain_timeout"

	// AbortKilledByPlanner marks one intent stopped by planner kill_work.
	AbortKilledByPlanner AbortCode = "killed_by_planner"
	// AbortWorkPausedByUser marks one worker intent paused by the operator.
	AbortWorkPausedByUser AbortCode = "work_paused_by_user"
	// AbortWorkCancelledByUser marks one worker intent deleted by the operator.
	AbortWorkCancelledByUser AbortCode = "work_cancelled_by_user"
	// AbortWorkFinished marks normal worker finish and context release.
	AbortWorkFinished AbortCode = "work_finished"
	// AbortPausedRaceGuard marks refusal to start work on a paused task.
	AbortPausedRaceGuard AbortCode = "paused_race_guard"

	// AbortChatStoppedByUser marks a chat turn stopped by the operator.
	AbortChatStoppedByUser AbortCode = "chat_stopped_by_user"
	// AbortChatPausedWithTask marks a task chat stopped when the task paused.
	AbortChatPausedWithTask AbortCode = "chat_paused_with_task"
	// AbortChatTurnFinished marks normal chat turn finish and context release.
	AbortChatTurnFinished AbortCode = "chat_turn_finished"

	// AbortShutdown marks a process shutdown signal.
	AbortShutdown AbortCode = "shutdown"
	// AbortRunHardTimeout marks a run that exceeded its hard wall-clock budget.
	AbortRunHardTimeout AbortCode = "run_hard_timeout"
)

// Error returns the full reason text for c.
func (c AbortCode) Error() string {
	cause := c.Cause()
	assert.That(cause != nil, "abort code must resolve to a cause")
	assert.That(cause.Text != "", "abort code text must not be empty")
	return cause.Text
}

// As supports errors.As(err, &abortCausePtr) for constant AbortCode values.
func (c AbortCode) As(target any) bool {
	rv := reflect.ValueOf(target)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return false
	}
	elem := rv.Elem()
	if elem.Type() != reflect.TypeOf((*AbortCause)(nil)) {
		return false
	}
	cause := c.Cause()
	assert.That(cause != nil, "resolved abort cause must not be nil")
	elem.Set(reflect.ValueOf(cause))
	assert.That(!elem.IsNil(), "assigned abort cause must not be nil")
	return true
}

// Cause returns the structured AbortCause metadata for c.
func (c AbortCode) Cause() *AbortCause {
	short, text := abortCodeDetails(c)
	out := &AbortCause{Code: string(c), Short: short, Text: text}
	assert.That(out.Code != "", "abort code must not be empty")
	assert.That(out.Short != "" && out.Text != "", "abort metadata must not be empty")
	return out
}

func abortCodeDetails(c AbortCode) (short, text string) {
	switch c {
	case AbortPausedBySchedule:
		return "schedule window ended, task paused",
			"The task will resume in the next schedule window; this run has been stopped"
	case AbortPausedByProxy:
		return "global proxy failure, task paused",
			"The global egress proxy connection failed and the task has been paused; it continues automatically once the proxy recovers"
	case AbortPausedByUser:
		return "user paused the task",
			"The user paused the task through the task control endpoint (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was cancelled deliberately; running intents return to the frontier (open) and are re-claimed and executed from scratch once the task is resumed"
	case AbortPausedByOrchestrator:
		return "orchestration agent paused the task",
			"The orchestration agent called the pause_task tool to pause this task. This Planner/Worker run was cancelled deliberately; running intents return to the frontier (open) and are executed again after the task is resumed"
	case AbortTaskDeleted:
		return "task was deleted",
			"The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier has cancelled the task's running Planner, Workers and main agent; the result of this run will no longer be used"
	case AbortPausedOnReload:
		return "backend restored the paused state",
			"On startup the backend restored the task's paused state from the status persisted in the database. This run was cancelled; normally no agent is running during the restore phase"
	case AbortPausedByRefusal:
		return "model declined a request, task paused",
			"The model stopped a request with the refusal stop reason. Lantern does not send it again, because the same conversation gets the same answer and each attempt costs money. The task activity gives the refusal category and the request ID. An operator can resume the task after a change, or apply to the program that the category names"
	case AbortPausedByBudget:
		return "task reached its budget, task paused",
			"The task reached a token or cost limit of its run budget (LANTERN_RUN_BUDGET). Its workers had time to record their results, then the task paused. To continue, raise the limit in the budget file and resume the task"
	case AbortGoalMet:
		return "Planner judged the task goal met",
			"The Planner judged the task goal met and set the task to done, then cancelled the Workers that were still running; those intents are marked stopped rather than failed"
	case AbortNoResultStop:
		return "no-result stop grace period ran out",
			"The task ran to its no-result checkpoint without meeting the required finding count and severity; after the 90-second wrap-up grace period a hard cancel was performed; the intents are marked exhausted, and facts and assets already written are kept"
	case AbortSettleDrainTimeout:
		return "timeout wrap-up grace period ran out",
			"After the task reached its timeout, the engine waited for running Workers to wrap up gracefully, but the 90-second drain grace period was not enough, so a hard cancel was performed; the intents are marked exhausted, and facts and assets already written during wrap-up are kept"
	default:
		return abortWorkAndProcessDetails(c)
	}
}

func abortWorkAndProcessDetails(c AbortCode) (short, text string) {
	switch c {
	case AbortKilledByPlanner:
		return "Planner terminated this intent",
			"The Planner called kill_work to terminate this intent deliberately, usually because it drifted off course or is no longer worth continuing; the intent is marked stopped and will not be re-claimed automatically"
	case AbortWorkPausedByUser:
		return "user paused this Worker intent",
			"The user paused the running Worker. This call was cancelled and the intent moved to paused; all recorded intents, facts, findings and activity records are kept, and the intent is executed from scratch after it is resumed"
	case AbortWorkCancelledByUser:
		return "user deleted this Worker intent",
			"The user deleted the running Worker. This call was cancelled; once the Worker leaves the write section, the server handles the intent according to the deletion mode the user chose - a soft delete only marks it as deleted and keeps all of its output, while a hard delete cascades to remove the intent and the downstream nodes supported only by it"
	case AbortWorkFinished:
		return "Worker ended normally, context released",
			"The Worker ended normally and the engine released its context resources in detachWork. This is not a run interruption; if it shows up in an interruption message, the cancellation raced with the completion event"
	case AbortPausedRaceGuard:
		return "new runs refused while task is paused",
			"While the task is paused the engine refuses to hand out a new execution context, to prevent a race between claim and pause from letting a Worker start anyway; intents already claimed return to the frontier"
	case AbortChatStoppedByUser:
		return "user stopped this conversation turn",
			"The user clicked stop, deliberately aborting this turn of the main agent or conversation agent. Activity records already produced are kept, and the next message can be sent as usual"
	case AbortChatPausedWithTask:
		return "task pause aborted the main agent chat",
			"When the user paused the task, the running main agent conversation was cancelled along with it. Activity records already produced are kept; this turn's message is not replayed automatically after the task is resumed"
	case AbortChatTurnFinished:
		return "turn ended normally, context released",
			"This conversation turn ended normally and the server is releasing the turn's context resources. This is not a run interruption; if it shows up in an interruption message, the cancellation raced with the completion event"
	case AbortShutdown:
		return "backend process is shutting down",
			"The backend process received SIGINT or SIGTERM and is restarting, updating or shutting down. All running agents are cancelled; after the restart, leftover running intents are reset to open and executed again"
	case AbortRunHardTimeout:
		return "per-run hard-timeout backstop triggered",
			"A single run exceeded its soft wall-clock budget plus the extra grace period, which means a model request or a tool did not return for a long time, so the normal turn-boundary wrap-up could not run. Focus on the last tool call that had not returned before the interruption"
	default:
		assert.That(string(c) != "", "unknown abort code must not be empty")
		return string(c), string(c)
	}
}

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	assert.That(ctx != nil, "context must not be nil")
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		assert.That(ac != nil, "matched abort cause must not be nil")
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "upstream context hit its deadline",
			"The upstream context hit its deadline, but whoever set it did not attach a named cause via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "canceller attached no named cause",
			"The upstream context was cancelled, but the canceller did not attach a named cause via context.WithCancelCause; register a cause in agent/cancelcause.go and wire it into that cancellation site", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
