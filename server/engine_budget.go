package server

import (
	"fmt"
	"log"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/guard"
	"github.com/infrashift/lantern/internal/assert"
)

const (
	// budgetRefresh is how long a usage result stays current. The engine reads
	// the totals from llm_usage, so they are correct after a restart.
	budgetRefresh = 3 * time.Second
	// budgetWrapupCalls is the number of tool calls that a worker can make after
	// it reached the budget. It uses them to record its results.
	budgetWrapupCalls = 6
	// budgetDrainPoll is the interval at which a held task checks for running work.
	budgetDrainPoll = 500 * time.Millisecond
)

// budgetWrapupNote is the tool result that a worker gets after it reached the budget.
const budgetWrapupNote = "[Run budget] %s. This tool call was not run. Do not contact the target again. " +
	"Record the facts, assets and findings that you have now, then stop."

// budgetReading is one cached comparison of recorded use with the run budget.
type budgetReading struct {
	at       time.Time
	reason   string
	taskWide bool
}

// SetBudgetPauseHandler sets the function that pauses a task that reached its budget.
func (e *Engine) SetBudgetPauseHandler(fn func(taskID, reason string)) { // semscope: allow(NASA-P10-09) the server gives this callback because the engine cannot import the server
	assert.That(e != nil, "engine must not be nil")
	e.budgetPause = fn
}

// budgetReason returns why intentID or its task taskID must stop, and whether
// the reason is for the whole task. It returns "" while the use stays under
// each limit. When Lantern cannot read the run budget file, the task stops: an
// error in the file must not remove a cost limit.
func (e *Engine) budgetReason(taskID string, intentID int64) (reason string, taskWide bool) {
	assert.That(e != nil, "engine must not be nil")
	assert.That(taskID != "", "task ID must not be empty")
	b, err := e.budget.Load()
	if err != nil {
		reason, taskWide = "Lantern cannot read the run budget file: "+err.Error(), true
	} else {
		reason, taskWide = e.recordedUse(b, taskID, intentID)
	}
	if taskWide {
		e.holdForBudget(taskID, reason)
	}
	assert.That(reason != "" || !taskWide, "a task-wide result has a reason")
	return reason, taskWide
}

// recordedUse compares the recorded use of taskID and intentID with b. It keeps
// each result for budgetRefresh.
func (e *Engine) recordedUse(b agent.RunBudget, taskID string, intentID int64) (reason string, taskWide bool) {
	if !b.Limited() || e.m == nil || e.m.pg == nil {
		return "", false
	}
	key := fmt.Sprintf("%s/%d", taskID, intentID)
	if v, ok := e.budgetUse.Load(key); ok {
		if r, ok := v.(budgetReading); ok && time.Since(r.at) < budgetRefresh {
			return r.reason, r.taskWide
		}
	}
	task, intent, err := e.m.pg.UsageTotals(taskID, intentID)
	if err != nil {
		log.Printf("[budget] read the use of task %s: %v", taskID, err)
		return "", false
	}
	reason, taskWide = b.Exceeded(task, intent)
	e.budgetUse.Store(key, budgetReading{at: time.Now(), reason: reason, taskWide: taskWide})
	return reason, taskWide
}

// taskOverBudget reports whether taskID reached a limit for the whole task.
func (e *Engine) taskOverBudget(taskID string) bool {
	assert.That(taskID != "", "task ID must not be empty")
	_, taskWide := e.budgetReason(taskID, 0)
	return taskWide
}

// forgetBudget removes the cached result of one intent, or of the task itself for intent 0.
func (e *Engine) forgetBudget(taskID string, intentID int64) {
	assert.That(taskID != "" && intentID >= 0, "a cached result has a task and an intent ID that is not negative")
	e.budgetUse.Delete(fmt.Sprintf("%s/%d", taskID, intentID))
}

// holdForBudget stops new work for taskID. After the running work ends, or
// after settleDrainGrace, it pauses the task.
func (e *Engine) holdForBudget(taskID, reason string) {
	assert.That(reason != "", "a budget hold has a reason")
	if e.IsPaused(taskID) {
		return
	}
	if _, held := e.budgetHold.LoadOrStore(taskID, true); held {
		return
	}
	log.Printf("[budget] task %s: %s; the running work wraps up, then the task pauses", taskID, reason)
	go e.pauseWhenDrained(taskID, reason)
}

func (e *Engine) pauseWhenDrained(taskID, reason string) {
	assert.That(taskID != "" && reason != "", "a budget pause has a task and a reason")
	defer e.budgetHold.Delete(taskID)
	stop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(taskID) > 0 && time.Now().Before(stop) && !e.IsPaused(taskID) {
		time.Sleep(budgetDrainPoll)
	}
	if e.IsPaused(taskID) || e.IsDeleting(taskID) {
		return
	}
	e.budgetUse.Delete(taskID + "/0")
	if e.budgetPause != nil {
		e.budgetPause(taskID, reason)
		return
	}
	e.Pause(taskID, agent.AbortPausedByBudget)
}

// isBudgetHeld reports whether taskID waits to pause for its budget.
func (e *Engine) isBudgetHeld(taskID string) bool {
	assert.That(taskID != "", "task ID must not be empty")
	_, held := e.budgetHold.Load(taskID)
	return held
}

// checkBudget blocks a tool call of a worker that reached its budget. The
// worker can still record its results with a few calls that do not contact
// the target.
func (h steerHooks) checkBudget(name string) (blocked bool, message string) {
	assert.That(name != "", "a tool call has a tool name")
	if h.budget == nil || h.budgetCalls == nil {
		return false, ""
	}
	reason := h.budget()
	if reason == "" {
		return false, ""
	}
	n := h.budgetCalls.Add(1)
	if n == 1 {
		log.Printf("[work %s] %s; the worker wraps up", h.label, reason)
	}
	if guard.IsNetworkTool(name) || n > budgetWrapupCalls {
		return true, fmt.Sprintf(budgetWrapupNote, reason)
	}
	assert.That(n <= budgetWrapupCalls, "a wrap-up call is inside the limit")
	return false, ""
}

// budgetReached reports whether the worker of these hooks reached its budget.
func (h steerHooks) budgetReached() bool {
	return h.budgetCalls != nil && h.budgetCalls.Load() > 0
}
