package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/internal/assert"
)

const taskDeleteDrainTimeout = 10 * time.Second

func canonicalTaskID(raw string) (string, bool) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

// beginTaskDelete puts the delete barrier in series with pause, resume, admit
// and the FIFO repair. Each lifecycle path checks the delete flag again after
// it gets concMu. So, after this returns, no path can commit a state that
// contradicts the delete.
func (s *Server) beginTaskDelete(ctx context.Context, taskID string) bool {
	assert.That(s != nil && s.engine != nil, "server and engine must not be nil")
	assert.That(taskID != "", "task id must not be empty")
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if s.engine.IsDeleting(taskID) {
		return false
	}
	ok := s.engine.BeginDelete(taskID)
	if ok {
		// A user delete/archive action is an explicit override of proxy recovery.
		if s.m != nil && s.m.pg != nil {
			if err := s.m.ClearPauseReason(ctx, taskID); err != nil {
				log.Printf("[task-delete] task %s: clear pause reason: %v", taskID, err)
			}
		}
	}
	return ok
}

// abortTaskDelete restores the run barrier from the committed task row, not
// from the memory state that it saw before the delete started. If the row is
// not readable, the task stays paused. This is the safe choice: a later
// explicit resume can recover the task, and no work can escape a delete that
// is not certain.
func (s *Server) abortTaskDelete(taskID string) {
	assert.That(s != nil && s.engine != nil, "server and engine must not be nil")
	s.concMu.Lock()
	defer s.concMu.Unlock()
	keepPaused := true
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && s.m != nil && s.m.pg != nil {
		keepPaused = s.deleteAbortKeepsPause(id, taskID)
	}
	s.engine.AbortDelete(taskID, keepPaused)
}

// deleteAbortKeepsPause tells if the task must stay paused after its delete
// stops. It reads the committed row first, and then the memory state.
func (s *Server) deleteAbortKeepsPause(id int64, taskID string) bool {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	assert.That(id > 0 && taskID != "", "task id must be valid")
	persisted, getErr := s.m.pg.GetTask(id)
	if getErr == nil && persisted != nil {
		return persisted.Paused || persisted.Queued
	}
	if task, ok := s.m.Task(taskID); ok {
		state := task.lifecycleSnapshot()
		if getErr != nil {
			log.Printf("[task-delete] task %s failed to read persisted state, restoring the barrier from in-memory state: %v", taskID, getErr)
		}
		return state.Paused || state.Queued
	}
	// When the row read succeeded, the request targeted a task that does not
	// exist. Do not keep a synthetic pause entry after the release of its
	// temporary delete barrier.
	return getErr != nil
}

func (s *Server) pgDeleteTask(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	var opts DeleteTaskOptions
	if err := decodeOptionalBody(w, r, defaultAPIMaxBodyBytes, "#DeleteTaskRequest", &opts); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid JSON: "+err.Error())
		return
	}
	if !s.beginTaskDelete(context.WithoutCancel(r.Context()), id) {
		writeErr(w, http.StatusConflict, "task is being deleted")
		return
	}
	deleted := false
	defer func() {
		if !deleted {
			s.abortTaskDelete(id)
		}
	}()

	// Main-agent runs use a context that is not the context of the planner and
	// workers. Cancel it. Then wait until the two run domains return, before the
	// transcripts go.
	s.cancelTaskChat(id, agent.AbortTaskDeleted)
	drainCtx, cancelDrain := context.WithTimeout(r.Context(), taskDeleteDrainTimeout)
	defer cancelDrain()
	if err := s.waitTaskQuiescent(drainCtx, id); err != nil {
		writeErr(w, http.StatusConflict, "task still has running agents; deletion cancelled")
		return
	}

	if err := s.drainTaskSideQuestions(drainCtx, id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	// A delete that started must finish, also when the client goes away.
	result, err := s.m.DeleteTask(context.WithoutCancel(r.Context()), id, opts)
	if err != nil {
		var committed *taskDeleteCommittedError
		if errors.As(err, &committed) {
			// PostgreSQL is already gone. Complete runtime teardown and return the
			// auditable counts together with the post-commit cleanup warning.
			s.releaseDeletedTaskRuntime(id)
			deleted = true
			writeCommittedTaskDelete(w, result, err)
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	// Manager has removed the task from the registry, so no new API operation can
	// resolve it. Now stop and join every task-owned Engine goroutine and clear its
	// lifecycle maps before the release of the delete barrier.
	s.releaseDeletedTaskRuntime(id)
	deleted = true
	writeJSON(w, 200, result)
}

// releaseDeletedTaskRuntime stops the engine goroutines of a deleted task and
// removes its agent entry.
func (s *Server) releaseDeletedTaskRuntime(id string) {
	assert.That(s != nil && s.engine != nil, "server and engine must not be nil")
	assert.That(id != "", "task id must not be empty")
	s.engine.StopTask(id)
	s.taskAgentMu.Lock()
	delete(s.taskAgents, id)
	s.taskAgentMu.Unlock()
}

func writeCommittedTaskDelete(w http.ResponseWriter, result DeleteTaskResult, err error) {
	assert.That(w != nil && err != nil, "writer and cleanup error must not be nil")
	result.CleanupWarning = err.Error()
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) waitTaskQuiescent(ctx context.Context, taskID string) error {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !s.taskQuiescent(taskID) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	return nil
}

// taskQuiescent tells if the task has no engine work in flight and no chat run.
func (s *Server) taskQuiescent(taskID string) bool {
	assert.That(s != nil && s.engine != nil, "server and engine must not be nil")
	s.chatMu.Lock()
	chatBusy := s.chatBusy[taskID]
	s.chatMu.Unlock()
	return s.engine.inflightCount(taskID) == 0 && !chatBusy
}
