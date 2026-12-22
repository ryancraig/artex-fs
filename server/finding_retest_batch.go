package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/llmrec"
)

// A batch retest checks the open findings of one task again (ADR-0014). Each
// finding gets its own retest conversation. At most maxConcurrentRetests
// retests of all batches run at the same time, and the others wait in order.
// Each retest uses the scope of the task and counts against the run budget of
// the task. When the task reaches its budget, the retests that wait stop.

const (
	// maxConcurrentRetests is the largest number of batch retests that run at
	// the same time.
	maxConcurrentRetests = 2
	// maxBatchRetests is the largest number of findings in one batch.
	maxBatchRetests = 50
	// maxRetestNoteRunes is the largest length of the notes of a retest.
	maxRetestNoteRunes = 4000
	// maxTestedVersionRunes is the largest length of a tested version.
	maxTestedVersionRunes = 200
)

// batchRetestInput holds the values of one batch retest.
type batchRetestInput struct {
	Notes         string  `json:"notes"`
	TestedVersion string  `json:"tested_version"`
	FindingIDs    []int64 `json:"finding_ids"`
}

// retestRow is one retest in a batch result. It agrees with #MCPRetestRow.
type retestRow struct {
	RetestID      int64  `json:"retest_id"`
	FindingID     int64  `json:"finding_id"`
	Status        string `json:"status"`
	Verdict       string `json:"verdict,omitempty"`
	Verified      bool   `json:"verified"`
	TestedVersion string `json:"tested_version,omitempty"`
	Error         string `json:"error,omitempty"`
}

// skippedRetest is a finding that a batch did not retest.
type skippedRetest struct {
	FindingID int64  `json:"finding_id"`
	Reason    string `json:"reason"`
}

// batchRetestResult agrees with #MCPRetestTaskFindingsResult.
type batchRetestResult struct {
	TaskID  string          `json:"task_id"`
	BatchID string          `json:"batch_id"`
	Queued  []retestRow     `json:"queued"`
	Skipped []skippedRetest `json:"skipped"`
}

// queuedRetest is one retest that waits for a slot.
type queuedRetest struct {
	retest *db.FindingRetest
	conv   *db.Conversation
}

// errBatchInput is a problem with the request of a batch.
type errBatchInput struct {
	status int
	msg    string
}

func (e errBatchInput) Error() string { return e.msg }

// newRetestRow gives the batch row of a retest.
func newRetestRow(r *db.FindingRetest) retestRow {
	assert.That(r != nil, "retest must not be nil")
	return retestRow{RetestID: r.ID, FindingID: r.FindingID, Status: r.Status, Verdict: r.Verdict,
		Verified: r.Verified(), TestedVersion: r.TestedVersion, Error: r.Error}
}

// startTaskRetests handles POST /api/tasks/{id}/retests.
func (s *Server) startTaskRetests(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	t, found := s.m.Task(id)
	if !found {
		writeErr(w, 404, "task not found")
		return
	}
	var in batchRetestInput
	if !decodeConversationRequest(w, r, "#BatchRetestRequest", &in) {
		return
	}
	out, err := s.queueTaskRetests(r.Context(), t, in)
	var bad errBatchInput
	if errors.As(err, &bad) {
		writeErr(w, bad.status, bad.msg)
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, out)
}

// listTaskRetests handles GET /api/tasks/{id}/retests.
func (s *Server) listTaskRetests(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	rows, err := s.taskRetestRows(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": id, "retests": rows})
}

// taskRetestRows gives the newest retest of each finding of a task.
func (s *Server) taskRetestRows(ctx context.Context, taskID string) ([]retestRow, error) {
	assert.That(s != nil && taskID != "", "server and task id must be set")
	items, err := s.m.pg.TaskRetests(ctx, parseInt64Default(taskID, 0))
	if err != nil {
		return nil, err
	}
	rows := make([]retestRow, 0, len(items))
	for _, item := range items {
		rows = append(rows, newRetestRow(item))
	}
	return rows, nil
}

// queueTaskRetests checks a batch, makes its retests and starts the queue.
func (s *Server) queueTaskRetests(ctx context.Context, t *Task, in batchRetestInput) (batchRetestResult, error) {
	assert.That(s != nil && ctx != nil && t != nil, "server, context and task must not be nil")
	if err := s.checkBatchRetest(t, &in); err != nil {
		return batchRetestResult{}, err
	}
	taskID := parseInt64Default(t.ID, 0)
	ids, skipped, err := s.batchFindingIDs(ctx, taskID, in.FindingIDs)
	if err != nil {
		return batchRetestResult{}, err
	}
	batchID, err := newBatchID()
	if err != nil {
		return batchRetestResult{}, err
	}
	out := batchRetestResult{TaskID: t.ID, BatchID: batchID, Queued: []retestRow{}, Skipped: skipped}
	queue := make([]queuedRetest, 0, len(ids))
	for _, fid := range ids {
		retest, conv, created, createErr := s.m.pg.CreateFindingRetest(ctx, fid,
			db.RetestInput{Notes: in.Notes, TestedVersion: in.TestedVersion, BatchID: batchID})
		switch {
		case createErr != nil:
			out.Skipped = append(out.Skipped, skippedRetest{FindingID: fid, Reason: createErr.Error()})
		case !created:
			out.Skipped = append(out.Skipped, skippedRetest{FindingID: fid, Reason: "a retest of this finding is already active"})
		default:
			queue = append(queue, queuedRetest{retest: retest, conv: conv})
			out.Queued = append(out.Queued, newRetestRow(retest))
		}
	}
	if len(queue) > 0 {
		go s.runRetestBatch(s.runParentContext(ctx), t.ID, queue)
	}
	logRetestBatch(out)
	assert.That(len(out.Queued) == len(queue), "each queued retest has a row")
	return out, nil
}

// checkBatchRetest checks the input, the scope and the budget of a batch.
func (s *Server) checkBatchRetest(t *Task, in *batchRetestInput) error {
	assert.That(s != nil && t != nil && in != nil, "server, task and input must not be nil")
	in.Notes, in.TestedVersion = strings.TrimSpace(in.Notes), strings.TrimSpace(in.TestedVersion)
	if utf8.RuneCountInString(in.Notes) > maxRetestNoteRunes {
		return errBatchInput{400, "retest notes must be at most 4000 characters"}
	}
	if utf8.RuneCountInString(in.TestedVersion) > maxTestedVersionRunes {
		return errBatchInput{400, "tested_version must be at most 200 characters"}
	}
	if len(in.FindingIDs) > maxBatchRetests {
		return errBatchInput{400, "a batch has at most 50 findings"}
	}
	if err := s.requireTaskScope(t.scope.Load()); err != nil {
		return errBatchInput{409, "the task has no scope, so its findings cannot be retested: " + err.Error()}
	}
	if t.lifecycleSnapshot().PauseReason == pauseReasonBudget || s.engine.taskOverBudget(t.ID) {
		return errBatchInput{409, "the task reached its run budget; raise the limit before a retest"}
	}
	if status, msg := s.retestAgentReady(s.m.pg); status != 0 {
		return errBatchInput{status, msg}
	}
	return nil
}

// batchFindingIDs returns the findings of a batch. With no requested IDs, it
// takes each open finding of the task. It skips a requested finding that is
// not an open finding of the task.
func (s *Server) batchFindingIDs(ctx context.Context, taskID int64, requested []int64) (ids []int64, skipped []skippedRetest, err error) {
	assert.That(s != nil && taskID > 0, "server and task id must be valid")
	open, err := s.m.pg.OpenTaskFindingIDs(ctx, taskID)
	if err != nil {
		return nil, nil, err
	}
	skipped = []skippedRetest{}
	if len(requested) == 0 {
		if len(open) > maxBatchRetests {
			for _, fid := range open[maxBatchRetests:] {
				skipped = append(skipped, skippedRetest{FindingID: fid, Reason: "a batch has at most 50 findings; start another batch"})
			}
			open = open[:maxBatchRetests]
		}
		return open, skipped, nil
	}
	isOpen := make(map[int64]bool, len(open))
	for _, fid := range open {
		isOpen[fid] = true
	}
	seen := map[int64]bool{}
	for _, fid := range requested {
		if seen[fid] {
			continue
		}
		seen[fid] = true
		if !isOpen[fid] {
			skipped = append(skipped, skippedRetest{FindingID: fid, Reason: "not an open finding of this task"})
			continue
		}
		ids = append(ids, fid)
	}
	return ids, skipped, nil
}

// runRetestBatch runs the retests of a batch, at most maxConcurrentRetests at
// a time over all batches. Each model call counts against the task budget.
// The batch outlives the request, so parent must not carry the request's
// cancel: the caller gives runParentContext of the request.
func (s *Server) runRetestBatch(parent context.Context, taskID string, queue []queuedRetest) {
	assert.That(s != nil && parent != nil && taskID != "", "server, context and task id must be set")
	for i, q := range queue {
		select {
		case s.retestSlots <- struct{}{}:
		case <-parent.Done():
			s.stopQueuedRetests(queue[i:], "the service shut down before the retest started")
			return
		}
		if s.engine.taskOverBudget(taskID) {
			<-s.retestSlots
			s.stopQueuedRetests(queue[i:], "the task reached its run budget before the retest started")
			return
		}
		go func(q queuedRetest) {
			defer func() { <-s.retestSlots }()
			busyKey := s.convBusyKey(q.conv.ID)
			s.chatMu.Lock()
			s.chatBusy[busyKey] = true
			s.chatMu.Unlock()
			s.runConversationSync(parent, q.conv, q.retest.InitialMessage(), busyKey)
		}(q)
	}
}

// stopQueuedRetests stops retests that did not start.
func (s *Server) stopQueuedRetests(queue []queuedRetest, reason string) {
	assert.That(s != nil && reason != "", "server and reason must be set")
	for _, q := range queue {
		s.finishRetest(q.retest.ID, "stopped", reason)
	}
}

// newBatchID returns a random ID for one batch.
func newBatchID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := "batch-" + hex.EncodeToString(b[:])
	assert.That(len(id) == 22, "a batch id has 16 hex digits")
	return id, nil
}

// mcpRetestTaskFindings is the run function of the MCP tool retest_task_findings.
func (s *Server) mcpRetestTaskFindings(ctx context.Context, token *db.APIToken, in json.RawMessage) (actool.Result, error) {
	t, failure := s.mcpTask(token, in)
	if t == nil {
		return failure, nil
	}
	var a batchRetestInput
	if err := json.Unmarshal(in, &a); err != nil {
		return mcpInvalidArgs(err), nil
	}
	out, err := s.queueTaskRetests(context.WithoutCancel(ctx), t, a)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return jsonResult(out)
}

// mcpListTaskRetests is the run function of the MCP tool list_task_retests.
func (s *Server) mcpListTaskRetests(ctx context.Context, token *db.APIToken, in json.RawMessage) (actool.Result, error) {
	t, failure := s.mcpTask(token, in)
	if t == nil {
		return failure, nil
	}
	rows, err := s.taskRetestRows(ctx, t.ID)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(rows != nil, "retest rows must not be nil")
	return jsonResult(map[string]any{"task_id": t.ID, "retests": rows})
}

// withRetestTask charges the model use of a retest to the task of its finding,
// so that the run budget of the task covers the retest.
func (s *Server) withRetestTask(ctx context.Context, convID int64) context.Context {
	assert.That(s != nil && ctx != nil && convID > 0, "server, context and conversation must be valid")
	id, err := s.m.pg.RetestTaskID(ctx, convID)
	if err != nil {
		log.Printf("[retest] conversation %d: find the task: %v", convID, err)
		return ctx
	}
	if id <= 0 {
		return ctx
	}
	return llmrec.WithTaskID(ctx, strconv.FormatInt(id, 10))
}

// logRetestBatch logs the size of a batch.
func logRetestBatch(out batchRetestResult) {
	log.Printf("[retest] task %s batch %s: %d queued, %d skipped", out.TaskID, out.BatchID, len(out.Queued), len(out.Skipped))
}
