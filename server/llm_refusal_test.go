package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Autumn-27/norma/harness"

	"github.com/infrashift/lantern/internal/refusal"
)

func TestARefusalIsNotRetried(t *testing.T) {
	ref := &refusal.Error{Model: "claude-sonnet-5-5", Category: "cyber", RequestID: "req_1"}
	wrapped := fmt.Errorf("stream: %w", ref)
	if isRetryableStreamError(ref) || isRetryableStreamError(wrapped) {
		t.Fatal("the same provider must not retry a refusal")
	}
	if retryableWorkerModelError(harness.ReasonModelError, wrapped) {
		t.Fatal("a worker must not run an intent again after a refusal")
	}
	if !isRetryableStreamError(errors.New("unexpected EOF")) {
		t.Fatal("a transport fault stays retryable")
	}
}

func TestARefusalPausesTheTask(t *testing.T) {
	m := proxyTestManager(t)
	task, err := m.CreateTask("refused task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.CreateTask("other task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(context.Background(), task.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(context.Background(), other.ID, DeleteTaskOptions{})
	})
	s := newAdmissionTestServer(m, nil)
	m.SetTaskControlMutex(&s.concMu)

	// An error that is not a refusal does not pause the task.
	(&taskLLMRuntime{s: s, taskID: other.ID, agentKey: "worker"}).noteRefusal(context.Background(), errors.New("status 500"))
	if other.lifecycleSnapshot().Paused || s.engine.IsPaused(other.ID) {
		t.Fatal("a fault that is not a refusal paused the task")
	}

	ref := &refusal.Error{Model: "claude-sonnet-5-5", Category: "cyber", RequestID: "req_1"}
	runtime := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "planner"}
	runtime.noteRefusal(context.Background(), fmt.Errorf("stream: %w", ref))
	got := task.lifecycleSnapshot()
	if !got.Paused || got.PauseReason != pauseReasonRefusal || !s.engine.IsPaused(task.ID) {
		t.Fatalf("the task was not paused for the refusal: %+v", got)
	}
	// A second refusal of the paused task changes nothing.
	runtime.noteRefusal(context.Background(), ref)
	if again := task.lifecycleSnapshot(); again.PauseReason != pauseReasonRefusal {
		t.Fatalf("the pause reason changed: %+v", again)
	}
}
