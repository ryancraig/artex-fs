package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// The helpers in this file let a test check each error, as the gates require
// (ADR-0006), without a long if block at each call.

// checkCleanup reports a failed cleanup step. A failed cleanup does not stop
// the test, but the test fails, so that a leak shows.
func checkCleanup(t testing.TB, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("cleanup: %s: %v", what, err)
	}
}

// closeManagerForTest closes m and reports an error.
func closeManagerForTest(t testing.TB, m *Manager) {
	t.Helper()
	if m != nil {
		checkCleanup(t, "close manager", m.Close())
	}
}

// deleteTaskForTest deletes a task of m and reports an error. The testing package
// cancels the test context before t.Cleanup runs, so the delete does not use that context.
func deleteTaskForTest(t testing.TB, m *Manager, id string) {
	t.Helper()
	_, err := m.DeleteTask(context.WithoutCancel(t.Context()), id, DeleteTaskOptions{})
	checkCleanup(t, "delete task "+id, err)
}

// mustMarshal returns the JSON of v, or stops the test.
func mustMarshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	return b
}

// mustParseID returns the number in id, or stops the test.
func mustParseID(t testing.TB, id string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatalf("parse id %q: %v", id, err)
	}
	return n
}

// newTestRequest returns a server request that carries the context of the test.
func newTestRequest(t testing.TB, method, target string, body io.Reader) *http.Request {
	t.Helper()
	return httptest.NewRequestWithContext(t.Context(), method, target, body)
}

// writeTestBody writes s to w in a test handler. The test client sees a failed
// write as a short body, so the error only goes to the log of the test.
func writeTestBody(t testing.TB, w io.Writer, s string) {
	t.Helper()
	if _, err := io.WriteString(w, s); err != nil {
		t.Logf("write test body: %v", err)
	}
}
