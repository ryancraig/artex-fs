package server

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	pgdb "github.com/infrashift/lantern/db"
)

// The helpers in this file serve the test files of lint group 2. Each helper
// checks an error that a test step can return.

// g2Close closes c and reports an error.
func g2Close(t testing.TB, what string, c io.Closer) {
	t.Helper()
	checkCleanup(t, what, c.Close())
}

// g2Listen opens a TCP listener on a free local port, or stops the test.
func g2Listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// g2Dial opens a TCP connection to addr with the context of the test.
func g2Dial(t testing.TB, addr string) (net.Conn, error) {
	t.Helper()
	return (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
}

// g2Get sends a GET request for target through client with the context of the test.
func g2Get(t testing.TB, client *http.Client, target string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

// g2ParseURL returns the parsed form of raw, or stops the test.
func g2ParseURL(t testing.TB, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse URL %q: %v", raw, err)
	}
	return u
}

// g2ReadAll returns all bytes of r, or stops the test.
func g2ReadAll(t testing.TB, r io.Reader) []byte {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return b
}

// g2Write writes b to w in a test handler or a test peer. A failed write only
// goes to the log of the test, because the peer sees a short body.
func g2Write(t testing.TB, w io.Writer, b []byte) {
	t.Helper()
	if _, err := w.Write(b); err != nil {
		t.Logf("write test data: %v", err)
	}
}

// g2DeleteTaskAtCleanup deletes the task id of m when the test ends. The
// testing package cancels the context of the test before that time, so the
// call uses a new context.
func g2DeleteTaskAtCleanup(t testing.TB, m *Manager, id string) {
	t.Helper()
	t.Cleanup(func() {
		_, err := m.DeleteTask(context.Background(), id, DeleteTaskOptions{})
		checkCleanup(t, "delete task "+id, err)
	})
}

// g2WriteAndFlush writes s to w and flushes w. A failure only goes to the log
// of the test, because the peer sees a short answer.
func g2WriteAndFlush(t testing.TB, w *bufio.Writer, s string) {
	t.Helper()
	if _, err := w.WriteString(s); err != nil {
		t.Logf("write test data: %v", err)
		return
	}
	if err := w.Flush(); err != nil {
		t.Logf("flush test data: %v", err)
	}
}

// g2Execer is a database handle that can run a statement.
type g2Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// g2CleanupExec runs a cleanup statement on d and reports an error. It uses a
// new context, because the testing package can cancel the context of the test
// before this time.
func g2CleanupExec(t testing.TB, d g2Execer, query string, args ...any) {
	t.Helper()
	_, err := d.ExecContext(context.Background(), query, args...)
	checkCleanup(t, query, err)
}

// g2CleanupDBTask deletes the task row id from d and reports an error.
func g2CleanupDBTask(t testing.TB, d *pgdb.DB, id int64) {
	t.Helper()
	checkCleanup(t, fmt.Sprintf("delete task %d", id), d.DeleteTask(id))
}

// g2ReadFile reads a file that the test made under its own temp folder.
func g2ReadFile(path string) ([]byte, error) {
	return os.ReadFile(filepath.Clean(path))
}

// g2WriteTestFiles writes each file of files with its parent folders, or
// stops the test.
func g2WriteTestFiles(t testing.TB, files map[string]string) {
	t.Helper()
	for path, body := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
