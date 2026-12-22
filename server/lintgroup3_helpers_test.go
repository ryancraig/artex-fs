package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/infrashift/lantern/db"
)

// g3RequestCookie returns a cookie for a test request. A request carries only
// the name and the value. The other fields satisfy the cookie checks of gosec.
func g3RequestCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

// g3Exec runs a cleanup statement on pg and reports an error. It uses the
// background context, because t.Cleanup runs after the test context stops.
func g3Exec(t testing.TB, pg *db.DB, query string, args ...any) {
	t.Helper()
	_, err := pg.ExecContext(context.Background(), query, args...)
	checkCleanup(t, "exec "+query, err)
}

// g3As returns v as a T, or stops the test.
func g3As[T any](t testing.TB, v any, what string) T {
	t.Helper()
	out, ok := v.(T)
	if !ok {
		t.Fatalf("%s: got %T, want %T", what, v, out)
	}
	return out
}

// g3DeleteTask deletes a task of m and reports an error. Unlike
// deleteTaskForTest, it uses the background context, so t.Cleanup can call it.
func g3DeleteTask(t testing.TB, m *Manager, id string) {
	t.Helper()
	_, err := m.DeleteTask(context.Background(), id, DeleteTaskOptions{})
	checkCleanup(t, "delete task "+id, err)
}

// g3RestoreSettings reads the settings keys of pg and returns a function that
// puts them back. The function deletes a key that had no value at the start.
func g3RestoreSettings(t testing.TB, pg *db.DB, keys ...string) func() {
	t.Helper()
	type saved struct {
		key, value string
		exists     bool
	}
	olds := make([]saved, 0, len(keys))
	for _, key := range keys {
		value, exists, err := pg.GetSetting(key)
		if err != nil {
			t.Fatalf("read setting %s: %v", key, err)
		}
		olds = append(olds, saved{key: key, value: value, exists: exists})
	}
	return func() {
		for i := len(olds) - 1; i >= 0; i-- {
			old := olds[i]
			if old.exists {
				checkCleanup(t, "restore setting "+old.key, pg.SetSetting(old.key, old.value))
			} else {
				g3Exec(t, pg, "DELETE FROM settings WHERE key=$1", old.key)
			}
		}
	}
}
