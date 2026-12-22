package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// GetSetting's return values for "key does not exist" and "read failed" differ only in
// the error: value is the empty string in both cases. Once a password-related handler
// treats the error as "no password set yet", it leaves the init entry point wide open
// during database flakiness: authInit lets an unauthenticated request overwrite the
// existing admin password, and authStatus sends the frontend straight to /setup to do
// exactly that.
//
// These two tests close the handler's connection pool to force a read failure and
// assert that both places fail closed.
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer closeManagerForTest(t, m)
	// Close the pool so later GetSetting calls return an error rather than sql.ErrNoRows.
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, newTestRequest(t, "GET", "/api/auth/status", http.NoBody))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (treating a read failure as uninitialized sends the user to /setup to overwrite the password); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("must not answer initialized on a read failure, got %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer closeManagerForTest(t, m)
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, newTestRequest(t, "POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (letting requests through on a read failure allows an unauthenticated request to overwrite the existing password); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("must not issue a token on a read failure: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"empty", "", true},
		{"seven characters", "1234567", true},
		{"eight characters", "12345678", false},
		{"eight Han characters count by runes not bytes", "密码密码密码密码", false},
		{"three Han characters are 9 bytes but only 3 runes", "密码强", true},
		{"72 bytes", strings.Repeat("a", 72), false},
		{"73 bytes exceeds the bcrypt limit", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

// TestLoadOrCreateJWTKeyFollowsRelativeLink covers the image layout: keyDir
// holds jwt.key as a relative link to keys/jwt.key, and keys/ is a volume.
func TestLoadOrCreateJWTKeyFollowsRelativeLink(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "keys"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("keys", jwtKeyFilename), filepath.Join(base, jwtKeyFilename)); err != nil {
		t.Fatal(err)
	}
	first, err := loadOrCreateJWTKey(base, t.TempDir())
	if err != nil {
		t.Fatalf("create the key through the link: %v", err)
	}
	stored, err := os.ReadFile(filepath.Join(base, "keys", jwtKeyFilename)) //nolint:gosec // The test wrote this file under t.TempDir().
	if err != nil || !bytes.Equal(stored, first) {
		t.Fatalf("the key is not in keys/: %q, %v", stored, err)
	}
	second, err := loadOrCreateJWTKey(base, t.TempDir())
	if err != nil || !bytes.Equal(second, first) {
		t.Fatalf("read the key again: %q, %v", second, err)
	}
}

// TestLoadOrCreateJWTKeyRefusesAbsoluteLink shows why the image link is
// relative: os.Root refuses each absolute link.
func TestLoadOrCreateJWTKeyRefusesAbsoluteLink(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "keys"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "keys", jwtKeyFilename), filepath.Join(base, jwtKeyFilename)); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateJWTKey(base, t.TempDir()); err == nil {
		t.Fatal("expected an error for an absolute link")
	}
}
