package server

import (
	"crypto/rand"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/authz"
)

const (
	jwtKeyFilename = "jwt.key"
	jwtIssuer      = "lantern"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 12 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// The lower bound is the same as the check of the setup page in the frontend. A
	// check only in the frontend is no check, because a direct API call bypasses it.
	// The upper bound is the hard limit of bcrypt: above 72 bytes, GenerateFromPassword
	// returns ErrPasswordTooLong. An early reject is better than an unclear hash
	// error to the user.
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// errDataSourceUnavailable is the uniform reply when a password-related read fails.
// These handlers must never treat "could not read" as "not set". For that reason,
// authInit once let requests through on a database error. Then a request without
// authentication could overwrite the admin password.
const errDataSourceUnavailable = "data source temporarily unavailable, please try again later"

// validatePassword returns an empty string on success. Otherwise it returns a
// reason that the user can see as it is.
func validatePassword(pw string) string {
	assert.That(minPasswordRunes > 0 && maxPasswordBytes >= minPasswordRunes, "password bounds must be ordered")
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir). The file manager must never list or download the signing key.
// Legacy installs kept it at dataDir/jwt.key. If the key is there and not yet at
// the new location, the function moves it. The key stays, so sessions stay valid.
// Then the function removes the old file from the workspace. On the first run,
// the function makes and stores a random key.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// Move the key one time out of the old location in the workspace.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		migrateLegacyJWTKey(legacy, path)
	}
	if data, err := readFileInRoot(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := writeFileInRoot(path, buf); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	assert.That(len(buf) == 32, "JWT key must have 32 bytes")
	return buf, nil
}

// migrateLegacyJWTKey copies the key at legacy to path when path does not
// exist, and then removes legacy. It does nothing when a step fails.
func migrateLegacyJWTKey(legacy, path string) {
	assert.That(legacy != path, "legacy and new JWT key paths must differ")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		return
	}
	data, err := readFileInRoot(legacy)
	if err != nil {
		return
	}
	if err := writeFileInRoot(path, data); err != nil {
		return
	}
	if err := removeFileInRoot(legacy); err != nil {
		log.Printf("[auth] remove legacy JWT key %s: %v", legacy, err)
	}
	log.Printf("[auth] JWT key migrated from %s to %s (moved out of the browsable workspace)", legacy, path)
}

// writeFileInRoot writes data with mode 0600 to the file at path through an
// os.Root of its directory.
func writeFileInRoot(path string, data []byte) (err error) {
	clean := filepath.Clean(path)
	assert.That(clean != "", "clean file path must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return root.WriteFile(filepath.Base(clean), data, 0o600)
}

// removeFileInRoot removes the file at path through an os.Root of its
// directory.
func removeFileInRoot(path string) (err error) {
	clean := filepath.Clean(path)
	assert.That(clean != "", "clean file path must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return root.Remove(filepath.Base(clean))
}

// signJWT issues a short-lived HS256 token for user LANTERN.
func signJWT(key []byte) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer:    jwtIssuer,
		Subject:   "LANTERN",
		ExpiresAt: jwt.NewNumericDate(now.Add(configuredJWTTTL())),
		IssuedAt:  jwt.NewNumericDate(now),
	}).SignedString(key)
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	t, err := jwt.Parse(
		tokenStr,
		func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method")
			}
			return key, nil
		},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithSubject("LANTERN"),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !t.Valid {
		return false
	}
	if iss, ierr := t.Claims.GetIssuer(); ierr == nil && iss != "" && iss != jwtIssuer {
		return false
	}
	return true
}

// extractToken reads the bearer token from the Authorization header only.
// Cookies and query-string tokens are intentionally rejected in headless mode.
func extractToken(r *http.Request) string {
	assert.That(r != nil, "request must not be nil")
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// requireAuth wraps h with the Bearer JWT of the local operator login. ACP
// never applies to /api (ADR-0013). /api/auth/*, /api/health and the Basic
// Auth gate check are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	assert.That(s != nil && h != nil, "server and next handler must not be nil")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/api/health" || p == "/api/basic-auth/check" {
			h.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(p, "/api/auth/") {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeProductError(w, 401, "unauthorized", "unauthorized", nil)
			return
		}
		if !verifyJWT(tok, s.jwtKey) {
			writeProductError(w, 401, "token_expired", "token is invalid or expired", nil)
			return
		}
		r = r.WithContext(authz.WithPrincipal(r.Context(), authz.Principal{
			Delegator: "LANTERN",
			Mode:      authz.ModeStandalone,
		}))
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin has set a password.
// A read failure must return 503, not initialized:false. On initialized:false, the
// frontend sends the user to /setup to set a password (login/page.tsx). So a
// database fault as a 200 pushes the user to overwrite the current password.
func (s *Server) authStatus(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if existing != "" {
		writeProductError(w, 403, "password_already_set", "password already set", nil)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if decodeErr := decodeBody(w, r, defaultAPIMaxBodyBytes, "#AuthInitRequest", &req); decodeErr != nil || req.Password == "" {
		writeProductError(w, 400, "password_required", "password must not be empty", nil)
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		code, params := passwordValidationCode(req.Password)
		writeProductError(w, 400, code, msg, params)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeProductError(w, 500, "password_hash_failed", "password hashing failed", nil)
		return
	}
	// Use INSERT ... ON CONFLICT DO NOTHING, not an upsert. The GetSetting above is
	// only the fail-fast path. The primary-key constraint gives the real guarantee
	// that only one request can set the password. bcrypt takes tens of milliseconds.
	// In that time, another request can set the password first, and a fault can
	// defeat the read check.
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeProductError(w, 500, "save_failed", "save failed: "+err.Error(), nil)
		return
	}
	if !inserted {
		writeProductError(w, 403, "password_already_set", "password already set", nil)
		return
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		writeProductError(w, 500, "token_failed", "token generation failed", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token AND the current password. This route is under /api/auth/*, which
// requireAuth exempts, so this handler checks the token.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !verifyJWT(extractToken(r), s.jwtKey) {
		writeProductError(w, 401, "unauthorized", "unauthorized", nil)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#AuthChangePasswordRequest", &req); err != nil {
		writeProductError(w, 400, "invalid_request", "malformed request", nil)
		return
	}
	if req.NewPassword == "" {
		writeProductError(w, 400, "new_password_required", "new password must not be empty", nil)
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		code, params := passwordValidationCode(req.NewPassword)
		writeProductError(w, 400, code, msg, params)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if !ok || hash == "" {
		writeProductError(w, 403, "password_not_initialized", "password not initialized; set a password first", nil)
		return
	}
	if cmpErr := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); cmpErr != nil {
		writeProductError(w, 401, "current_password_incorrect", "current password is incorrect", nil)
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeProductError(w, 500, "password_hash_failed", "password hashing failed", nil)
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeProductError(w, 500, "save_failed", "save failed: "+err.Error(), nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#AuthLoginRequest", &req); err != nil {
		writeProductError(w, 400, "invalid_request", "malformed request", nil)
		return
	}
	if req.Username != "LANTERN" {
		writeProductError(w, 401, "invalid_credentials", "incorrect username or password", nil)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if !ok || hash == "" {
		writeProductError(w, 403, "password_not_initialized", "password not initialized; set a password first", nil)
		return
	}
	if cmpErr := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); cmpErr != nil {
		writeProductError(w, 401, "invalid_credentials", "incorrect username or password", nil)
		return
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		writeProductError(w, 500, "token_failed", "token generation failed", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

func passwordValidationCode(password string) (code string, params map[string]any) {
	if utf8.RuneCountInString(password) < minPasswordRunes {
		return "password_too_short", map[string]any{"min": minPasswordRunes}
	}
	return "password_too_long", map[string]any{"max": maxPasswordBytes}
}
