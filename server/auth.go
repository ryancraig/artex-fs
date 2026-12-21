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

	"github.com/infrashift/lantern/internal/authz"
)

const (
	jwtKeyFilename = "jwt.key"
	jwtIssuer      = "lantern"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 12 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// The lower bound matches the frontend validation on the setup page: validating only
	// in the frontend is no validation at all, since hitting the API directly bypasses
	// it. The upper bound is bcrypt's hard limit: beyond 72 bytes GenerateFromPassword
	// returns ErrPasswordTooLong, and rejecting early beats handing the user an opaque
	// "password hashing failed".
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// errDataSourceUnavailable is the uniform reply when a password-related read fails.
// These handlers must never treat "could not read" as "not set": authInit once let
// requests through on a database error for exactly that reason, allowing an
// unauthenticated request to overwrite the existing admin password.
const errDataSourceUnavailable = "data source temporarily unavailable, please try again later"

// validatePassword returns an empty string on success, otherwise a reason that can be
// shown to the user as-is.
func validatePassword(pw string) string {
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
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key migrated from %s to %s (moved out of the browsable workspace)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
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
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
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
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// requireAuth wraps h with standalone Bearer JWT or opt-in ACP verification.
// /api/auth/*, /api/health and the Basic Auth gate check are exempt in standalone mode.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/api/health" || p == "/api/basic-auth/check" {
			h.ServeHTTP(w, r)
			return
		}
		if s.authMode == authz.ModeACP && s.acpAuth != nil {
			if strings.HasPrefix(p, "/api/auth/") {
				s.auditLog("local_auth_disabled_in_acp", r, http.StatusForbidden, "local auth disabled in acp mode")
				writeProductError(w, http.StatusForbidden, "local_auth_disabled", "local password auth is disabled when LANTERN_AUTH_MODE=acp", nil)
				return
			}
			tok := extractToken(r)
			if tok == "" {
				writeProductError(w, 401, "unauthorized", "unauthorized", nil)
				return
			}
			principal, err := s.acpAuth.Authenticate(r.Context(), tok)
			if err != nil {
				s.auditLog("acp_auth_denied", r, http.StatusUnauthorized, err.Error())
				writeProductError(w, 401, "token_expired", "token is invalid or expired", nil)
				return
			}
			r = r.WithContext(authz.WithPrincipal(r.Context(), principal))
			action := actionForAPIRequest(r.Method, p)
			allowed, aerr := s.acpAuth.Allowed(r.Context(), principal, action, r.Header.Get("X-Lantern-Target"))
			if aerr != nil || !allowed {
				s.auditLog("acp_authz_denied", r, http.StatusForbidden, string(action))
				writeProductError(w, http.StatusForbidden, "forbidden", "action denied by authorization policy", nil)
				return
			}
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

// GET /api/auth/status — reports whether the admin password has been initialised.
// A read failure must return 503, not initialized:false: on initialized:false the
// frontend sends the user to /setup to set a password (login/page.tsx), so wrapping a
// database fault as a 200 pushes the user toward overwriting the existing password.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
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
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#AuthInitRequest", &req); err != nil || req.Password == "" {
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
	// Use INSERT ... ON CONFLICT DO NOTHING rather than an upsert: the GetSetting above
	// is only the fail-fast path, and the real "settable only once" guarantee rests on
	// the primary-key constraint. bcrypt takes tens of milliseconds, during which another
	// request may well set the password first, and the read check itself can be defeated
	// by a fault.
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
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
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
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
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
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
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

func passwordValidationCode(password string) (string, map[string]any) {
	if utf8.RuneCountInString(password) < minPasswordRunes {
		return "password_too_short", map[string]any{"min": minPasswordRunes}
	}
	return "password_too_long", map[string]any{"max": maxPasswordBytes}
}
