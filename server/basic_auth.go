package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/infrashift/lantern/internal/assert"
)

const basicAuthKey = "auth.http_basic"
const basicAuthCookie = "lantern_basic_auth"
const basicAuthTTL = 12 * time.Hour
const basicAuthSaveTimeout = 10 * time.Second

type basicAuthConfig struct {
	Enabled      bool   `json:"enabled"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	Revision     string `json:"revision"`
}

type basicAuthSettingsStore interface {
	GetSetting(string) (string, bool, error)
	SetSettingContext(context.Context, string, string) error
}

// basicAuthGate stores one atomic configuration in the DB and publishes it
// after a successful save so requests read an in-memory snapshot.
type basicAuthGate struct {
	saveMu sync.Mutex
	mu     sync.RWMutex
	cfg    basicAuthConfig
	store  basicAuthSettingsStore
}

func (g *basicAuthGate) load(store basicAuthSettingsStore) error {
	assert.That(g != nil && store != nil, "gate and settings store must not be nil")
	g.saveMu.Lock()
	defer g.saveMu.Unlock()
	raw, ok, err := store.GetSetting(basicAuthKey)
	if err != nil {
		return err
	}
	var cfg basicAuthConfig
	if ok {
		if unmarshalErr := json.Unmarshal([]byte(raw), &cfg); unmarshalErr != nil {
			return fmt.Errorf("invalid HTTP Basic Auth configuration")
		}
	}
	if cfg.Enabled {
		if !validBasicUsername(cfg.Username) || cfg.Revision == "" {
			return fmt.Errorf("incomplete HTTP Basic Auth configuration")
		}
		if _, costErr := bcrypt.Cost([]byte(cfg.PasswordHash)); costErr != nil {
			return fmt.Errorf("invalid HTTP Basic Auth password hash")
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cfg, g.store = cfg, store
	assert.That(g.store != nil, "gate store must be assigned")
	return nil
}

func (g *basicAuthGate) snapshot() basicAuthConfig {
	assert.That(g != nil, "basic auth gate must not be nil")
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg
}

func validBasicUsername(username string) bool {
	return strings.TrimSpace(username) != "" && len(username) <= 128 &&
		!strings.Contains(username, ":") && strings.IndexFunc(username, unicode.IsControl) == -1
}

// basicAuthSigningKey derives a separate HMAC key so gate cookies cannot act as
// admin JWT tokens.
func (s *Server) basicAuthSigningKey() []byte {
	assert.That(s != nil, "server must not be nil")
	m := hmac.New(sha256.New, s.jwtKey)
	if _, err := m.Write([]byte("lantern/http-basic-auth/session/v1")); err != nil {
		log.Printf("[auth] hmac write: %v", err)
	}
	sum := m.Sum(nil)
	assert.That(len(sum) == sha256.Size, "signing key must be 32 bytes")
	return sum
}

func (s *Server) validBasicAuthCookie(r *http.Request, cfg basicAuthConfig) bool {
	assert.That(s != nil && r != nil, "server and request must not be nil")
	cookie, err := r.Cookie(basicAuthCookie)
	if err != nil || cfg.Revision == "" {
		return false
	}
	assert.That(cookie != nil, "a found cookie must not be nil")
	claims := &jwt.RegisteredClaims{}
	_, err = jwt.ParseWithClaims(cookie.Value, claims, func(*jwt.Token) (any, error) {
		return s.basicAuthSigningKey(), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(),
		jwt.WithAudience("lantern-basic-auth"), jwt.WithSubject(cfg.Revision))
	return err == nil
}

func (s *Server) setBasicAuthCookie(w http.ResponseWriter, r *http.Request, cfg basicAuthConfig) error {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	cookie := &http.Cookie{
		Name:     basicAuthCookie,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	}
	if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		cookie.Secure = false
	}
	if cfg.Enabled {
		now := time.Now()
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
			Subject: cfg.Revision, Audience: jwt.ClaimStrings{"lantern-basic-auth"},
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(basicAuthTTL)),
		}).SignedString(s.basicAuthSigningKey())
		if err != nil {
			return err
		}
		cookie.Value, cookie.MaxAge = token, int(basicAuthTTL.Seconds())
	}
	assert.That(cookie.HttpOnly, "basic auth cookie must stay HttpOnly")
	http.SetCookie(w, cookie)
	return nil
}

func (s *Server) requireBasicAuth(next http.Handler) http.Handler {
	assert.That(s != nil && next != nil, "server and next handler must not be nil")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.That(w != nil && r != nil, "writer and request must not be nil")
		cfg := s.basicAuth.snapshot()
		if !cfg.Enabled || (r.Method == "OPTIONS" && strings.HasPrefix(r.URL.Path, "/api/")) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if s.validBasicAuthCookie(r, cfg) {
			next.ServeHTTP(w, r)
			return
		}
		username, password, ok := r.BasicAuth()
		if !ok || len(password) > maxPasswordBytes || username != cfg.Username ||
			bcrypt.CompareHashAndPassword([]byte(cfg.PasswordHash), []byte(password)) != nil {
			w.Header().Set("X-Lantern-Auth", "basic")
			if !strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api/basic-auth/check" || r.URL.Path == "/api/health" {
				w.Header().Set("WWW-Authenticate", `Basic realm="Restricted", charset="UTF-8"`)
			}
			writeProductError(w, http.StatusUnauthorized, "basic_auth_required", "complete HTTP Basic Auth verification first", nil)
			return
		}
		if err := s.setBasicAuthCookie(w, r, cfg); err != nil {
			writeProductError(w, 500, "auth_session_failed", "failed to create an authentication session", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func basicAuthPublicSettings(cfg basicAuthConfig) map[string]any {
	out := map[string]any{"enabled": cfg.Enabled, "username": cfg.Username, "password_set": cfg.PasswordHash != ""}
	assert.That(len(out) == 3, "public settings must have exactly three fields")
	return out
}

func (s *Server) getBasicAuthSettings(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, basicAuthPublicSettings(s.basicAuth.snapshot()))
}

type saveBasicAuthReq struct {
	Enabled  *bool   `json:"enabled"`
	Username *string `json:"username"`
	Password string  `json:"password"`
}

func applyBasicAuthPatch(cfg *basicAuthConfig, req saveBasicAuthReq) (status int, code, msg string, params map[string]any) {
	assert.That(cfg != nil, "basic auth config must not be nil")
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.Username != nil {
		cfg.Username = strings.TrimSpace(*req.Username)
	}
	if (cfg.Enabled || cfg.Username != "") && !validBasicUsername(cfg.Username) {
		return 400, "basic_auth_username_invalid", "Basic Auth username must not be empty, exceed 128 bytes, or contain colons or control characters", nil
	}
	if req.Password != "" {
		if bad := validatePassword(req.Password); bad != "" {
			badCode, badParams := passwordValidationCode(req.Password)
			return 400, badCode, bad, badParams
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			return 500, "password_hash_failed", "password hashing failed", nil
		}
		cfg.PasswordHash = string(hash)
	}
	if cfg.Enabled && cfg.PasswordHash == "" {
		return 400, "basic_auth_password_required", "set a Basic Auth password first", nil
	}
	assert.That(!cfg.Enabled || cfg.PasswordHash != "", "enabled config must have password hash")
	return 0, "", "", nil
}

func (s *Server) saveBasicAuthSettings(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var req saveBasicAuthReq
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#SaveBasicAuthRequest", &req); err != nil {
		writeProductError(w, 400, "invalid_request", "malformed request", nil)
		return
	}
	g := &s.basicAuth
	g.saveMu.Lock()
	defer g.saveMu.Unlock()
	g.mu.RLock()
	cfg, store := g.cfg, g.store
	g.mu.RUnlock()
	if store == nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if status, code, msg, params := applyBasicAuthPatch(&cfg, req); status != 0 {
		writeProductError(w, status, code, msg, params)
		return
	}
	cfg.Revision = uuid.NewString()
	data, err := json.Marshal(cfg)
	ctx, cancel := context.WithTimeout(r.Context(), basicAuthSaveTimeout)
	defer cancel()
	if err != nil || store.SetSettingContext(ctx, basicAuthKey, string(data)) != nil {
		writeProductError(w, 503, "basic_auth_save_failed", "failed to save the Basic Auth settings; please retry", nil)
		return
	}
	g.mu.Lock()
	g.cfg = cfg
	g.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	if cookieErr := s.setBasicAuthCookie(w, r, cfg); cookieErr != nil {
		writeProductError(w, 500, "auth_session_failed", "failed to create an authentication session", nil)
		return
	}
	assert.That(cfg.Revision != "", "saved revision must not be empty")
	writeJSON(w, 200, basicAuthPublicSettings(cfg))
}
