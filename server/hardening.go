package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/authz"
)

const (
	defaultAPIMaxBodyBytes  = 1 << 20
	authRateLimitBurst      = 10
	authRateLimitWindow     = time.Minute
	authRateLimitMaxBuckets = 4096
	restoreHMACFileName     = ".restore-pending.hmac"
	envAllowUnsafeAdmin     = "LANTERN_ALLOW_UNSAFE_ADMIN_ENDPOINTS"
	envAuthMode             = "LANTERN_AUTH_MODE"
	envACPAPIName           = "ACP_API_NAME"
	envAdminPassword        = "LANTERN_ADMIN_PASSWORD"
	envAdminPasswordFile    = "LANTERN_ADMIN_PASSWORD_FILE"
	envJWTTTL               = "LANTERN_JWT_TTL"
	envACPJWKSURL           = "ACP_OATHKEEPER_JWKS_URL"
	envACPIssuer            = "ACP_ISSUER"
	envACPAudience          = "ACP_AUDIENCE"
	envACPKetoReadURL       = "ACP_KETO_READ_URL"
	envACPAgentMaxActive    = "LANTERN_ACP_AGENT_MAX_ACTIVE_TASKS"
	envACPAgentPerHour      = "LANTERN_ACP_AGENT_MAX_TASKS_PER_HOUR"
	defaultACPAgentActive   = 5
	defaultACPAgentPerHour  = 20
	defaultHardenedJWTTTL   = 12 * time.Hour
	maxHardenedJWTTTL       = 24 * time.Hour
)

type rateBucket struct {
	count   int
	resetAt time.Time
}

type ipRateLimiter struct {
	mu      sync.Mutex
	burst   int
	window  time.Duration
	buckets map[string]rateBucket
}

func newIPRateLimiter(burst int, window time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		burst:   burst,
		window:  window,
		buckets: make(map[string]rateBucket),
	}
}

func (l *ipRateLimiter) allow(ip string, now time.Time) (allowed bool, retryAfter int) {
	if l == nil {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) >= authRateLimitMaxBuckets {
		for k, b := range l.buckets {
			if now.After(b.resetAt) {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= authRateLimitMaxBuckets {
			l.buckets = make(map[string]rateBucket)
		}
	}
	b, ok := l.buckets[ip]
	if !ok || now.After(b.resetAt) {
		l.buckets[ip] = rateBucket{count: 1, resetAt: now.Add(l.window)}
		return true, 0
	}
	if b.count >= l.burst {
		retryAfter = int(time.Until(b.resetAt).Seconds())
		if retryAfter < 1 {
			retryAfter = 1
		}
		return false, retryAfter
	}
	b.count++
	l.buckets[ip] = b
	return true, 0
}

func clientIPFromRequest(r *http.Request) string {
	assert.That(r != nil, "request must not be nil")
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil || host == "" {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func apiOriginAllowed(r *http.Request) bool {
	assert.That(r != nil, "request must not be nil")
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func setAPISecurityHeaders(w http.ResponseWriter) {
	assert.That(w != nil, "writer must not be nil")
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
}

func isUnsafeAdminPath(method, p string) bool {
	if strings.HasPrefix(p, "/api/custom-tools") && method != http.MethodGet {
		return true
	}
	if p == "/api/skills/upload" || p == "/api/system/backup/restore" {
		return true
	}
	if strings.HasPrefix(p, "/api/tasks/") && strings.Contains(p, "/files/") {
		return true
	}
	return false
}

func isAuthRateLimitedPath(p string) bool {
	return p == "/api/auth/login" || p == "/api/auth/init" || p == "/api/auth/change-password"
}

func parseEnvBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func configuredJWTTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv(envJWTTTL))
	if raw == "" {
		return defaultHardenedJWTTTL
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return defaultHardenedJWTTTL
	}
	if d > maxHardenedJWTTTL {
		return maxHardenedJWTTTL
	}
	return d
}

func (s *Server) hardenAPI(next http.Handler) http.Handler {
	assert.That(s != nil && next != nil, "server and next handler must not be nil")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAPISecurityHeaders(w)
		if !apiOriginAllowed(r) {
			s.auditLog("api_origin_rejected", r, http.StatusForbidden, "cross-origin request blocked")
			writeErr(w, http.StatusForbidden, "cross-origin requests are not allowed")
			return
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if isAuthRateLimitedPath(r.URL.Path) && s.authLimiter != nil {
			if ok, retryAfter := s.authLimiter.allow(clientIPFromRequest(r), time.Now()); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				s.auditLog("auth_rate_limited", r, http.StatusTooManyRequests, "rate limit exceeded")
				writeErr(w, http.StatusTooManyRequests, "too many authentication requests")
				return
			}
		}
		if !s.allowUnsafeAdmin && isUnsafeAdminPath(r.Method, r.URL.Path) {
			s.auditLog("unsafe_admin_blocked", r, http.StatusForbidden, "unsafe admin endpoint disabled")
			writeErr(w, http.StatusForbidden, "unsafe admin endpoints are disabled; set LANTERN_ALLOW_UNSAFE_ADMIN_ENDPOINTS=1 to enable")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) auditLog(event string, r *http.Request, status int, detail string) {
	assert.That(event != "" && r != nil, "audit event and request must be set")
	attrs := []any{
		"event", event,
		"method", r.Method,
		"path", r.URL.Path,
		"remote", clientIPFromRequest(r),
		"status", status,
	}
	if detail != "" {
		attrs = append(attrs, "detail", detail)
	}
	if p, ok := authz.PrincipalFromContext(r.Context()); ok {
		attrs = append(attrs, "auth_mode", string(p.Mode), "delegator", p.Delegator, "actor", p.Actor)
	}
	slog.Info("lantern_audit", attrs...)
}

func (s *Server) initHardeningFromEnv() error {
	assert.That(s != nil, "server must not be nil")
	s.authLimiter = newIPRateLimiter(authRateLimitBurst, authRateLimitWindow)
	s.allowUnsafeAdmin = parseEnvBool(envAllowUnsafeAdmin)
	mode := strings.ToLower(strings.TrimSpace(os.Getenv(envAuthMode)))
	if mode == "" || mode == string(authz.ModeStandalone) {
		s.mcpACP = nil
		return nil
	}
	if mode != string(authz.ModeACP) {
		return fmt.Errorf("unsupported %s=%q (want standalone or acp)", envAuthMode, mode)
	}
	// ACP protects /mcp only. /api keeps the local operator login (ADR-0013).
	acp, err := authz.NewACP(authz.ACPConfig{
		JWKSURL:     os.Getenv(envACPJWKSURL),
		Issuer:      os.Getenv(envACPIssuer),
		Audience:    os.Getenv(envACPAudience),
		KetoReadURL: os.Getenv(envACPKetoReadURL),
		API:         os.Getenv(envACPAPIName),
	})
	if err != nil {
		return err
	}
	limits, err := acpAgentLimitsFromEnv()
	if err != nil {
		return err
	}
	s.mcpACP, s.acpAgentLimits = acp, limits
	return nil
}

// taskLimits are the task limits of one caller. A zero limit is no limit.
type taskLimits struct {
	maxActive  int
	maxPerHour int
}

// acpAgentLimitsFromEnv reads the task limits of each ACP Agent.
func acpAgentLimitsFromEnv() (taskLimits, error) {
	active, err := envLimit(envACPAgentMaxActive, defaultACPAgentActive)
	if err != nil {
		return taskLimits{}, err
	}
	perHour, err := envLimit(envACPAgentPerHour, defaultACPAgentPerHour)
	if err != nil {
		return taskLimits{}, err
	}
	out := taskLimits{maxActive: active, maxPerHour: perHour}
	assert.That(out.maxActive >= 0 && out.maxPerHour >= 0, "task limits are not negative")
	return out, nil
}

// envLimit reads a whole number from 0 to db.MaxAPITokenLimit, or def when the
// variable is empty.
func envLimit(name string, def int) (int, error) {
	assert.That(name != "" && def >= 0, "a limit has a name and a default")
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > db.MaxAPITokenLimit {
		return 0, fmt.Errorf("%s=%q: give a whole number from 0 to %d (0 is no limit)", name, raw, db.MaxAPITokenLimit)
	}
	return n, nil
}

// readFileInRoot reads the file at path through an os.Root of its directory,
// so that the read cannot leave that directory.
func readFileInRoot(path string) (data []byte, err error) {
	clean := filepath.Clean(path)
	assert.That(clean != "", "clean file path must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return root.ReadFile(filepath.Base(clean))
}

// SeedAdminPasswordFromEnv hashes and stores a bootstrap password when none exists yet.
func (s *Server) SeedAdminPasswordFromEnv() error {
	assert.That(s != nil, "server must not be nil")
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	pw := strings.TrimSpace(os.Getenv(envAdminPassword))
	if pw == "" {
		if path := strings.TrimSpace(os.Getenv(envAdminPasswordFile)); path != "" {
			raw, err := readFileInRoot(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", envAdminPasswordFile, err)
			}
			pw = strings.TrimSpace(string(raw))
		}
	}
	if pw == "" {
		return nil
	}
	if msg := validatePassword(pw); msg != "" {
		return fmt.Errorf("bootstrap admin password invalid: %s", msg)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash bootstrap admin password: %w", err)
	}
	_, err = s.m.pg.InsertSettingIfAbsent(authPassKey, string(hash))
	return err
}

// ComputeRestoreManifestHMAC computes an HMAC-SHA256 tag over the staged manifest bytes.
func ComputeRestoreManifestHMAC(key, manifest []byte) (string, error) {
	assert.That(len(key) > 0, "restore HMAC key must not be empty")
	mac := hmac.New(sha256.New, key)
	if _, err := mac.Write(manifest); err != nil {
		return "", fmt.Errorf("compute restore manifest HMAC: %w", err)
	}
	tag := hex.EncodeToString(mac.Sum(nil))
	assert.That(len(tag) == 2*sha256.Size, "HMAC-SHA256 hex tag must be 64 characters")
	return tag, nil
}

// WriteRestoreHMAC writes the restore manifest HMAC into keyDir outside worker-writable dataDir.
func WriteRestoreHMAC(keyDir string, key, manifest []byte) error {
	if strings.TrimSpace(keyDir) == "" || len(key) == 0 {
		return fmt.Errorf("restore HMAC requires keyDir and key")
	}
	tag, err := ComputeRestoreManifestHMAC(key, manifest)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(keyDir, restoreHMACFileName), []byte(tag+"\n"), 0o600)
}

// VerifyRestoreHMAC checks the staged manifest against the HMAC stored in keyDir.
func VerifyRestoreHMAC(keyDir string, key, manifest []byte) error {
	if strings.TrimSpace(keyDir) == "" || len(key) == 0 {
		return fmt.Errorf("restore HMAC verification requires keyDir and key")
	}
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(keyDir, restoreHMACFileName)))
	if err != nil {
		return fmt.Errorf("missing restore signature in key directory: %w", err)
	}
	got := strings.TrimSpace(string(raw))
	want, err := ComputeRestoreManifestHMAC(key, manifest)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("restore manifest HMAC mismatch")
	}
	return nil
}
