// Package oast runs the HTTP callback listener for the out-of-band fabric from #12.
//
// Phase 1 runs an HTTP-only listener. It mints unguessable tokens, stores
// callbacks with a known token, and exposes oast_token and oast_poll to agents.
// DNS listeners, SMTP listeners, finding auto-triage, and external interactsh mode
// follow in later phases. A small scope makes listener and storage review simple.
//
// Safety rules:
//   - LANTERN_OAST=1 enables this listener; default state is off.
//   - The listener binds only loopback addresses. Operators expose it through a tunnel.
//   - Unknown, expired, or rate-limited callbacks get HTTP 200 without database writes.
//   - The handler caps request bodies before storage and relays nothing.
package oast

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// TokenLength is the base32 length of a callback token.
// Twelve characters give 60 bits of entropy for a short-lived token.
const TokenLength = 12

const (
	defaultTTL      = time.Hour
	maxTTL          = 24 * time.Hour
	maxBodyBytes    = 64 << 10
	maxTokenPerSec  = 20
	maxGlobalPerS   = 200
	maxMintAttempts = 5
	tokenEntropyLen = 8
)

// Config controls the listener address and callback URL format.
type Config struct {
	// Bind is the listener address. Open accepts only a loopback host.
	Bind string
	// PublicURL is the external base URL, such as a tunnel HTTPS endpoint.
	// When empty, minted URLs point at the loopback listener for local testing.
	PublicURL string
	// Zone adds a host-style callback (token.zone) for payloads that need a hostname.
	// This option starts no DNS listener; the operator points the wildcard at the tunnel.
	Zone string
}

// FromEnv reads OAST settings from process environment variables.
// ok is false unless LANTERN_OAST holds a truthy value.
func FromEnv() (Config, bool) {
	if !truthy(os.Getenv("LANTERN_OAST")) {
		return Config{}, false
	}
	cfg := Config{
		Bind:      strings.TrimSpace(os.Getenv("LANTERN_OAST_BIND")),
		PublicURL: strings.TrimSpace(os.Getenv("LANTERN_OAST_PUBLIC_URL")),
		Zone:      strings.TrimSpace(os.Getenv("LANTERN_OAST_ZONE")),
	}
	if cfg.Bind == "" {
		cfg.Bind = "127.0.0.1:0"
	}
	assert.That(cfg.Bind != "", "OAST bind address must not be empty")
	assert.That(strings.Contains(cfg.Bind, ":"), "OAST bind address must include port separator")
	return cfg, true
}

func truthy(v string) bool {
	normalized := strings.ToLower(strings.TrimSpace(v))
	assert.That(len(normalized) <= len(v), "trimmed value cannot exceed input length")
	switch normalized {
	case "1", "true", "yes", "on":
		assert.That(normalized != "", "truthy value must not be empty")
		return true
	default:
		return false
	}
}

// Token holds a minted callback token and the URLs an agent injects.
type Token struct {
	Token        string    `json:"token"`
	CallbackURL  string    `json:"callback_url"`
	CallbackHost string    `json:"callback_host,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type clock interface {
	Now() time.Time
}

type realClock struct{}

func (realClock) Now() time.Time {
	now := time.Now()
	assert.That(!now.IsZero(), "system clock must not return zero time")
	assert.That(now.Unix() > 0, "system clock must be after Unix epoch")
	return now
}

// OAST is a running HTTP callback listener backed by the OAST tables.
type OAST struct {
	store   *db.DB
	cfg     Config
	server  *http.Server
	ln      net.Listener
	limiter *rateLimiter
	clk     clock

	closeOnce sync.Once
	done      chan struct{}
}

// Open validates cfg, ensures the OAST tables exist, and starts the loopback
// listener. Call Close to stop it.
func Open(store *db.DB, cfg Config) (*OAST, error) {
	if store == nil {
		return nil, errors.New("oast: database is required")
	}
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	if err := store.EnsureOASTTables(); err != nil {
		return nil, fmt.Errorf("oast: ensure tables: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", cfg.Bind)
	if err != nil {
		return nil, fmt.Errorf("oast: listen on %s: %w", cfg.Bind, err)
	}
	o := &OAST{
		store:   store,
		cfg:     cfg,
		ln:      ln,
		limiter: newRateLimiter(maxGlobalPerS, maxTokenPerSec),
		clk:     realClock{},
		done:    make(chan struct{}),
	}
	o.server = &http.Server{
		Handler:           http.HandlerFunc(o.handle),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	assert.That(o.ln != nil && o.server != nil, "listener and HTTP server must be initialized")
	assert.That(o.limiter != nil && o.clk != nil, "rate limiter and clock must be initialized")
	go o.serveLoop()
	return o, nil
}

func (o *OAST) serveLoop() {
	assert.That(o != nil && o.server != nil, "OAST server must not be nil")
	assert.That(o.ln != nil && o.done != nil, "OAST listener and done channel must not be nil")
	defer close(o.done)
	if err := o.server.Serve(o.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("[oast] listener stopped: %v", err)
	}
}

func validateConfig(cfg *Config) error {
	assert.That(cfg != nil, "OAST config must not be nil")
	host, port, err := net.SplitHostPort(cfg.Bind)
	if err != nil {
		return fmt.Errorf("oast: invalid bind %q: %w", cfg.Bind, err)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("oast: bind host %q is not loopback; expose the listener through a tunnel instead", host)
	}
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 0 || p > 65535 {
			return fmt.Errorf("oast: invalid bind port %q", port)
		}
	}
	cfg.Bind = net.JoinHostPort(host, port)
	if err := validatePublicURL(cfg); err != nil {
		return err
	}
	if err := validateZone(cfg); err != nil {
		return err
	}
	assert.That(cfg.Bind != "", "validated bind address must not be empty")
	return nil
}

func validatePublicURL(cfg *Config) error {
	assert.That(cfg != nil, "OAST config must not be nil")
	if cfg.PublicURL == "" {
		return nil
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("oast: LANTERN_OAST_PUBLIC_URL must be an absolute http(s) URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("oast: LANTERN_OAST_PUBLIC_URL must use http or https")
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	assert.That(!strings.HasSuffix(cfg.PublicURL, "/"), "public URL must not end with slash")
	return nil
}

func validateZone(cfg *Config) error {
	assert.That(cfg != nil, "OAST config must not be nil")
	if cfg.Zone == "" {
		return nil
	}
	if strings.ContainsAny(cfg.Zone, "/: \t") || !strings.Contains(cfg.Zone, ".") {
		return fmt.Errorf("oast: LANTERN_OAST_ZONE must be a bare DNS zone such as oast.example.com")
	}
	cfg.Zone = strings.TrimSuffix(strings.ToLower(cfg.Zone), ".")
	assert.That(cfg.Zone == strings.ToLower(cfg.Zone), "validated zone must be lowercase")
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	trimmed := strings.Trim(host, "[]")
	assert.That(len(trimmed) <= len(host), "trimmed host cannot exceed input length")
	ip := net.ParseIP(trimmed)
	assert.That(ip == nil || len(ip) > 0, "parsed IP must have bytes")
	return ip != nil && ip.IsLoopback()
}

// Close stops the listener. Callers may invoke Close more than once safely.
func (o *OAST) Close() error {
	assert.That(o != nil, "OAST receiver must not be nil")
	assert.That(o.server != nil && o.done != nil, "OAST server and done channel must be initialized")
	var err error
	o.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = o.server.Shutdown(ctx)
		<-o.done
	})
	return err
}

// Addr returns the actual bound listener address, useful when Bind uses :0.
func (o *OAST) Addr() string {
	assert.That(o != nil && o.ln != nil, "OAST listener must be initialized")
	addr := o.ln.Addr().String()
	assert.That(addr != "", "bound listener address must not be empty")
	return addr
}

// PublicURL returns the configured external base URL, or "" for loopback-only mode.
func (o *OAST) PublicURL() string {
	assert.That(o != nil, "OAST receiver must not be nil")
	assert.That(!strings.HasSuffix(o.cfg.PublicURL, "/"), "public URL must not end with slash")
	return o.cfg.PublicURL
}

// Mint creates a new token for a task. Mint clamps ttl to [1 minute, 24 hours].
func (o *OAST) Mint(taskID int64, label string, ttl time.Duration) (Token, error) {
	assert.That(o != nil && o.store != nil, "OAST store must be initialized")
	assert.That(o.clk != nil, "OAST clock must be initialized")
	ttl = clampTTL(ttl)
	label = truncateUTF8(strings.TrimSpace(label), 200)

	var lastErr error
	for range maxMintAttempts {
		token, err := randomToken()
		if err != nil {
			return Token{}, err
		}
		expires := o.clk.Now().Add(ttl)
		if err := o.store.InsertOASTToken(token, taskID, label, expires); err != nil {
			lastErr = err
			continue
		}
		return o.buildToken(token, expires), nil
	}
	return Token{}, fmt.Errorf("oast: could not allocate a token: %w", lastErr)
}

func clampTTL(ttl time.Duration) time.Duration {
	assert.That(maxTTL >= defaultTTL && defaultTTL >= time.Minute, "TTL bounds must be ordered")
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	assert.That(ttl >= time.Minute && ttl <= maxTTL, "clamped TTL must stay within bounds")
	return ttl
}

func (o *OAST) buildToken(token string, expires time.Time) Token {
	assert.That(o != nil, "OAST receiver must not be nil")
	assert.That(validToken(token), "minted token must be valid")
	out := Token{Token: token, ExpiresAt: expires}
	if o.cfg.PublicURL != "" {
		out.CallbackURL = o.cfg.PublicURL + "/t/" + token
	} else {
		out.CallbackURL = "http://" + o.Addr() + "/t/" + token
	}
	if o.cfg.Zone != "" {
		out.CallbackHost = token + "." + o.cfg.Zone
	}
	assert.That(out.CallbackURL != "", "callback URL must not be empty")
	return out
}

// Poll returns callbacks for token after afterID.
// When taskID is non-zero, the token must belong to that task.
func (o *OAST) Poll(taskID int64, token string, afterID int64, limit int) ([]db.OASTInteraction, error) {
	assert.That(o != nil && o.store != nil, "OAST store must be initialized")
	if !validToken(token) {
		return nil, errors.New("oast: malformed token")
	}
	row, ok, err := o.store.LookupOASTToken(token)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("oast: unknown token")
	}
	if taskID != 0 && row.TaskID != 0 && row.TaskID != taskID {
		return nil, errors.New("oast: token belongs to another task")
	}
	assert.That(row.Token == "" || row.Token == token, "looked-up token must match request")
	return o.store.ListOASTInteractions(token, afterID, limit)
}

func randomToken() (string, error) {
	assert.That(tokenEntropyLen > 0 && TokenLength > 0, "token parameters must be positive")
	buf := make([]byte, tokenEntropyLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("oast: random token: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	out := strings.ToLower(enc.EncodeToString(buf))
	if len(out) < TokenLength {
		return "", errors.New("oast: random token is too short")
	}
	tok := out[:TokenLength]
	assert.That(validToken(tok), "generated token must satisfy validToken")
	return tok, nil
}

func validToken(token string) bool {
	assert.That(TokenLength > 0, "TokenLength must be positive")
	if len(token) != TokenLength {
		return false
	}
	for _, r := range token {
		if (r < 'a' || r > 'z') && (r < '2' || r > '7') {
			return false
		}
	}
	assert.That(len(token) == TokenLength, "valid token must have TokenLength bytes")
	return true
}

func (o *OAST) handle(w http.ResponseWriter, r *http.Request) {
	assert.That(o != nil && o.limiter != nil && o.clk != nil, "OAST handler dependencies must not be nil")
	assert.That(w != nil && r != nil && r.URL != nil, "HTTP writer and request must not be nil")
	token := tokenFromRequest(r)
	if !validToken(token) {
		ok(w)
		return
	}
	if !o.limiter.allow(token, o.clk.Now()) {
		ok(w)
		return
	}
	assert.That(o.store != nil, "OAST store must not be nil for valid token")
	row, found, err := o.store.LookupOASTToken(token)
	if err != nil {
		log.Printf("[oast] token lookup: %v", err)
		ok(w)
		return
	}
	if !found || o.clk.Now().After(row.ExpiresAt) {
		ok(w)
		return
	}
	o.recordInteraction(token, row.TaskID, r)
	ok(w)
}

func (o *OAST) recordInteraction(token string, taskID int64, r *http.Request) {
	assert.That(o != nil && o.store != nil, "OAST store must not be nil")
	assert.That(validToken(token) && r != nil, "token must be valid and request non-nil")
	body, err := readLimited(r.Body, maxBodyBytes)
	if err != nil {
		log.Printf("[oast] read callback body: %v", err)
	}
	bodyText := strings.ToValidUTF8(string(body), "\ufffd")
	if len(bodyText) > maxBodyBytes {
		bodyText = truncateUTF8(bodyText, maxBodyBytes)
	}
	assert.That(len(bodyText) <= maxBodyBytes, "stored body text must not exceed cap")
	_, err = o.store.InsertOASTInteraction(db.OASTInteraction{
		Token:     token,
		TaskID:    taskID,
		Proto:     "http",
		Method:    truncateUTF8(r.Method, 16),
		Host:      truncateUTF8(r.Host, 255),
		Path:      truncateUTF8(r.URL.RequestURI(), 2048),
		Peer:      truncateUTF8(remoteHost(r.RemoteAddr), 64),
		UserAgent: truncateUTF8(r.UserAgent(), 512),
		Body:      bodyText,
	})
	if err != nil {
		log.Printf("[oast] record interaction: %v", err)
	}
}

func ok(w http.ResponseWriter) {
	assert.That(w != nil, "HTTP response writer must not be nil")
	assert.That(w.Header() != nil, "HTTP response header map must not be nil")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte("ok\n")); err != nil {
		log.Printf("[oast] write response: %v", err)
	}
}

func tokenFromRequest(r *http.Request) string {
	assert.That(r != nil && r.URL != nil, "HTTP request and URL must not be nil")
	path := strings.Trim(r.URL.Path, "/")
	if strings.HasPrefix(path, "t/") {
		rest := strings.TrimPrefix(path, "t/")
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			rest = rest[:idx]
		}
		tok := strings.ToLower(rest)
		assert.That(!strings.Contains(tok, "/"), "path token must not contain slash")
		return tok
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	first := strings.ToLower(host)
	if idx := strings.IndexByte(first, '.'); idx >= 0 {
		first = first[:idx]
	}
	if validToken(first) {
		assert.That(len(first) == TokenLength, "host token must have TokenLength bytes")
		return first
	}
	return ""
}

func remoteHost(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err == nil {
		assert.That(len(h) <= len(addr), "split host cannot exceed address length")
		return h
	}
	assert.That(err != nil, "fallback return requires SplitHostPort error")
	return addr
}

func readLimited(r io.Reader, limit int) ([]byte, error) {
	assert.That(r != nil, "reader must not be nil")
	assert.That(limit >= 0, "read limit must be non-negative")
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)))
	assert.That(len(b) <= limit, "read bytes must not exceed limit")
	return b, err
}

// truncateUTF8 clips s to at most n bytes on a valid UTF-8 rune boundary.
// This keeps PostgreSQL TEXT inserts free of broken UTF-8 sequences.
func truncateUTF8(s string, n int) string {
	assert.That(n >= 0, "truncation limit must be non-negative")
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for i := 0; i < utf8.UTFMax-1 && s != ""; i++ {
		if r, size := utf8.DecodeLastRuneInString(s); r != utf8.RuneError || size != 1 {
			break
		}
		s = s[:len(s)-1]
	}
	assert.That(len(s) <= n, "truncated string must not exceed byte limit")
	return s
}

// rateLimiter enforces global and per-token per-second budgets.
// The handler drops excess callbacks without a database write.
type rateLimiter struct {
	mu      sync.Mutex
	second  int64
	global  int
	per     map[string]int
	globalM int
	tokenM  int
}

func newRateLimiter(globalMax, tokenMax int) *rateLimiter {
	assert.That(globalMax > 0, "globalMax must be positive")
	assert.That(tokenMax > 0, "tokenMax must be positive")
	return &rateLimiter{per: map[string]int{}, globalM: globalMax, tokenM: tokenMax}
}

func (l *rateLimiter) allow(token string, now time.Time) bool {
	assert.That(l != nil, "rate limiter must not be nil")
	assert.That(l.globalM > 0 && l.tokenM > 0, "rate limiter caps must be positive")
	sec := now.Unix()
	l.mu.Lock()
	defer l.mu.Unlock()
	if sec != l.second {
		l.second = sec
		l.global = 0
		l.per = map[string]int{}
	}
	if l.global >= l.globalM || l.per[token] >= l.tokenM {
		return false
	}
	l.global++
	l.per[token]++
	assert.That(l.global <= l.globalM && l.per[token] <= l.tokenM, "counters must stay within caps")
	return true
}
