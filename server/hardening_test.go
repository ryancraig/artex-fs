package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/infrashift/lantern/internal/authz"
)

func TestExtractTokenBearerHeaderOnly(t *testing.T) {
	reqCookie := httptest.NewRequest(http.MethodGet, "/api/tasks?token=query-tok", nil)
	reqCookie.AddCookie(&http.Cookie{Name: "lantern_token", Value: "cookie-tok"})
	if got := extractToken(reqCookie); got != "" {
		t.Fatalf("expected empty token for cookie/query auth, got %q", got)
	}

	reqBearer := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	reqBearer.Header.Set("Authorization", "Bearer header-tok")
	if got := extractToken(reqBearer); got != "header-tok" {
		t.Fatalf("expected header-tok, got %q", got)
	}
}

func TestHardenAPIBlocksCrossOriginAndSetsHeaders(t *testing.T) {
	s := &Server{authLimiter: newIPRateLimiter(authRateLimitBurst, authRateLimitWindow)}
	h := s.hardenAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/health", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin request, got %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected no CORS header, got %q", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("expected X-Frame-Options=DENY, got %q", got)
	}
}

func TestHardenAPIRateLimitsAuthAndGatesUnsafeAdmin(t *testing.T) {
	s := &Server{authLimiter: newIPRateLimiter(2, time.Minute)}
	h := s.hardenAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{}`))
		req.RemoteAddr = "127.0.0.1:12345"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attempt %d expected 200, got %d", i+1, rec.Code)
		}
	}
	recLimited := httptest.NewRecorder()
	reqLimited := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{}`))
	reqLimited.RemoteAddr = "127.0.0.1:12345"
	h.ServeHTTP(recLimited, reqLimited)
	if recLimited.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after burst, got %d", recLimited.Code)
	}

	recUnsafe := httptest.NewRecorder()
	reqUnsafe := httptest.NewRequest(http.MethodPost, "/api/custom-tools", strings.NewReader(`{}`))
	h.ServeHTTP(recUnsafe, reqUnsafe)
	if recUnsafe.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled unsafe admin endpoint, got %d", recUnsafe.Code)
	}
}

func TestDecodeValidatedJSONRejectsUnknownFields(t *testing.T) {
	s := &Server{}
	var req struct {
		Action string `json:"action"`
	}
	bad := httptest.NewRequest(http.MethodPost, "/api/tasks/1/control", strings.NewReader(`{"action":"pause","unknown":1}`))
	bad.Header.Set("Content-Type", "application/json")
	if err := s.decodeValidatedJSON(httptest.NewRecorder(), bad, defaultAPIMaxBodyBytes, "#TaskControlRequest", &req); err == nil {
		t.Fatalf("expected unknown field error")
	}

	good := httptest.NewRequest(http.MethodPost, "/api/tasks/1/control", strings.NewReader(`{"action":"pause"}`))
	good.Header.Set("Content-Type", "application/json")
	if err := s.decodeValidatedJSON(httptest.NewRecorder(), good, defaultAPIMaxBodyBytes, "#TaskControlRequest", &req); err != nil {
		t.Fatalf("expected valid request to pass, got %v", err)
	}
	if req.Action != "pause" {
		t.Fatalf("expected action=pause, got %q", req.Action)
	}
}

func TestRestoreManifestHMAC(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	manifest := []byte(`{"format":1,"version":"v0.3.32"}`)
	if err := WriteRestoreHMAC(dir, key, manifest); err != nil {
		t.Fatalf("WriteRestoreHMAC: %v", err)
	}
	if err := VerifyRestoreHMAC(dir, key, manifest); err != nil {
		t.Fatalf("VerifyRestoreHMAC valid: %v", err)
	}
	if err := VerifyRestoreHMAC(dir, key, []byte(`{"format":1,"version":"tampered"}`)); err == nil {
		t.Fatalf("expected HMAC mismatch for tampered manifest")
	}
}

func TestRequireAuthACPMode(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "acp-k1",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	defer jwks.Close()

	keto := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]bool{"allowed": true})
	}))
	defer keto.Close()

	adapter, err := authz.NewACPAdapter(authz.ACPConfig{
		JWKSURL:     jwks.URL,
		Issuer:      "https://oathkeeper.local",
		Audience:    "lantern",
		KetoReadURL: keto.URL,
	})
	if err != nil {
		t.Fatalf("NewACPAdapter: %v", err)
	}
	s := &Server{authMode: authz.ModeACP, acpAuth: adapter}

	var gotPrincipal authz.Principal
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := authz.PrincipalFromContext(r.Context())
		if !ok {
			t.Fatal("missing principal in context")
		}
		gotPrincipal = p
		w.WriteHeader(http.StatusOK)
	}))

	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"iss": "https://oathkeeper.local",
		"sub": "alice",
		"aud": []string{"lantern"},
		"exp": time.Now().Add(time.Minute).Unix(),
		"sid": "acp-sess-99",
		"act": map[string]string{"sub": "posture-bot"},
	})
	tok.Header["kid"] = "acp-k1"
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+signed)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 in ACP mode, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotPrincipal.Delegator != "alice" || gotPrincipal.Actor != "posture-bot" || gotPrincipal.SessionID != "acp-sess-99" {
		t.Fatalf("unexpected principal: %+v", gotPrincipal)
	}
}

func TestApplyPendingRestoreSignedRejectsTamperedManifest(t *testing.T) {
	dataDir := t.TempDir()
	keyDir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(filepath.Join(keyDir, jwtKeyFilename), key, 0o600); err != nil {
		t.Fatalf("write jwt key: %v", err)
	}
	pending := filepath.Join(dataDir, backupPendingDir)
	if err := os.MkdirAll(pending, 0o750); err != nil {
		t.Fatalf("mkdir pending: %v", err)
	}
	origManifest := []byte(`{"format":1,"tables":[{"name":"tasks","columns":["id"]}]}`)
	if err := WriteRestoreHMAC(keyDir, key, origManifest); err != nil {
		t.Fatalf("WriteRestoreHMAC: %v", err)
	}
	tampered := []byte(`{"format":1,"tables":[{"name":"evil","columns":["id"]}]}`)
	if err := os.WriteFile(filepath.Join(pending, backupManifestName), tampered, 0o600); err != nil {
		t.Fatalf("write tampered manifest: %v", err)
	}

	res, err := ApplyPendingRestoreSigned(dataDir, "", keyDir)
	if err != nil {
		t.Fatalf("unexpected fatal err: %v", err)
	}
	if res == nil || res.Applied || !strings.Contains(res.Error, "HMAC mismatch") {
		t.Fatalf("expected HMAC mismatch rejection, got %+v", res)
	}
}

func TestShouldTriggerReporterMinSeverity(t *testing.T) {
	t.Setenv("LANTERN_REPORTER_MIN_SEVERITY", "high")
	if shouldTriggerReporterForInput(`{"severity":"medium","title":"low-impact"}`) {
		t.Fatal("expected medium finding skipped when LANTERN_REPORTER_MIN_SEVERITY=high")
	}
	if !shouldTriggerReporterForInput(`{"severity":"high","title":"important"}`) {
		t.Fatal("expected high finding allowed when LANTERN_REPORTER_MIN_SEVERITY=high")
	}
	t.Setenv("LANTERN_REPORTER_MIN_SEVERITY", "none")
	if shouldTriggerReporterForInput(`{"severity":"critical","title":"crit"}`) {
		t.Fatal("expected all findings skipped when LANTERN_REPORTER_MIN_SEVERITY=none")
	}
}

func TestWorkspaceRejectsMITMCAKeyAndSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "traffic", "_ca"), 0o700); err != nil {
		t.Fatalf("mkdir _ca: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic", "_ca", "mitmproxy-ca.pem"), []byte("privkey"), 0o600); err != nil {
		t.Fatalf("write ca key: %v", err)
	}
	if err := os.Symlink(secretFile, filepath.Join(dir, "escape.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("write ok: %v", err)
	}

	s := &Server{m: &Manager{dir: dir}}
	for _, bad := range []string{
		"traffic/_ca",
		"traffic/_ca/mitmproxy-ca.pem",
		"jwt.key",
		".restore-pending/manifest.json",
		"escape.txt",
	} {
		if got, ok := s.wsResolve(bad); ok {
			t.Fatalf("expected sensitive or symlink path %q rejected, got %q", bad, got)
		}
	}
	if _, ok := s.wsResolve("ok.txt"); !ok {
		t.Fatal("expected normal workspace file ok.txt allowed")
	}
}

func TestRunHTTPToolBlocksMetadataSSRFAndRedirect(t *testing.T) {
	s := &Server{}
	res, err := s.runHTTPTool(t.Context(), json.RawMessage(`{"method":"GET","url":"http://169.254.169.254/latest/meta-data/"}`), nil, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "blocked") {
		t.Fatalf("expected direct metadata SSRF blocked, got %+v", res)
	}

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redir.Close()
	execRaw, _ := json.Marshal(map[string]string{"method": "GET", "url": redir.URL})
	res, err = s.runHTTPTool(t.Context(), execRaw, nil, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "blocked") {
		t.Fatalf("expected redirect to metadata IP blocked, got %+v", res)
	}
}
