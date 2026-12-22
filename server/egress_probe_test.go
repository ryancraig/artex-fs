package server

// egress_probe_test.go: offline tests for the egress probe.
// Every server is started locally by httptest and nothing touches the real internet; otherwise CI would fail randomly on network jitter.

import (
	"context"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeIPServer starts a fake IP echo service. It uses documentation-only ranges to avoid confusion with real addresses.
func fakeIPServer(t testing.TB, ip string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		writeTestBody(t, w, `{"ip":"`+ip+`"}`)
	}))
}

func TestProbeOneUserAgent(t *testing.T) {
	for _, ua := range []string{"", "Captured-UA/1.0"} {
		t.Run(ua, func(t *testing.T) {
			t.Setenv("LANTERN_HTTP_USER_AGENT", ua)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.UserAgent(); ua == "" && !strings.HasPrefix(got, "Lantern/") {
					t.Errorf("Lantern identity missing: %q", got)
				} else if ua != "" && got != ua {
					t.Errorf("User-Agent = %q, want %q", got, ua)
				}
				writeTestBody(t, w, `{"ip":"203.0.113.7"}`)
			}))
			defer server.Close()
			ip, err := probeOne(context.Background(), server.Client(), server.URL)
			if err != nil || ip != "203.0.113.7" {
				t.Fatalf("ip = %q, err = %v", ip, err)
			}
		})
	}
}

// TestProbeEgress covers the input/response shapes of probeEgress: success, invalid scheme, dead proxy, bad response, fallback.
// Each case brings its own server and assertions; on failure the t.Run name says which one it was.
func TestProbeEgress(t *testing.T) {
	okSrv := fakeIPServer(t, "203.0.113.7")
	defer okSrv.Close()
	htmlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestBody(t, w, "<html><body>access denied</body></html>")
	}))
	defer htmlSrv.Close()
	deniedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer deniedSrv.Close()
	fallbackSrv := fakeIPServer(t, "203.0.113.42")
	defer fallbackSrv.Close()
	proxy := httptest.NewServer(g2EgressProxyHandler(t, map[string]string{
		strings.TrimPrefix(okSrv.URL, "http://"):       `{"ip":"203.0.113.7"}`,
		strings.TrimPrefix(htmlSrv.URL, "http://"):     "<html><body>access denied</body></html>",
		strings.TrimPrefix(deniedSrv.URL, "http://"):   "",
		strings.TrimPrefix(fallbackSrv.URL, "http://"): `{"ip":"203.0.113.42"}`,
	}))
	defer proxy.Close()

	cases := []struct {
		name    string
		proxy   string
		probes  []string
		timeout time.Duration
		check   func(t *testing.T, res egressProbeResult)
	}{
		{
			name: "gets the IP through the proxy", proxy: proxy.URL, probes: []string{okSrv.URL}, timeout: 5 * time.Second,
			check: g2CheckProbeThroughProxy,
		},
		{
			// The latency assertion confirms it never actually touched the network.
			name: "invalid scheme is rejected locally", proxy: "ftp://127.0.0.1:21", probes: nil, timeout: time.Second,
			check: g2CheckProbeInvalidScheme,
		},
		{
			// The core regression for this feature: a well-formed address with a closed port must be detected.
			name: "dead proxy returns a reason", proxy: "socks5://127.0.0.1:1",
			probes: []string{"http://example.invalid"}, timeout: 2 * time.Second,
			check: g2CheckProbeDeadProxy,
		},
		{
			name: "HTML is not taken for an IP", proxy: proxy.URL, probes: []string{htmlSrv.URL}, timeout: 5 * time.Second,
			check: g2CheckProbeHTMLIsNotIP,
		},
		{
			name: "falls back to the next address when the first fails", proxy: proxy.URL,
			probes: []string{deniedSrv.URL, fallbackSrv.URL}, timeout: 5 * time.Second,
			check: g2CheckProbeFallback,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.check(t, probeEgress(context.Background(), c.proxy, "", c.probes, c.timeout))
		})
	}
}

// TestProbeEgressThroughProxy verifies that the request **really went through the proxy**, and also that via / via_label are filled in.
//
// The assertion is "the proxy received the request", not "the result is right": if Transport.Proxy
// were left unset, the probe would still succeed (getting the IP directly) and only look proxied.
// The fake proxy here does not forward; it answers with an IP. For plain HTTP through a proxy, Go sends it the absolute URI.
func TestProbeEgressThroughProxy(t *testing.T) {
	var proxied int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&proxied, 1)
		writeTestBody(t, w, `{"ip":"198.51.100.9"}`)
	}))
	defer proxy.Close()

	res := probeEgress(context.Background(), proxy.URL, "", []string{"http://example.invalid/ip"}, 5*time.Second)
	if !res.OK {
		t.Fatalf("probing through the proxy should succeed: %s / %+v", res.Error, res.Probes)
	}
	if atomic.LoadInt32(&proxied) == 0 {
		t.Fatal("the proxy received no request, so the Transport did not use it")
	}
	if res.ExitIP != "198.51.100.9" {
		t.Fatalf("exit IP = %q, want 198.51.100.9 as returned by the proxy", res.ExitIP)
	}
	if res.Via != "http" || res.ViaLabel != "HTTP proxy" {
		t.Fatalf("wrong via/via_label: %q / %q", res.Via, res.ViaLabel)
	}
}

// TestProbeEgressTrustsCustomCA simulates the key "through MITM" path:
// without the CA it must fail (proving the trust step is required); with it, it succeeds.
func TestProbeEgressTrustsCustomCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestBody(t, w, `{"ip":"192.0.2.5"}`)
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if res := probeEgress(context.Background(), "", "", []string{srv.URL}, 5*time.Second); res.OK {
		t.Fatal("must not succeed without trusting the self-signed CA")
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		upstream, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", r.Host) //nolint:gosec // G704: this test proxy dials the CONNECT target by design
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		client, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			g2Close(t, "upstream conn", upstream)
			return
		}
		g2WriteAndFlush(t, rw.Writer, "HTTP/1.1 200 Connection Established\r\n\r\n")
		// The relay can run after the end of the test, so it logs errors with
		// logProxyErr and not with t.
		go func() {
			_, copyErr := io.Copy(upstream, client)
			logProxyErr("test relay to upstream", copyErr)
			logProxyErr("test close upstream", upstream.Close())
		}()
		_, copyErr := io.Copy(client, upstream)
		logProxyErr("test relay to client", copyErr)
		logProxyErr("test close client", client.Close())
	}))
	defer proxy.Close()
	res := probeEgress(context.Background(), proxy.URL, caPath, []string{srv.URL}, 5*time.Second)
	if !res.OK || res.ExitIP != "192.0.2.5" {
		t.Fatalf("should get the IP once the CA is trusted, got %+v / %+v", res.Error, res.Probes)
	}
}

// TestJudgeEgress verifies how "overall pass" is decided: with a proxy configured ② decides; ① only counts when ② is skipped.
func TestJudgeEgress(t *testing.T) {
	ok := egressProbeResult{OK: true, ExitIP: "1.2.3.4"}
	bad := egressProbeResult{OK: false, Error: "x"}

	cases := []struct {
		name string
		rep  egressReport
		want bool
	}{
		{"no proxy configured: only ① direct", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: ok}, {Key: "global", Skipped: true},
		}}, true},
		{"proxy configured and working", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: ok}, {Key: "global", Result: ok},
		}}, true},
		// The key rule: direct works but the proxy does not, so the overall result must fail; otherwise it would show green.
		{"direct works but proxy fails", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: ok}, {Key: "global", Result: bad},
		}}, false},
		{"proxy works, direct fails", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: bad}, {Key: "global", Result: ok},
		}}, true},
		{"both rows fail", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: bad}, {Key: "global", Result: bad},
		}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := judgeEgress(c.rep); got != c.want {
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
}

// TestEgressWarnings covers when each of the five warnings fires and when it must not.
// Each case declares a substring that must appear and one that must not, pinning both sides.
func TestEgressWarnings(t *testing.T) {
	okChecks := []egressCheck{
		{Key: "direct", Result: egressProbeResult{OK: true, ExitIP: "9.9.9.9"}},
		{Key: "global", Result: egressProbeResult{OK: true, ExitIP: "8.8.8.8"}},
	}
	sameIP := []egressCheck{
		{Key: "direct", Result: egressProbeResult{OK: true, ExitIP: "9.9.9.9"}},
		{Key: "global", Result: egressProbeResult{OK: true, ExitIP: "9.9.9.9"}},
	}
	proxyDown := []egressCheck{
		{Key: "direct", Result: egressProbeResult{OK: true, ExitIP: "9.9.9.9"}},
		{Key: "global", Result: egressProbeResult{OK: false, Error: "connection refused"}},
	}

	cases := []struct {
		name    string
		rep     egressReport
		pending bool
		saved   string
		want    string // substring that must appear (empty = not checked)
		wantNot string // substring that must not appear
	}{
		{"W2 capture off + socks5", egressReport{Capture: false, Configured: "socks5://1.2.3.4:1080", Checks: okChecks},
			false, "socks5://1.2.3.4:1080", "python urllib", ""},
		{"W2 no false positive: saved proxy is http", egressReport{Capture: false, Configured: "socks5://1.2.3.4:1080", Checks: okChecks},
			true, "http://1.2.3.4:8080", "", "python urllib"},
		{"W2 no false negative: saved proxy is socks5", egressReport{Capture: false, Configured: "http://1.2.3.4:8080", Checks: okChecks},
			true, "socks5://1.2.3.4:1080", "python urllib", ""},
		{"W2 silent when ② failed", egressReport{Capture: false, Configured: "socks5://1.2.3.4:1080", Checks: proxyDown},
			false, "socks5://1.2.3.4:1080", "", "python urllib"},
		{"W3 both rows share an IP", egressReport{Configured: "http://1.2.3.4:8080", Checks: sameIP},
			false, "", "same outbound IP", ""},
		{"W3 no false positive: IPs differ", egressReport{Configured: "http://1.2.3.4:8080", Checks: okChecks},
			false, "", "", "same outbound IP"},
		{"W4 capture on + no proxy", egressReport{Capture: true, Configured: ""},
			false, "", "direct", ""},
		{"W4 no false positive: a proxy is still saved", egressReport{Capture: true, Configured: ""},
			true, "http://1.2.3.4:8080", "", "no global proxy is configured"},
		{"W1 form value not saved", egressReport{Capture: false, Configured: "socks5://1.2.3.4:1080"},
			true, "", "not saved", ""},
		{"W5 loopback 127.0.0.1", egressReport{Configured: "http://127.0.0.1:7897"},
			false, "", "loopback address", ""},
		{"W5 loopback localhost", egressReport{Configured: "socks5://localhost:1080"},
			false, "", "loopback address", ""},
		{"W5 no false positive: LAN address", egressReport{Configured: "http://192.168.1.5:8080"},
			false, "", "", "loopback address"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := egressWarnings(c.rep, c.pending, c.saved)
			if c.want != "" && !hasSubstr(w, c.want) {
				t.Fatalf("should contain %q, got %v", c.want, w)
			}
			if c.wantNot != "" && hasSubstr(w, c.wantNot) {
				t.Fatalf("should not contain %q, got %v", c.wantNot, w)
			}
		})
	}
}

// TestSchemeLabel makes sure the UI never shows an unreadable fragment such as "via http".
func TestSchemeLabel(t *testing.T) {
	cases := map[string]string{
		"http":    "HTTP proxy",
		"HTTPS":   "HTTPS proxy", // case-insensitive
		"socks5":  "SOCKS5 proxy",
		"socks5h": "SOCKS5 proxy",
		"socks4":  "SOCKS4 proxy", // fallback for unknown schemes: at least readable
	}
	for in, want := range cases {
		if got := schemeLabel(in); got != want {
			t.Errorf("schemeLabel(%q)=%q, want %q", in, got, want)
		}
	}
}

// TestEgressTarget pins the core decision: where the ② row is actually sent.
// The third case (capture on + unsaved) is the easiest to get wrong: naively going through MITM would test the old proxy.
func TestEgressTarget(t *testing.T) {
	const (
		cfg  = "http://10.0.0.9:8080"
		mitm = "http://127.0.0.1:8788"
		ca   = "/app/data/traffic/_ca/mitmproxy-ca-cert.pem"
	)

	cases := []struct {
		name      string
		cfg       string
		capture   bool
		pending   bool
		agentPrxy string
		wantAddr  string
		wantCA    string
		wantViaM  bool
	}{
		{"capture off: form value directly", cfg, false, false, mitm, cfg, "", false},
		{"capture off + unsaved: still the form value directly", cfg, false, true, mitm, cfg, "", false},
		{"capture on + saved: through MITM with the CA", cfg, true, false, mitm, mitm, ca, true},
		{"capture on + unsaved: skips MITM", cfg, true, true, mitm, cfg, "", false},
		{"empty proxy: no request sent", "", true, false, mitm, "", "", false},
		// Edge case: with capture on but no MITM address available, fall back to the form value; never return an empty address.
		{"capture on but no MITM address", cfg, true, false, "", cfg, "", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr, gotCA, viaM := egressTarget(c.cfg, c.capture, c.pending, c.agentPrxy, ca)
			if addr != c.wantAddr || gotCA != c.wantCA || viaM != c.wantViaM {
				t.Fatalf("got (addr=%q ca=%q viaMITM=%v), want (%q %q %v)",
					addr, gotCA, viaM, c.wantAddr, c.wantCA, c.wantViaM)
			}
		})
	}
}

// TestBuildProbeTransport covers three Transport invariants:
// direct does not read the environment, a missing CA file is an error, and so is invalid CA content.
func TestBuildProbeTransport(t *testing.T) {
	// This cannot be tested by sending a request after t.Setenv: ProxyFromEnvironment initializes once per process,
	// so after an earlier case has run the variable no longer applies and the test would pass falsely. Assert Proxy is nil directly instead.
	t.Run("direct does not read HTTP_PROXY", func(t *testing.T) {
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
		tr, err := buildProbeTransport(nil, "")
		if err != nil {
			t.Fatalf("an empty CA must not be an error: %v", err)
		}
		if tr.Proxy != nil {
			t.Fatal("a direct Transport must not set Proxy, or it would pick up HTTP_PROXY")
		}
	})

	t.Run("CA file does not exist", func(t *testing.T) {
		if _, err := buildProbeTransport(nil, "/nonexistent/ca.pem"); err == nil {
			t.Fatal("should return an error instead of silently degrading to a Transport that fails with x509")
		}
	})

	t.Run("CA content is not PEM", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.pem")
		if err := os.WriteFile(bad, []byte("not a pem"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := buildProbeTransport(nil, bad); err == nil {
			t.Fatal("should return an error")
		}
	})
}

// hasSubstr reports whether any warning in the list contains the given substring.
func hasSubstr(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// TestValidateProbeURL pins what probe_url lets through: private addresses are allowed, local and link-local ones are refused.
func TestValidateProbeURL(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1") // probe_url must not be affected by the repeater's escape hatch

	ok := []string{
		"http://192.168.132.130:19000/", // the main use of a custom probe service
		"https://api.ipify.org?format=json",
		"http://10.0.0.5:8080/",
		"https://172.16.10.20/",
		"http://example.com/",
	}
	for _, raw := range ok {
		if _, err := validateProbeURL(raw); err != nil {
			t.Fatalf("%s should be allowed, got %v", raw, err)
		}
	}

	bad := map[string]string{
		"ftp://example.com/":             "only supports http / https",
		"file:///etc/passwd":             "only supports http / https",
		"/relative/path":                 "only supports http / https",
		"http:///nohost":                 "missing a host name",
		"http://127.0.0.1:8080/":         "refusing to access local",
		"http://localhost:8080/":         "refusing to access local",
		"http://169.254.169.254/latest/": "refusing to access local",
		"http://[::1]:8080/":             "refusing to access local",
	}
	for raw, want := range bad {
		_, err := validateProbeURL(raw)
		if err == nil {
			t.Fatalf("%s should be refused", raw)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the error for %s should contain %q, got %v", raw, want, err)
		}
	}
}

// TestProbeCheckRedirect confirms redirects are validated hop by hop: cross-host, local targets and too many hops are all cut off.
func TestProbeCheckRedirect(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "")

	via := []*http.Request{newTestRequest(t, http.MethodGet, "https://api.ipify.org", http.NoBody)}
	if err := probeCheckRedirect(newTestRequest(t, http.MethodGet, "https://api.ipify.org/ip", http.NoBody), via); err != nil {
		t.Fatalf("a same-host redirect should be allowed, got %v", err)
	}
	if err := probeCheckRedirect(newTestRequest(t, http.MethodGet, "https://ifconfig.me/ip", http.NoBody), via); err == nil {
		t.Fatal("a redirect across public hosts must be refused")
	}
	if err := probeCheckRedirect(newTestRequest(t, http.MethodGet, "http://127.0.0.1:8787/api/settings", http.NoBody), via); err == nil {
		t.Fatal("a redirect to the local machine must be refused")
	}
	if err := probeCheckRedirect(newTestRequest(t, http.MethodGet, "https://api.ipify.org", http.NoBody),
		[]*http.Request{via[0], via[0], via[0]}); err == nil {
		t.Fatal("more than 3 hops must be refused")
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestBody(t, w, `{"ip":"203.0.113.9"}`)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer redirector.Close()
	resp, err := g2Get(t, &http.Client{CheckRedirect: probeCheckRedirect}, redirector.URL)
	if err == nil {
		defer g2Close(t, "response body", resp.Body)
	}
	if err == nil || !strings.Contains(err.Error(), "refusing cross-host redirect") {
		t.Fatalf("an httptest cross-host 302 should fail, got %v", err)
	}
}

// TestProbeEgressBlocksLoopback confirms the dial stage really blocks local addresses (a backstop beyond URL validation,
// guarding against names that only resolve to 127.0.0.1 afterwards).
func TestProbeEgressBlocksLoopback(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	srv := fakeIPServer(t, "203.0.113.7")

	defer srv.Close()

	res := probeEgress(context.Background(), "", "", []string{srv.URL}, 2*time.Second)
	if res.OK {
		t.Fatalf("connecting to 127.0.0.1 should fail, got %+v", res)
	}
	if len(res.Probes) != 1 || !strings.Contains(res.Probes[0].Error, "refusing to access local") {
		t.Fatalf("the error should say a local address was refused, got %+v", res.Probes)
	}
	if strings.Contains(res.Probes[0].Error, repeaterAllowLocalEnv) {
		t.Fatalf("the probe error must not mention the repeater local escape hatch, got %+v", res.Probes[0])
	}
}

// TestMaskSecrets confirms credentials do not leak into the UI with the results.
func TestMaskSecrets(t *testing.T) {
	cases := map[string]string{ //nolint:gosec // G101: fake credentials that the mask must hide
		"http://user:pass@192.168.1.5:8080": "http://***@192.168.1.5:8080",
		"http://192.168.1.5:8080":           "http://192.168.1.5:8080",
		`socks5://u:p@h:1080: dial tcp`:     "socks5://***@h:1080: dial tcp",
	}
	for in, want := range cases {
		if got := maskSecrets(in); got != want {
			t.Fatalf("maskSecrets(%q) = %q, want %q", in, got, want)
		}
	}
}

// g2EgressProxyHandler returns a fake plain HTTP proxy. It answers each
// target host in bodies with its body. An empty body gives 403, and an
// unknown host gives 502.
func g2EgressProxyHandler(t *testing.T, bodies map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Host]
		switch {
		case !ok:
			http.Error(w, "unknown target", http.StatusBadGateway)
		case body == "":
			http.Error(w, "nope", http.StatusForbidden)
		default:
			writeTestBody(t, w, body)
		}
	}
}

// g2CheckProbeThroughProxy checks a probe that gets the IP through the proxy.
func g2CheckProbeThroughProxy(t *testing.T, res egressProbeResult) {
	t.Helper()
	if !res.OK || res.ExitIP != "203.0.113.7" || res.Via != "http" {
		t.Fatalf("got %+v, want success with via=http and IP=203.0.113.7", res)
	}
}

// g2CheckProbeInvalidScheme checks that an invalid proxy scheme fails locally and fast.
func g2CheckProbeInvalidScheme(t *testing.T, res egressProbeResult) {
	t.Helper()
	if res.OK || res.Error == "" {
		t.Fatalf("an invalid scheme should fail and return a reason, got %+v", res)
	}
	if res.LatencyMS > 500 {
		t.Fatalf("format validation should finish locally; %dms is too slow", res.LatencyMS)
	}
	// A nil slice serializes to JSON null and crashes the frontend, which treats it as an array.
	if res.Probes == nil {
		t.Fatal("probes must not be nil (it would serialize to null)")
	}
}

// g2CheckProbeDeadProxy checks that a dead proxy fails with a reason.
func g2CheckProbeDeadProxy(t *testing.T, res egressProbeResult) {
	t.Helper()
	if res.OK {
		t.Fatal("a dead proxy must not succeed")
	}
	if len(res.Probes) == 0 || res.Probes[0].Error == "" {
		t.Fatalf("should try at least once and return a reason, got %+v", res.Probes)
	}
}

// g2CheckProbeHTMLIsNotIP checks that an HTML page is not taken for an IP.
func g2CheckProbeHTMLIsNotIP(t *testing.T, res egressProbeResult) {
	t.Helper()
	if res.OK {
		t.Fatalf("an anti-bot/error page must not be taken for an IP, got exit_ip=%q", res.ExitIP)
	}
}

// g2CheckProbeFallback checks that the probe falls back to the second address.
func g2CheckProbeFallback(t *testing.T, res egressProbeResult) {
	t.Helper()
	if !res.OK || res.ExitIP != "203.0.113.42" {
		t.Fatalf("should fall back to the second address and succeed, got %+v", res)
	}
	if len(res.Probes) != 2 {
		t.Fatalf("should record two attempts, got %d", len(res.Probes))
	}
}
