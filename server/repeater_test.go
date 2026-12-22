package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/traffic"
)

// repeaterTestSend sends payload to the repeater of s. A body that is not
// JSON gives an empty out; the caller checks the status code and the raw body.
func repeaterTestSend(t *testing.T, s *Server, payload any) (code int, out repeaterSendResponse, raw string) {
	t.Helper()
	r := newTestRequest(t, http.MethodPost, "/api/repeater/send", bytes.NewReader(mustMarshal(t, payload)))
	w := httptest.NewRecorder()
	s.sendRepeater(w, r)
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Logf("repeater response is not JSON: %v", err)
	}
	return w.Code, out, w.Body.String()
}

func TestRepeaterRejectsInvalidInput(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "")
	s := &Server{}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing url", `{"method":"GET"}`},
		{"empty method", `{"method":"  ","url":"https://example.test/"}`},
		{"bad scheme", `{"method":"GET","url":"file:///etc/passwd"}`},
		{"gopher", `{"method":"GET","url":"gopher://example.test/1"}`},
		{"unknown method", `{"method":"TRACE","url":"http://example.test/"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRequest(t, http.MethodPost, "/api/repeater/send", strings.NewReader(tc.body))
			w := httptest.NewRecorder()
			s.sendRepeater(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestRepeaterBlockedIPs(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1"} {
		if !repeaterIsBlockedDialIP(net.ParseIP(raw)) {
			t.Errorf("expected %s blocked", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "10.0.0.1", "192.168.1.20", "172.16.0.5"} {
		if repeaterIsBlockedDialIP(net.ParseIP(raw)) {
			t.Errorf("expected %s allowed", raw)
		}
	}

	t.Setenv(repeaterAllowLocalEnv, "")
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("loopback handler should not be reached")
	}))
	defer srv.Close()
	code, _, body := repeaterTestSend(t, &Server{}, map[string]any{"url": srv.URL, "use_recording_proxy": false})
	if code != http.StatusBadRequest || !strings.Contains(body, "refusing") {
		t.Fatalf("loopback status=%d body=%s", code, body)
	}
}

func TestRepeaterRejectsLegacyNumericHostsIncludingProxyPath(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "")
	for _, raw := range []string{
		"http://2130706433/", // decimal 127.0.0.1
		"http://0177.0.0.1/", // octal 127.0.0.1
		"http://127.1/",      // two-part inet_aton form
		"http://0x7f000001/", // hexadecimal 127.0.0.1
		"http://9999999999/", // looks numeric but is invalid
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := repeaterCheckURL(u); err == nil {
			t.Errorf("repeaterCheckURL(%q) allowed a legacy numeric host", raw)
		}
	}

	// The check must run before a configured proxy gets a chance to interpret
	// the legacy form of the address and connect to loopback remotely.
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("proxy received a blocked numeric target")
	}))
	defer proxy.Close()
	s := &Server{m: &Manager{globalProxy: proxy.URL}}
	code, _, body := repeaterTestSend(t, s, map[string]any{"url": "http://2130706433/"})
	if code != http.StatusBadRequest || !strings.Contains(body, "refusing") {
		t.Fatalf("proxied legacy host status=%d body=%s", code, body)
	}
}

func TestRepeaterBlockSensitiveDial(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "")
	for _, address := range []string{"127.0.0.1:80", "169.254.169.254:80"} {
		if err := repeaterBlockSensitiveDial("tcp", address, nil); err == nil {
			t.Errorf("repeaterBlockSensitiveDial(%q) allowed blocked address", address)
		}
	}
}

func TestRepeaterTransportBlocksSensitiveDial(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "")
	tr := (&Server{}).repeaterTransport(false, false)
	defer tr.CloseIdleConnections()
	if tr.DialContext == nil {
		t.Fatal("direct transport has no guarded DialContext")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "127.0.0.1:1")
	if conn != nil {
		checkCleanup(t, "close connection", conn.Close())
	}
	if err == nil || !strings.Contains(err.Error(), "refusing to access local/link-local address 127.0.0.1") {
		t.Fatalf("dial should fail at the sensitive-address guard, got %v", err)
	}
}

func TestRepeaterDirectHTTP2(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("request protocol=%s, want HTTP/2", r.Proto)
		}
		writeTestBody(t, w, "h2 response")
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{NextProtos: []string{"h2"}}
	srv.StartTLS()
	defer srv.Close()

	code, out, raw := repeaterTestSend(t, &Server{}, map[string]any{
		"url": srv.URL, "use_recording_proxy": false, "insecure_skip_verify": true,
	})
	if code != http.StatusOK || out.Error != "" || out.Status != http.StatusOK || out.Proto != "HTTP/2.0" || out.Body != "h2 response" {
		t.Fatalf("HTTP/2 response status=%d raw=%s", code, raw)
	}
}

func TestRepeaterTLSHandshakeUsesRequestTimeout(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	// Scale down the inherited timeout, so the test can use a slow handshake
	// and does not wait for the ten-second deadline of the default transport.
	base := http.DefaultTransport
	short := g3As[*http.Transport](t, base, "default transport").Clone()
	short.TLSHandshakeTimeout = 10 * time.Millisecond
	http.DefaultTransport = short
	defer func() { http.DefaultTransport = base }()
	defer short.CloseIdleConnections()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestBody(t, w, "handshake completed")
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		time.Sleep(100 * time.Millisecond)
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()

	code, out, raw := repeaterTestSend(t, &Server{}, map[string]any{
		"url": srv.URL, "use_recording_proxy": false, "insecure_skip_verify": true, "timeout_ms": 1000,
	})
	if code != http.StatusOK || out.Error != "" || out.Status != http.StatusOK || out.Body != "handshake completed" {
		t.Fatalf("handshake within request budget failed: status=%d raw=%s", code, raw)
	}
}

func TestRepeaterClosesIdleConnections(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	for _, mode := range []string{"direct", "http2", "global proxy", "recording proxy fallback"} {
		t.Run(mode, func(t *testing.T) {
			checkRepeaterClosesIdleConnection(t, mode)
		})
	}
}

// checkRepeaterClosesIdleConnection sends one repeater request in mode and
// checks that the connection closes after sendRepeater returns.
func checkRepeaterClosesIdleConnection(t *testing.T, mode string) {
	t.Helper()
	closed := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestBody(t, w, "response")
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	if mode == "http2" {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
	}
	defer srv.Close()

	s := &Server{}
	payload := map[string]any{"url": srv.URL, "use_recording_proxy": false, "insecure_skip_verify": true}
	if mode == "global proxy" || mode == "recording proxy fallback" {
		s.m = &Manager{globalProxy: srv.URL}
		s.m.loadFileScope()
		payload["url"] = "http://target.example/"
		if mode == "recording proxy fallback" {
			delete(payload, "use_recording_proxy")
		}
	}
	code, out, raw := repeaterTestSend(t, s, payload)
	if code != http.StatusOK || out.Error != "" || out.Status != http.StatusOK || out.Body != "response" {
		t.Fatalf("status=%d raw=%s", code, raw)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("connection still open after sendRepeater returned")
	}
}

func TestRepeaterRoundTripHeadersAndBody(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	var got http.Request
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = *r
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		gotBody = string(b)
		w.Header().Set("X-Echo", "ok")
		w.WriteHeader(http.StatusCreated)
		writeTestBody(t, w, "hello")
	}))
	defer srv.Close()

	code, out, body := repeaterTestSend(t, &Server{}, map[string]any{
		"method": "POST", "url": srv.URL, "headers": map[string]string{
			"X-Test": "yes", "Host": "custom.example", "Connection": "keep-alive",
			"Keep-Alive": "timeout=5", "Transfer-Encoding": "chunked", "Content-Length": "99",
		}, "body": "payload", "use_recording_proxy": false,
	})
	if code != http.StatusOK || out.Error != "" {
		t.Fatalf("status=%d out=%+v raw=%s", code, out, body)
	}
	if out.Status != http.StatusCreated || out.Body != "hello" || out.BodyBytes != 5 {
		t.Fatalf("response=%+v", out)
	}
	if out.Headers["X-Echo"][0] != "ok" || got.Method != http.MethodPost || gotBody != "payload" || got.Host != "custom.example" {
		t.Fatalf("request method=%s host=%s body=%q headers=%v", got.Method, got.Host, gotBody, got.Header)
	}
	for _, name := range []string{"Connection", "Keep-Alive", "Transfer-Encoding"} {
		if got.Header.Get(name) != "" {
			t.Errorf("hop-by-hop header %s was forwarded: %q", name, got.Header.Get(name))
		}
	}
	if got.Header.Get("Content-Length") != "7" {
		t.Errorf("content length should match body, got %q", got.Header.Get("Content-Length"))
	}
}

func TestRepeaterTruncatesAndHonoursHEAD(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	large := strings.Repeat("x", repeaterMaxBody+1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			writeTestBody(t, w, "should-not-be-read")
			return
		}
		writeTestBody(t, w, large)
	}))
	defer srv.Close()
	_, out, _ := repeaterTestSend(t, &Server{}, map[string]any{"url": srv.URL, "use_recording_proxy": false})
	if !out.BodyTruncated || out.BodyBytes != repeaterMaxBody || len(out.Body) != repeaterMaxBody {
		t.Fatalf("truncation=%+v", out)
	}
	_, head, _ := repeaterTestSend(t, &Server{}, map[string]any{"method": "HEAD", "url": srv.URL, "use_recording_proxy": false})
	if head.Body != "" || head.BodyBytes != 0 {
		t.Fatalf("HEAD body=%q bytes=%d", head.Body, head.BodyBytes)
	}
}

func TestRepeaterBodyTextReplacesBinaryControls(t *testing.T) {
	if got := repeaterBodyText([]byte{'a', 0, 0xff, 'b'}); got != "a��b" {
		t.Fatalf("body text=%q", got)
	}
}

func TestRepeaterRejectsCrossHostRedirect(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeTestBody(t, w, "target") }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()
	_, out, _ := repeaterTestSend(t, &Server{}, map[string]any{"url": redirect.URL, "use_recording_proxy": false})
	if out.Status != 0 || !strings.Contains(out.Error, "cross-host") {
		t.Fatalf("redirect response=%+v", out)
	}
}

func TestRepeaterProxyTransportConstruction(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, scheme := range []string{"http", "https", "socks5", "socks5h"} {
		checkRepeaterProxyScheme(t, s, scheme)
	}

	// With capture disabled, the recording-proxy option must preserve the
	// configured global proxy URL. It must not use the URL as a host:port.
	s.m.globalProxy = "socks5://user:pass@127.0.0.1:1080"
	tr := s.httpProxyTransport(httpExec{UseRecordingProxy: true})
	if tr == nil || tr.Proxy == nil {
		t.Fatal("global SOCKS5 proxy was not configured")
	}
	proxyURL, err := tr.Proxy(newTestRequest(t, http.MethodGet, "https://target.example/", http.NoBody))
	if err != nil || proxyURL == nil || proxyURL.Scheme != "socks5" {
		t.Fatalf("global proxy URL = %#v, err=%v", proxyURL, err)
	}

	checkRepeaterRecordingProxyTransport(t, s)
}

// checkRepeaterProxyScheme checks the proxy transport of s for a proxy URL
// with scheme and with credentials.
func checkRepeaterProxyScheme(t *testing.T, s *Server, scheme string) {
	t.Helper()
	tr := s.httpProxyTransport(httpExec{Proxy: scheme + "://user:pass@127.0.0.1:1080"})
	if tr == nil || tr.Proxy == nil {
		t.Fatalf("%s proxy transport not configured: %#v", scheme, tr)
	}
	proxyURL, err := tr.Proxy(newTestRequest(t, http.MethodGet, "https://target.example/", http.NoBody))
	if err != nil || proxyURL == nil || proxyURL.Scheme != scheme || proxyURL.Host != "127.0.0.1:1080" {
		t.Fatalf("%s proxy URL = %#v, err=%v", scheme, proxyURL, err)
	}
	if user := proxyURL.User; user == nil || user.Username() != "user" {
		t.Fatalf("%s proxy credentials missing: %v", scheme, proxyURL.User)
	}
	password, ok := proxyURL.User.Password()
	if !ok || password != "pass" {
		t.Fatalf("%s proxy password missing: %q (ok=%v)", scheme, password, ok)
	}
}

// checkRepeaterRecordingProxyTransport turns on capture for s and checks the
// proxy URL and the CA of the recording proxy transport.
func checkRepeaterRecordingProxyTransport(t *testing.T, s *Server) {
	t.Helper()
	// Capture mode supplies a complete HTTP URL from Traffic.ProxyAddr. The
	// helper must keep that scheme and host. It must not add http:// a
	// second time.
	captured, err := traffic.Open(t.TempDir(), "127.0.0.1:18788")
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	defer func() { checkCleanup(t, "close traffic", captured.Close()) }()
	s.m.traffic = captured
	s.m.trafficOn = true
	tr := s.httpProxyTransport(httpExec{UseRecordingProxy: true})
	if tr == nil || tr.Proxy == nil {
		t.Fatal("recording proxy was not configured")
	}
	proxyURL, err := tr.Proxy(newTestRequest(t, http.MethodGet, "https://target.example/", http.NoBody))
	if err != nil || proxyURL == nil || proxyURL.Scheme != "http" || proxyURL.Host != "127.0.0.1:18788" {
		t.Fatalf("recording proxy URL = %#v, err=%v", proxyURL, err)
	}
	caFile := s.m.ProxyCACert()
	if caFile == "" {
		t.Fatal("recording proxy CA path is empty")
	}
	caPEM, err := os.ReadFile(caFile) //nolint:gosec // traffic.Open wrote this CA file under t.TempDir().
	if err != nil {
		t.Fatalf("read recording proxy CA: %v", err)
	}
	wantRoots := x509.NewCertPool()
	if !wantRoots.AppendCertsFromPEM(caPEM) {
		t.Fatal("recording proxy CA is not valid PEM")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil || !tr.TLSClientConfig.RootCAs.Equal(wantRoots) {
		t.Fatal("recording proxy CA was not loaded into transport RootCAs")
	}
	if s.repeaterTransport(true, false).ForceAttemptHTTP2 {
		t.Fatal("recording proxy transport must not force HTTP/2")
	}
}

func TestRepeaterRedactProxyCredentials(t *testing.T) {
	for _, scheme := range []string{"http", "https", "socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			proxyErr := &url.Error{
				Op: "proxyconnect", URL: scheme + "://proxy-user:proxy-secret@127.0.0.1:1080",
				Err: errors.New("connection refused"),
			}
			for _, err := range []error{proxyErr, fmt.Errorf("send request: %w", proxyErr)} {
				got := repeaterRedactError(err)
				if strings.Contains(got, "proxy-secret") || strings.Contains(got, "proxy-user") {
					t.Fatalf("proxy credentials leaked: %q", got)
				}
				if got != "proxyconnect 127.0.0.1:1080: connection refused" {
					t.Fatalf("unexpected redacted error: %q", got)
				}
			}
		})
	}
}

func TestRepeaterHonorsExplicitHTTPVersion(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeTestBody(t, w, r.Proto)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	for _, version := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(version, func(t *testing.T) {
			code, out, raw := repeaterTestSend(t, &Server{}, map[string]any{
				"method": "GET", "url": srv.URL, "http_version": version,
				"insecure_skip_verify": true, "use_recording_proxy": false,
			})
			if code != http.StatusOK || out.Error != "" || out.Body != version {
				t.Fatalf("version %s: status=%d response=%s", version, code, raw)
			}
		})
	}
	code, _, _ := repeaterTestSend(t, &Server{}, map[string]any{"method": "GET", "url": srv.URL, "http_version": "HTTP/1.0"})
	if code != http.StatusBadRequest {
		t.Fatalf("unsupported version status=%d", code)
	}
}

func TestRepeaterExplicitHTTP2Clelanternt(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeTestBody(t, w, r.Proto) }))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	defer srv.Close()
	code, out, raw := repeaterTestSend(t, &Server{}, map[string]any{"method": "GET", "url": srv.URL, "http_version": "HTTP/2.0", "use_recording_proxy": false})
	if code != http.StatusOK || out.Error != "" || out.Body != "HTTP/2.0" {
		t.Fatalf("status=%d response=%s", code, raw)
	}
}

// startRawWireCaptureServer starts a TCP server that sends the request line
// of each HTTP request to lines and answers "ok".
func startRawWireCaptureServer(t *testing.T) (addr string, lines <-chan string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "close listener", ln.Close()) })
	out := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveRawWireCapture(conn, out)
		}
	}()
	return ln.Addr().String(), out
}

// serveRawWireCapture reads one request from c, sends its request line to
// lines and answers "ok". It can run after the test ends, so it writes its
// errors to the standard log and not to the test log.
func serveRawWireCapture(c net.Conn, lines chan<- string) {
	defer func() {
		if err := c.Close(); err != nil {
			log.Printf("raw wire capture: close: %v", err)
		}
	}()
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	for {
		h, err := r.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
	}
	lines <- strings.TrimRight(line, "\r\n")
	if _, err := c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")); err != nil {
		log.Printf("raw wire capture: write: %v", err)
	}
}

func TestRepeaterPreservesRawRequestTarget(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	addr, wireLines := startRawWireCaptureServer(t)

	cases := []string{
		"/item?id=1'",
		"/item?id=1'\"><`{}|\\",
		"/a/../b/./c?id=1'",
		"/a/%2e%2e/b?x='",
		"//a//b?c=1'",
		"/a\\b?id=1'",
		"/a\"b?id=1'",
		"/a%zz/b?id=1'",
	}
	for _, target := range cases {
		t.Run("h1-direct/"+target, func(t *testing.T) {
			rawURL := "http://" + addr + target
			out := checkRepeaterRawTarget(t, &Server{}, rawURL, wireLines, "GET "+target+" HTTP/1.1", "wire")
			if out.URL != rawURL {
				t.Fatalf("response url=%q want %q", out.URL, rawURL)
			}
		})
	}

	// Plain HTTP through an HTTP proxy must keep proxy-form absolute URI for both normal and opaque raw paths.
	proxyAddr, proxyLines := startRawWireCaptureServer(t)
	proxiedServer := &Server{m: &Manager{globalProxy: "http://" + proxyAddr}}
	proxiedServer.m.loadFileScope()
	for _, target := range []string{"/item?id=1'", "/a\\b?id=1'"} {
		t.Run("h1-proxy/"+target, func(t *testing.T) {
			rawURL := "http://target.example" + target
			checkRepeaterRawTarget(t, proxiedServer, rawURL, proxyLines, "GET "+rawURL+" HTTP/1.1", "proxy")
		})
	}

	// HTTP/2 must also preserve raw query and path targets verbatim.
	h2srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeTestBody(t, w, r.RequestURI)
	}))
	h2srv.EnableHTTP2 = true
	h2srv.TLS = &tls.Config{NextProtos: []string{"h2"}}
	h2srv.StartTLS()
	defer h2srv.Close()
	for _, target := range []string{"/item?id=1'", "/a/../b?x='", "/a\\b?id=1'"} {
		t.Run("h2-direct/"+target, func(t *testing.T) {
			rawURL := h2srv.URL + target
			code, out, body := repeaterTestSend(t, &Server{}, map[string]any{
				"method": "GET", "url": rawURL, "http_version": "HTTP/2.0",
				"insecure_skip_verify": true, "use_recording_proxy": false,
			})
			if code != http.StatusOK || out.Error != "" || out.Body != target {
				t.Fatalf("h2 status=%d body=%q raw=%s", code, out.Body, body)
			}
		})
	}
}

// checkRepeaterRawTarget sends a GET of rawURL through s and checks that the
// next line on lines is want. kind names the line in the failure messages.
func checkRepeaterRawTarget(t *testing.T, s *Server, rawURL string, lines <-chan string, want, kind string) repeaterSendResponse {
	t.Helper()
	code, out, body := repeaterTestSend(t, s, map[string]any{
		"method": "GET", "url": rawURL, "use_recording_proxy": false,
	})
	if code != http.StatusOK || out.Error != "" || out.Status != http.StatusOK {
		t.Fatalf("status=%d out=%+v body=%s", code, out, body)
	}
	select {
	case got := <-lines:
		if got != want {
			t.Fatalf("%s request line=%q want %q", kind, got, want)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s request line", kind)
	}
	return out
}

func TestRepeaterRawURLValidationAndSSRFGuard(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "")
	s := &Server{}
	for _, bad := range []string{
		"http://example.test\\evil/path",
		"http://example.test/a\nb",
		"http://example.test:abc/path",
	} {
		code, _, body := repeaterTestSend(t, s, map[string]any{"url": bad, "use_recording_proxy": false})
		if code != http.StatusBadRequest {
			t.Fatalf("url=%q status=%d want 400 body=%s", bad, code, body)
		}
	}
	code, _, body := repeaterTestSend(t, s, map[string]any{
		"url": "http://127.0.0.1/a\\b?id=1'", "use_recording_proxy": false,
	})
	if code != http.StatusBadRequest || !strings.Contains(body, "refusing") {
		t.Fatalf("opaque loopback status=%d body=%s", code, body)
	}
}
