package webfetch

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func callFetch(t *testing.T, tool actool.CoreTool, target string, extract bool) actool.Result {
	t.Helper()
	input, err := json.Marshal(map[string]any{"url": target, "extract": extract})
	if err != nil {
		t.Fatal(err)
	}
	result, err := tool.Call(t.Context(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func makeTestTarget(t *testing.T, targetCalls *atomic.Int32, checkUA func(*http.Request)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
		checkUA(r)
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/page", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if _, err := fmt.Fprint(w, `<h1>Page</h1><!--keep--><script src="/app.js"></script><form action="/submit"><input name="csrf" type="hidden" value="token"></form>`); err != nil {
			t.Errorf("write target body: %v", err)
		}
	}))
}

func makeTestProxy(t *testing.T, route string, target *httptest.Server, proxyCalls *atomic.Int32, checkUA func(*http.Request)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		checkUA(r)
		if route == "fallback" {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer does not support hijack")
				return
			}
			conn, _, err := hijacker.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			if cerr := conn.Close(); cerr != nil {
				t.Errorf("close hijacked conn: %v", cerr)
			}
			return
		}
		forwardTestProxy(t, w, r, target.URL, target.Client())
	}))
}

func forwardTestProxy(t *testing.T, w http.ResponseWriter, r *http.Request, targetBase string, client *http.Client) {
	t.Helper()
	dest := targetBase + "/page"
	if r.URL.Path == "/start" {
		dest = targetBase + "/start"
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, dest, http.NoBody)
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if ua, present := r.Header["User-Agent"]; present {
		req.Header["User-Agent"] = ua
	} else {
		req.Header.Set("User-Agent", "")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			t.Errorf("close proxy resp: %v", cerr)
		}
	}()
	for key, values := range resp.Header {
		w.Header()[key] = values
	}
	w.WriteHeader(resp.StatusCode)
	if _, cerr := io.Copy(w, resp.Body); cerr != nil {
		t.Errorf("copy proxy body: %v", cerr)
	}
}

func TestIdentityAcrossRoutes(t *testing.T) {
	for _, ua := range []string{"", "Captured-UA/1.0"} {
		for _, route := range []string{"direct", "proxy", "fallback"} {
			t.Run(route+"/"+ua, func(t *testing.T) {
				runIdentityRouteCase(t, route, ua)
			})
		}
	}
}

func runIdentityRouteCase(t *testing.T, route, ua string) {
	t.Helper()
	t.Setenv("LANTERN_HTTP_USER_AGENT", ua)
	var targetCalls, proxyCalls atomic.Int32
	var mu sync.Mutex
	var selected string
	checkUA := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got := r.UserAgent()
		if ua == "" && !strings.HasPrefix(got, "Lantern/") {
			t.Errorf("Lantern identity missing: %q", got)
		} else if ua != "" && got != ua {
			t.Errorf("User-Agent = %q, want %q", got, ua)
		}
		if selected != "" && selected != got {
			t.Errorf("redirect/retry UA changed from %q to %q", selected, got)
		}
		selected = got
	}
	target := makeTestTarget(t, &targetCalls, checkUA)
	defer target.Close()
	proxy := makeTestProxy(t, route, target, &proxyCalls, checkUA)
	defer proxy.Close()
	cfg := actool.WebFetchConfig{}
	if route != "direct" {
		cfg.Proxy = proxy.URL
	}
	result := callFetch(t, New(cfg), target.URL+"/start", true)
	for _, want := range []string{"[200 OK]", "# Page", "=== RECON ===", "keep", "/app.js", "csrf(hidden=token)"} {
		if result.IsError || !strings.Contains(result.Flatten(), want) {
			t.Fatalf("missing %q in result: %+v", want, result)
		}
	}
	if targetCalls.Load() != 2 {
		t.Errorf("target calls = %d, want 2", targetCalls.Load())
	}
	if route != "direct" && proxyCalls.Load() == 0 {
		t.Error("configured proxy was bypassed")
	}
}

func TestTLSAndStaticAssetGuard(t *testing.T) {
	t.Setenv("LANTERN_HTTP_USER_AGENT", "Captured-UA/1.0")
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.UserAgent() != "Captured-UA/1.0" {
			t.Errorf("User-Agent = %q", r.UserAgent())
		}
		if _, err := fmt.Fprint(w, "verified"); err != nil {
			t.Errorf("write body: %v", err)
		}
	}))
	defer server.Close()
	certPath := filepath.Join(t.TempDir(), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(certPath, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	tool := New(actool.WebFetchConfig{CACert: certPath})
	if result := callFetch(t, tool, server.URL, false); result.IsError || !strings.Contains(result.Flatten(), "verified") {
		t.Fatalf("CA trust lost: %+v", result)
	}
	if result := callFetch(t, tool, server.URL+"/app.js?v=1", false); !result.IsError {
		t.Fatalf("static asset guard lost: %+v", result)
	}
	if calls.Load() != 1 {
		t.Errorf("static asset triggered network request: calls = %d", calls.Load())
	}
}

func TestIdentitySelectedForEachCall(t *testing.T) {
	t.Setenv("LANTERN_HTTP_USER_AGENT", "Before-Tool-Creation")
	tool := New(actool.WebFetchConfig{})
	seen := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.UserAgent()
		if _, err := fmt.Fprint(w, "ok"); err != nil {
			t.Errorf("write body: %v", err)
		}
	}))
	defer server.Close()
	for _, want := range []string{"First-Call", "Second-Call"} {
		t.Setenv("LANTERN_HTTP_USER_AGENT", want)
		if result := callFetch(t, tool, server.URL, false); result.IsError {
			t.Fatal(result.Flatten())
		}
		if got := <-seen; got != want {
			t.Fatalf("identity cached across calls: got %q, want %q", got, want)
		}
	}
}

func TestSDKMetadataPreserved(t *testing.T) {
	base := actool.NewWebFetch(actool.WebFetchConfig{})
	local := New(actool.WebFetchConfig{})
	if local.Name() != base.Name() || local.Description() != base.Description() || !reflect.DeepEqual(local.InputSchema(), base.InputSchema()) {
		t.Fatal("SDK tool contract changed")
	}
}
