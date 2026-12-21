package traffic

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type portChecker struct{ allowed int }

// CheckProxyTarget allows one port, so that two local servers can differ.
func (c portChecker) CheckProxyTarget(_ string, port int) string {
	if port == c.allowed {
		return ""
	}
	return "port is not in scope"
}

func countingServer(t *testing.T, secure bool) (server *httptest.Server, hits *atomic.Int64, port int) {
	t.Helper()
	hits = &atomic.Int64{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if _, err := io.WriteString(w, "reached"); err != nil {
			t.Errorf("write: %v", err)
		}
	})
	server = httptest.NewUnstartedServer(handler)
	if secure {
		server.StartTLS()
	} else {
		server.Start()
	}
	t.Cleanup(server.Close)
	address, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("listener is not TCP")
	}
	return server, hits, address.Port
}

func scopeProxyClient(t *testing.T, allowed int) *http.Client {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if cerr := listener.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	store, err := Open(t.TempDir(), address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close traffic store: %v", err)
		}
	})
	store.SetTargetChecker(portChecker{allowed: allowed})
	go func() {
		if err := store.Start(); err != nil {
			t.Logf("proxy stopped: %v", err)
		}
	}()
	for range 100 {
		conn, dialErr := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", address)
		if dialErr == nil {
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	proxy := &url.URL{Scheme: "http", Host: address}
	transport := &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return proxy, nil }, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // The test proxy signs with its own temporary CA.
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

func fetchBody(t *testing.T, client *http.Client, target string) (status int, body string, err error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	raw, err := io.ReadAll(resp.Body)
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	return resp.StatusCode, string(raw), err
}

func TestProxyRefusesTargetsOutsideScope(t *testing.T) {
	for _, secure := range []bool{false, true} {
		inScope, inHits, port := countingServer(t, secure)
		outScope, outHits, _ := countingServer(t, secure)
		client := scopeProxyClient(t, port)

		status, body, err := fetchBody(t, client, inScope.URL)
		if err != nil || status != http.StatusOK || body != "reached" || inHits.Load() != 1 {
			t.Fatalf("tls=%t in scope: status=%d body=%q hits=%d err=%v", secure, status, body, inHits.Load(), err)
		}
		status, body, err = fetchBody(t, client, outScope.URL)
		if outHits.Load() != 0 {
			t.Fatalf("tls=%t: the proxy sent a request outside the scope", secure)
		}
		if err == nil && status == http.StatusOK {
			t.Fatalf("tls=%t out of scope: status=%d body=%q", secure, status, body)
		}
		if !secure && (status != http.StatusForbidden || !strings.Contains(body, "scope policy")) {
			t.Fatalf("plain HTTP must explain the refusal: status=%d body=%q", status, body)
		}
	}
}

func TestCheckRequestTargetPorts(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		port           int
	}{
		{http.MethodGet, "http://app.example.com/", 80},
		{http.MethodGet, "https://app.example.com/", 443},
		{http.MethodGet, "http://app.example.com:8080/", 8080},
		{http.MethodGet, "http://[2001:db8::1]:81/", 81},
	} {
		u, err := url.Parse(tc.target)
		if err != nil {
			t.Fatal(err)
		}
		if reason := CheckRequestTarget(portChecker{allowed: tc.port}, &http.Request{Method: tc.method, URL: u}); reason != "" {
			t.Errorf("%s: %s", tc.target, reason)
		}
	}
	if CheckRequestTarget(portChecker{}, nil) == "" {
		t.Error("a request without a target must be refused")
	}
}
