package httpidentity

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestApplyOnWire(t *testing.T) {
	const identity = "Lantern/v1.2.3 (authorized security test)"
	for _, tc := range []struct{ name, value, mode, want, wantMode string }{
		{"default", "", "", identity, ModeLantern},
		{"explicit default", "", "lantern", identity, ModeLantern},
		{"unknown mode", "", "stealth", identity, ModeLantern},
		{"browser pool", "", " Browser-Pool ", "", ModeBrowserPool},
		{"configured", " Captured-UA/1.0 ", "browser-pool", "Captured-UA/1.0", ModeCustom},
		{"whitespace", "   ", "", identity, ModeLantern},
		{"injection", "ok\r\nX-Injected: yes", "", identity, ModeLantern},
		{"non-ascii", "客户端", "", identity, ModeLantern},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvVersion, "v1.2.3")
			t.Setenv(envMode, tc.mode)
			t.Setenv(envUserAgent, tc.value)
			if got := Mode(); got != tc.wantMode {
				t.Errorf("Mode() = %q, want %q", got, tc.wantMode)
			}
			checkOnWire(t, tc.want)
		})
	}
}

func TestDefaultRejectsUnsafeVersion(t *testing.T) {
	for _, version := range []string{"", "bad version", "v1\r\nX: y"} {
		t.Setenv(EnvVersion, version)
		if got := Default(); got != "Lantern/dev (authorized security test)" {
			t.Errorf("Default() with version %q = %q", version, got)
		}
	}
}

// checkOnWire sends one request. An empty want accepts any value of the pool.
func checkOnWire(t *testing.T, want string) {
	t.Helper()
	pool := userAgentPool()
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got := r.UserAgent()
		if want == "" && !slices.Contains(pool[:], got) {
			t.Errorf("User-Agent is not in the pool: %q", got)
		} else if want != "" && got != want {
			t.Errorf("User-Agent = %q, want %q", got, want)
		}
		if r.Header.Get("X-Injected") != "" {
			t.Error("header injection")
		}
	}))
	defer server.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	Apply(req)
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
}

func TestRandomUserAgentSelection(t *testing.T) {
	pool := userAgentPool()
	if len(pool) != 20 {
		t.Fatalf("pool size = %d, want 20", len(pool))
	}
	seen := make(map[string]bool, len(pool))
	for index, want := range pool {
		if seen[want] {
			t.Errorf("duplicate sample: %q", want)
		}
		seen[want] = true
		if got := randomUserAgent(bytes.NewReader([]byte{byte(index)})); got != want {
			t.Errorf("choice %d = %q, want %q", index, got, want)
		}
	}
	if got := randomUserAgent(bytes.NewReader(nil)); got != pool[0] {
		t.Errorf("entropy failure fallback = %q", got)
	}
}
