package httpidentity

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestApplyOnWire(t *testing.T) {
	pool := userAgentPool()
	for _, tc := range []struct{ name, value, want string }{
		{"empty", "", ""},
		{"configured", " Captured-UA/1.0 ", "Captured-UA/1.0"},
		{"whitespace", "   ", ""},
		{"injection", "ok\r\nX-Injected: yes", ""},
		{"non-ascii", "客户端", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runApplyOnWireCase(t, pool, tc.value, tc.want)
		})
	}
}

func runApplyOnWireCase(t *testing.T, pool [userAgentPoolSize]string, value, want string) {
	t.Helper()
	t.Setenv("LANTERN_HTTP_USER_AGENT", value)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got := r.UserAgent()
		if want == "" && !slices.Contains(pool[:], got) {
			t.Errorf("default User-Agent is not a browser sample: %q", got)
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
