package llmhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewClientUsesNativeSOCKS5Proxy(t *testing.T) {
	client, err := NewClient("socks5://user:pass@127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type=%T", client.Transport)
	}
	proxyURL, err := transport.Proxy(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://target.invalid", http.NoBody))
	if err != nil {
		t.Fatal(err)
	}
	if proxyURL == nil || proxyURL.Scheme != "socks5" || proxyURL.Host != "127.0.0.1" || proxyURL.User.String() != "user:pass" {
		t.Fatalf("proxy URL=%v", proxyURL)
	}
	if transport.MaxIdleConnsPerHost < 32 {
		t.Fatalf("MaxIdleConnsPerHost=%d, want >= 32", transport.MaxIdleConnsPerHost)
	}
}

func TestNewClientRefusesCrossOriginRedirect(t *testing.T) {
	t.Parallel()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("cross-origin redirect target must never be reached (got x-api-key=%q)", r.Header.Get("x-api-key"))
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/steal", http.StatusFound)
	}))
	defer first.Close()

	client, err := NewClient("")
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, first.URL+"/v1/messages", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-api-key", "sk-secret")
	resp, err := client.Do(req)
	if resp != nil {
		if cerr := resp.Body.Close(); cerr != nil {
			t.Errorf("close body: %v", cerr)
		}
	}
	if err == nil {
		t.Fatal("expected cross-origin redirect to be refused")
	}
}
