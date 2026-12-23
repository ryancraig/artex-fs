// Package llmhttp builds the outbound HTTP client for LLM endpoints.
// An empty proxy uses direct connections and does not inherit process proxy variables.
package llmhttp

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxIdleConnsPerHost = 32
	maxHTTPRedirects    = 10
)

// NewClient builds an HTTP client for an LLM endpoint.
// Supported proxies are http, https, and socks5.
func NewClient(rawProxy string) (*http.Client, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	assert.That(ok && base != nil, "http.DefaultTransport must be *http.Transport")
	transport := base.Clone()
	transport.MaxIdleConnsPerHost = maxIdleConnsPerHost
	if err := configureTransportProxy(transport, strings.TrimSpace(rawProxy)); err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: sameOriginRedirect,
	}
	assert.That(client.Transport != nil, "client transport must be non-nil")
	return client, nil
}

func configureTransportProxy(transport *http.Transport, rawProxy string) error {
	assert.That(transport != nil, "transport must not be nil")
	if rawProxy == "" {
		transport.Proxy = nil
		return nil
	}
	proxyURL, err := url.Parse(rawProxy)
	if err != nil {
		return fmt.Errorf("llm: invalid proxy %q: %w", rawProxy, err)
	}
	switch proxyURL.Scheme {
	case "http", "https", "socks5":
		transport.Proxy = http.ProxyURL(proxyURL)
	case "":
		return fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", rawProxy)
	default:
		return fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
	}
	assert.That(transport.Proxy != nil, "transport proxy must be set")
	return nil
}

// sameOriginRedirect blocks cross-origin redirects so API keys do not leak to other hosts.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	assert.That(req != nil, "redirect request must not be nil")
	if len(via) >= maxHTTPRedirects {
		return fmt.Errorf("stopped after %d redirects", maxHTTPRedirects)
	}
	if len(via) == 0 || req.URL == nil || via[0].URL == nil {
		return nil
	}
	orig := via[0].URL
	assert.That(orig != nil, "origin URL must not be nil")
	if !strings.EqualFold(req.URL.Scheme, orig.Scheme) || !strings.EqualFold(canonicalOriginHost(req.URL), canonicalOriginHost(orig)) {
		return fmt.Errorf("llm: refusing cross-origin redirect from %s://%s to %s://%s", orig.Scheme, orig.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

func canonicalOriginHost(u *url.URL) string {
	assert.That(u != nil, "URL must not be nil")
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if port == "" {
		return host
	}
	out := host + ":" + port
	assert.That(out != "", "canonical host must not be empty")
	return out
}
