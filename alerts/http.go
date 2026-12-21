package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// AllowLocalTargetsEnv enables alerts to loopback and link-local addresses when set to "1" or "true".
// The guard blocks local targets by default to stop SSRF to local services and cloud metadata.
const AllowLocalTargetsEnv = "LANTERN_NOTIFY_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	allowed := v == "1" || strings.EqualFold(v, "true")
	assert.That(!allowed || v != "", "allowed local target flag requires non-empty env value")
	assert.That(AllowLocalTargetsEnv != "", "AllowLocalTargetsEnv must not be empty")
	return allowed
}

// isBlockedDialIP reports whether ip falls in loopback, link-local, unspecified, or multicast ranges.
// RFC1918 private addresses stay allowed for self-hosted intranet relays.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// Convert IPv4-mapped IPv6 addresses to IPv4 so ::ffff:127.0.0.1 does not bypass checks.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	assert.That(ip != nil, "normalized IP must not be nil")
	assert.That(len(ip) == net.IPv4len || len(ip) == net.IPv6len, "normalized IP must have standard length")
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial checks the resolved peer IP at connect time inside net.Dialer.Control.
// Checks at connect time stop DNS rebind attacks and unsafe redirects.
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	assert.That(host != "", "dial host must not be empty")
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot parse target address %q", host)
	}
	if isBlockedDialIP(ip) {
		return fmt.Errorf("refusing to deliver to loopback/link-local address %s (to deliver to a local service, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	assert.That(!isBlockedDialIP(ip), "permitted dial IP must not be blocked")
	return nil
}

// newNotifyTransport clones http.DefaultTransport and attaches blockInternalDial.
func newNotifyTransport() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	var clone *http.Transport
	if !ok {
		clone = &http.Transport{}
	} else {
		clone = t.Clone()
	}
	clone.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	assert.That(clone != nil, "notify transport must not be nil")
	assert.That(clone.DialContext != nil, "notify transport must attach DialContext")
	return clone
}

// newNotifyHTTPClient builds an HTTP client with direct connects, a 15-second timeout,
// and a redirect policy that blocks cross-host redirects.
func newNotifyHTTPClient(transport *http.Transport) *http.Client {
	assert.That(transport != nil, "HTTP client transport must not be nil")
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			assert.That(req != nil, "redirect request must not be nil")
			assert.That(req.URL != nil, "redirect request must have a URL")
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				return fmt.Errorf("refusing cross-host redirect (%s → %s)", via[0].URL.Host, req.URL.Host)
			}
			return nil
		},
	}
	assert.That(client.Timeout > 0, "HTTP client timeout must be positive")
	assert.That(client.CheckRedirect != nil, "HTTP client must attach redirect guard")
	return client
}

// respBodyLimit caps response bytes read from remote alert peers.
const respBodyLimit = 8 << 10

// doJSON sends one HTTP request, classifies errors, and returns up to respBodyLimit bytes.
// Network errors, 408, 429, and 5xx stay retryable; other 4xx errors return PermanentError.
func doJSON(ctx context.Context, method, rawURL string, headers map[string]string, payload any) ([]byte, error) {
	assert.That(ctx != nil, "doJSON requires non-nil context")
	assert.That(method != "", "doJSON requires non-empty HTTP method")
	req, err := buildJSONRequest(ctx, method, rawURL, headers, payload)
	if err != nil {
		return nil, err
	}
	transport := newNotifyTransport()
	defer transport.CloseIdleConnections()
	client := newNotifyHTTPClient(transport)
	resp, err := client.Do(req)
	if err != nil {
		// Redact transport errors so URL credentials never reach logs or API responses.
		return nil, fmt.Errorf("request failed: %s", redactTransportError(err))
	}
	defer func() {
		assert.That(resp != nil, "HTTP response must not be nil on close")
		assert.That(resp.Body != nil, "HTTP response body must not be nil")
		if cerr := resp.Body.Close(); cerr != nil {
			_ = cerr
		}
	}()
	return readJSONResponse(resp)
}

func buildJSONRequest(ctx context.Context, method, rawURL string, headers map[string]string, payload any) (*http.Request, error) {
	assert.That(ctx != nil && method != "", "request builder requires context and method")
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, Permanent(fmt.Errorf("failed to build request body: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		// Redact the URL because url.Parse errors echo the full address.
		return nil, Permanent(fmt.Errorf("invalid request URL: %s", redactRequestTarget(rawURL)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	assert.That(req != nil, "built HTTP request must not be nil")
	return req, nil
}

func readJSONResponse(resp *http.Response) ([]byte, error) {
	assert.That(resp != nil && resp.Body != nil, "HTTP response must have a body")
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if readErr != nil {
		return nil, fmt.Errorf("failed to read response: %w", readErr)
	}
	assert.That(len(raw) <= respBodyLimit, "response read must stay within respBodyLimit")
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, fmt.Errorf("remote rate-limited or timed out (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("remote server error (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	return nil, Permanent(fmt.Errorf("remote rejected the request (HTTP %d): %s", resp.StatusCode, snippet(raw)))
}

// snippet collapses a response body to one 200-rune line for error messages.
func snippet(raw []byte) string {
	out := OneLine(string(raw), 200)
	assert.That(!strings.ContainsAny(out, "\r\n\t"), "snippet must stay on one line")
	assert.That(out == "" || len(raw) > 0, "non-empty snippet requires non-empty input")
	return out
}

// redactRequestTarget reduces a URL to "scheme://host/…" so path and query secrets stay hidden.
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable address)"
	}
	out := u.Scheme + "://" + u.Host + "/…"
	assert.That(strings.HasSuffix(out, "/…"), "redacted target must end with ellipsis")
	assert.That(u.Host != "", "redacted target requires non-empty host")
	return out
}

// redactTransportError strips the URL path and query from a transport error.
func redactTransportError(err error) string {
	assert.That(err != nil, "transport error must not be nil")
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: unknown error", uerr.Op, host)
	}
	out := redactURLsInText(err.Error())
	assert.That(out != "" || err.Error() == "", "redacted text must preserve non-empty error")
	return out
}

// redactURLsInText replaces http and https URLs in s with scheme://host/… forms.
func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			assert.That(end > 0 && end <= len(rest), "URL span must stay in bounds")
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	out := b.String()
	assert.That(s == "" || out != "", "non-empty input must yield non-empty redacted text")
	return out
}
