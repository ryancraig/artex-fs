package traffic

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"

	"github.com/infrashift/lantern/internal/assert"
)

// ErrOutOfScope marks a connection that the scope policy refuses.
var ErrOutOfScope = errors.New("target is outside the scope policy") // semscope: allow(NASA-P10-06) sentinel error

// TargetChecker returns a denial reason for a target, or an empty string.
type TargetChecker interface {
	CheckProxyTarget(host string, port int) string
}

// SetTargetChecker makes the proxy refuse each target that checker refuses.
func (t *Traffic) SetTargetChecker(checker TargetChecker) {
	assert.That(t != nil, "traffic store must not be nil")
	assert.That(checker != nil, "target checker must not be nil")
	t.checkerMu.Lock()
	defer t.checkerMu.Unlock()
	t.checker = checker
}

func (t *Traffic) checkTarget(req *http.Request) string {
	assert.That(t != nil, "traffic store must not be nil")
	t.checkerMu.RLock()
	checker := t.checker
	t.checkerMu.RUnlock()
	if checker == nil {
		return ""
	}
	return CheckRequestTarget(checker, req)
}

// CheckRequestTarget applies checker to the address that a proxy request names.
func CheckRequestTarget(checker TargetChecker, req *http.Request) string {
	assert.That(checker != nil, "target checker must not be nil")
	if req == nil || req.URL == nil {
		return "the request has no target"
	}
	address, port := req.URL.Host, 80
	if address == "" {
		address = req.Host
	}
	if req.Method == http.MethodConnect || strings.EqualFold(req.URL.Scheme, "https") {
		port = 443
	}
	host := address
	if name, portText, err := net.SplitHostPort(address); err == nil {
		number, perr := strconv.Atoi(portText)
		if perr != nil {
			return "the request has a port that is not valid"
		}
		host, port = name, number
	}
	if host == "" {
		return "the request has no target"
	}
	assert.That(port >= 0, "port must not be negative")
	return checker.CheckProxyTarget(host, port)
}

// refuseOutOfScope answers a plain HTTP request, so that the agent can read the
// reason. A CONNECT request fails when the proxy opens the connection.
func (s *sink) refuseOutOfScope(f *mproxy.Flow) {
	assert.That(s != nil && s.t != nil, "sink and traffic store required")
	assert.That(f != nil && f.Request != nil, "flow request required")
	if f.Request.URL == nil || f.Request.Method == http.MethodConnect {
		return
	}
	reason := s.t.checkTarget(&http.Request{Method: f.Request.Method, URL: f.Request.URL, Host: f.Request.URL.Host})
	if reason == "" {
		return
	}
	f.Response = &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:       []byte("Lantern scope policy: " + reason + "\n"),
	}
}
