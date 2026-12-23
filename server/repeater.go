package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/httpidentity"
)

const (
	repeaterMaxBody        = 2 << 20 // 2 MiB, for both the JSON request and response preview
	repeaterDefaultTimeout = 30_000
	repeaterMinTimeout     = 1_000
	repeaterMaxTimeout     = 120_000
	repeaterAllowLocalEnv  = "LANTERN_REPEATER_ALLOW_LOCAL"
)

// repeaterHopByHop tells if the canonical header name is a hop-by-hop or frame
// header that the repeater does not copy from the editor.
func repeaterHopByHop(name string) bool {
	switch name {
	case "Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding",
		"Te", "Trailer", "Upgrade", "Content-Length", "Proxy-Authorization":
		return true
	default:
		return false
	}
}

type repeaterSendRequest struct {
	HTTPVersion        string            `json:"http_version"`
	Method             *string           `json:"method"`
	URL                string            `json:"url"`
	Headers            map[string]string `json:"headers"`
	Body               string            `json:"body"`
	TimeoutMs          int               `json:"timeout_ms"`
	InsecureSkipVerify bool              `json:"insecure_skip_verify"`
	UseRecordingProxy  *bool             `json:"use_recording_proxy"`
}

type repeaterSendResponse struct {
	Status        int                 `json:"status"`
	StatusText    string              `json:"status_text"`
	Proto         string              `json:"proto"`
	Headers       map[string][]string `json:"headers"`
	Body          string              `json:"body"`
	BodyTruncated bool                `json:"body_truncated"`
	BodyBytes     int                 `json:"body_bytes"`
	ElapsedMs     int64               `json:"elapsed_ms"`
	URL           string              `json:"url"`
	Error         string              `json:"error,omitempty"`
}

func (s *Server) registerRepeater(mux *http.ServeMux) {
	assert.That(s != nil && mux != nil, "server and mux must not be nil")
	mux.HandleFunc("POST /api/repeater/send", s.sendRepeater)
}

func (s *Server) sendRepeater(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var in repeaterSendRequest
	if err := decodeBody(w, r, repeaterMaxBody, "#RepeaterRequest", &in); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid request body: "+err.Error())
		return
	}
	method, msg := repeaterMethod(in)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	target, status, msg := s.repeaterTarget(in.URL)
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	timeoutMs := repeaterTimeoutMs(in.TimeoutMs)
	useRecordingProxy := true
	if in.UseRecordingProxy != nil {
		useRecordingProxy = *in.UseRecordingProxy
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	req, err := newRepeaterRequest(ctx, method, target, in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to build the request")
		return
	}
	transport := s.repeaterTransport(useRecordingProxy, in.InsecureSkipVerify)
	if in.HTTPVersion != "" {
		pinRepeaterProtocol(transport, in.HTTPVersion, target.origin.Scheme)
	}
	applyRepeaterOpaqueTarget(transport, req, target)
	client := &http.Client{
		Timeout:       time.Duration(timeoutMs) * time.Millisecond,
		Transport:     transport,
		CheckRedirect: s.repeaterCheckRedirect,
	}
	// Each send owns its transport. The defer comes before Body.Close, so the
	// client releases idle connections after the response body, also on errors.
	defer client.CloseIdleConnections()
	s.doRepeaterSend(w, client, req, method, target)
}

// repeaterMethod returns the upper-case HTTP method of the request. It returns
// a message when the method or the HTTP version is not supported.
func repeaterMethod(in repeaterSendRequest) (method, msg string) {
	method = http.MethodGet
	if in.Method != nil {
		method = strings.ToUpper(strings.TrimSpace(*in.Method))
	}
	if method == "" {
		return "", "HTTP method must not be empty"
	}
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodHead, http.MethodOptions:
	default:
		return "", "unsupported HTTP method"
	}
	switch in.HTTPVersion {
	case "", "HTTP/1.1", "HTTP/2.0":
	default:
		return "", "only HTTP/1.1 and HTTP/2.0 are supported"
	}
	assert.That(method != "", "method must not be empty")
	return method, ""
}

// repeaterTarget parses the target URL and checks it against the local address
// guard and the scope. It returns a status and a message for a bad target.
func (s *Server) repeaterTarget(raw string) (target *repeaterTargetURL, status int, msg string) {
	assert.That(s != nil, "server must not be nil")
	rawURL := strings.TrimSpace(raw)
	if rawURL == "" {
		return nil, http.StatusBadRequest, "url is required"
	}
	target, err := parseRepeaterURL(rawURL)
	if err != nil {
		return nil, http.StatusBadRequest, "only absolute http/https URLs are supported"
	}
	// This check is necessary also when the request goes through a proxy. The
	// proxy must stay usable for normal targets, and obvious literal metadata
	// or loopback URLs stay blocked.
	if err := repeaterCheckURL(target.origin); err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	if err := s.repeaterCheckScope(target.origin); err != nil {
		return nil, http.StatusForbidden, err.Error()
	}
	return target, 0, ""
}

// repeaterTimeoutMs returns the request timeout in milliseconds, in the
// permitted range.
func repeaterTimeoutMs(timeoutMs int) int {
	if timeoutMs <= 0 {
		timeoutMs = repeaterDefaultTimeout
	}
	if timeoutMs < repeaterMinTimeout {
		timeoutMs = repeaterMinTimeout
	}
	if timeoutMs > repeaterMaxTimeout {
		timeoutMs = repeaterMaxTimeout
	}
	assert.That(timeoutMs >= repeaterMinTimeout && timeoutMs <= repeaterMaxTimeout, "timeout must be in range")
	return timeoutMs
}

// newRepeaterRequest builds the outbound request with the headers of the
// editor.
func newRepeaterRequest(ctx context.Context, method string, target *repeaterTargetURL, in repeaterSendRequest) (*http.Request, error) {
	assert.That(ctx != nil && target != nil, "context and target must not be nil")
	var body io.Reader
	if in.Body != "" && method != http.MethodHead {
		body = strings.NewReader(in.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.origin.String(), body)
	if err != nil {
		return nil, err
	}
	req.URL = target.requestURL()
	httpidentity.Apply(req)
	for key, value := range in.Headers {
		name := strings.TrimSpace(key)
		if name == "" || repeaterHopByHop(http.CanonicalHeaderKey(name)) {
			continue
		}
		if strings.EqualFold(name, "Host") {
			// Host is a special Request field. The copy in Header too makes the
			// editor semantics explicit; net/http uses req.Host on the wire.
			req.Host = strings.TrimSpace(value)
			req.Header.Set("Host", strings.TrimSpace(value))
			continue
		}
		req.Header.Set(name, value)
	}
	return req, nil
}

// pinRepeaterProtocol limits the transport to the explicit HTTP version.
func pinRepeaterProtocol(tr *http.Transport, version, scheme string) {
	assert.That(tr != nil && version != "", "transport and HTTP version must be set")
	// Keep TLS ALPN consistent with the explicit protocol, even when an
	// inherited transport previously advertised h2.
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	} else {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	}
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	if version == "HTTP/2.0" {
		tr.TLSClientConfig.NextProtos = []string{"h2"}
	}
	tr.ForceAttemptHTTP2 = version == "HTTP/2.0"
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(version == "HTTP/1.1")
	tr.Protocols.SetHTTP2(version == "HTTP/2.0")
	tr.Protocols.SetUnencryptedHTTP2(version == "HTTP/2.0" && strings.EqualFold(scheme, "http"))
}

// applyRepeaterOpaqueTarget sends the raw path in absolute form when the target
// needs an opaque path and the request goes through an HTTP proxy.
func applyRepeaterOpaqueTarget(tr *http.Transport, req *http.Request, target *repeaterTargetURL) {
	assert.That(tr != nil && req != nil && target != nil, "transport, request and target must not be nil")
	if !target.needsOpaque || !strings.EqualFold(req.URL.Scheme, "http") || tr.Proxy == nil {
		return
	}
	proxyURL, err := tr.Proxy(req)
	if err != nil || proxyURL == nil {
		return
	}
	if strings.EqualFold(proxyURL.Scheme, "http") || strings.EqualFold(proxyURL.Scheme, "https") {
		req.URL.Opaque = "//" + req.URL.Host + target.rawPath
	}
}

// repeaterCheckRedirect allows at most ten redirects, each in scope, not local
// and to the same host.
func (s *Server) repeaterCheckRedirect(next *http.Request, via []*http.Request) error {
	assert.That(next != nil && next.URL != nil, "redirect request must not be nil")
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if err := s.repeaterCheckScope(next.URL); err != nil {
		return err
	}
	if err := repeaterCheckURL(next.URL); err != nil {
		return err
	}
	if len(via) > 0 && !strings.EqualFold(next.URL.Host, via[0].URL.Host) {
		return fmt.Errorf("refusing cross-host redirect (%s → %s)", via[0].URL.Host, next.URL.Host)
	}
	return nil
}

// doRepeaterSend sends req and writes the response preview, or the redacted
// error, as JSON.
func (s *Server) doRepeaterSend(w http.ResponseWriter, client *http.Client, req *http.Request, method string, target *repeaterTargetURL) {
	assert.That(w != nil && client != nil && req != nil && target != nil, "send inputs must not be nil")
	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusOK, repeaterSendResponse{
			Headers: map[string][]string{}, URL: target.displayURL,
			ElapsedMs: time.Since(started).Milliseconds(), Error: repeaterRedactError(err),
		})
		return
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			log.Printf("[repeater] close response body: %v", cerr)
		}
	}()
	out := readRepeaterResponse(resp, method, target)
	out.ElapsedMs = time.Since(started).Milliseconds()
	writeJSON(w, http.StatusOK, out)
}

// readRepeaterResponse builds the response preview from resp.
func readRepeaterResponse(resp *http.Response, method string, target *repeaterTargetURL) repeaterSendResponse {
	assert.That(resp != nil && target != nil, "response and target must not be nil")
	respURL := target.displayURL
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Opaque == "" {
		respURL = resp.Request.URL.String()
	}
	out := repeaterSendResponse{
		Status: resp.StatusCode, StatusText: resp.Status, Proto: resp.Proto,
		Headers: resp.Header.Clone(), URL: respURL,
	}
	if method == http.MethodHead {
		return out
	}
	// Read one byte more than the cap, so that the truncation is exact. The MVP
	// keeps the preview as UTF-8 text, and replaces bad bytes, with no base64.
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, repeaterMaxBody+1))
	if len(data) > repeaterMaxBody {
		out.BodyTruncated = true
		data = data[:repeaterMaxBody]
	}
	out.Body = repeaterBodyText(data)
	out.BodyBytes = len(data)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		out.Error = "failed to read the response: " + readErr.Error()
	}
	return out
}

type repeaterTargetURL struct {
	origin      *url.URL
	parsed      *url.URL
	rawPath     string
	rawQuery    string
	forceQuery  bool
	needsOpaque bool
	displayURL  string
}

func (t *repeaterTargetURL) requestURL() *url.URL {
	assert.That(t != nil && t.origin != nil, "repeater target must have an origin")
	if !t.needsOpaque {
		u := *t.parsed
		return &u
	}
	u := *t.origin
	u.Path = ""
	u.RawPath = ""
	u.RawQuery = t.rawQuery
	u.ForceQuery = t.forceQuery
	u.Opaque = t.rawPath
	return &u
}

// parseRepeaterURL checks the scheme and authority, and keeps the raw
// request-target (path and query). Normal targets keep Opaque empty, so that
// net/http handles proxies, redirects and HTTP/2 natively. Opaque applies only
// when rawPath has characters that net/url can percent-encode or reject.
func parseRepeaterURL(rawURL string) (*repeaterTargetURL, error) {
	origin, rest, err := splitRepeaterURL(rawURL)
	if err != nil {
		return nil, err
	}
	rawPath, rawQuery, hasQuery := splitRepeaterTarget(rest)
	u, needsOpaque, err := repeaterNeedsOpaque(rawURL, rawPath)
	if err != nil {
		return nil, err
	}
	displayURL := origin.String() + rawPath
	if hasQuery {
		displayURL += "?" + rawQuery
	}
	if !needsOpaque {
		displayURL = u.String()
	}
	return &repeaterTargetURL{
		origin:      origin,
		parsed:      u,
		rawPath:     rawPath,
		rawQuery:    rawQuery,
		forceQuery:  hasQuery && rawQuery == "",
		needsOpaque: needsOpaque,
		displayURL:  displayURL,
	}, nil
}

// splitRepeaterURL checks rawURL and returns its origin and the text after
// the authority.
func splitRepeaterURL(rawURL string) (origin *url.URL, rest string, err error) {
	for i := range len(rawURL) {
		if rawURL[i] < 0x20 || rawURL[i] == 0x7f {
			return nil, "", errors.New("control character in URL")
		}
	}
	schemeSep := strings.Index(rawURL, "://")
	if schemeSep <= 0 {
		return nil, "", errors.New("missing scheme")
	}
	scheme := rawURL[:schemeSep]
	if !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
		return nil, "", errors.New("unsupported scheme")
	}
	afterScheme := rawURL[schemeSep+3:]
	restIdx := strings.IndexAny(afterScheme, "/?#")
	authority := afterScheme
	if restIdx >= 0 {
		authority, rest = afterScheme[:restIdx], afterScheme[restIdx:]
	}
	if authority == "" || strings.Contains(authority, "\\") {
		return nil, "", errors.New("invalid authority")
	}
	origin, err = url.Parse(rawURL[:schemeSep+3+len(authority)])
	if err != nil || origin.Host == "" || origin.Hostname() == "" ||
		(!strings.EqualFold(origin.Scheme, "http") && !strings.EqualFold(origin.Scheme, "https")) {
		return nil, "", errors.New("invalid origin")
	}
	return origin, rest, nil
}

// splitRepeaterTarget splits the text after the authority into the raw path
// and the raw query, and drops the fragment.
func splitRepeaterTarget(rest string) (rawPath, rawQuery string, hasQuery bool) {
	beforeHash := rest
	if hash := strings.IndexByte(beforeHash, '#'); hash >= 0 {
		beforeHash = beforeHash[:hash]
	}
	rawPath = beforeHash
	if q := strings.IndexByte(beforeHash, '?'); q >= 0 {
		rawPath = beforeHash[:q]
		rawQuery = beforeHash[q+1:]
		hasQuery = true
	}
	if rawPath == "" {
		rawPath = "/"
	}
	assert.That(rawPath != "", "raw path must not be empty")
	return rawPath, rawQuery, hasQuery
}

// repeaterNeedsOpaque parses rawURL with net/url. It tells if net/url changes
// or rejects the raw path, so that the request needs an opaque path.
func repeaterNeedsOpaque(rawURL, rawPath string) (u *url.URL, needsOpaque bool, err error) {
	assert.That(rawPath != "", "raw path must not be empty")
	u, parseErr := url.Parse(rawURL)
	if parseErr != nil {
		if strings.HasPrefix(rawPath, "//") {
			return nil, false, parseErr
		}
		return u, true, nil
	}
	escapedPath := u.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	return u, escapedPath != rawPath && !strings.HasPrefix(rawPath, "//"), nil
}

// repeaterBodyText keeps the response preview as text for the MVP. It replaces
// bad UTF-8 and NUL bytes, so that a binary response cannot inject control
// characters into the JSON or UI raw view. It does not encode the original
// bytes as base64, and repeaterMaxBody limits the preview.
func repeaterBodyText(data []byte) string {
	text := string(bytes.ToValidUTF8(data, []byte("�")))
	return strings.ReplaceAll(text, "\x00", "�")
}

// repeaterTransport returns a new transport for one send. It uses the recording
// proxy or the global proxy when the settings have them, or else a direct
// transport with the guarded dialer.
func (s *Server) repeaterTransport(useRecordingProxy, insecure bool) *http.Transport {
	var transport *http.Transport
	proxied := false
	if useRecordingProxy && s != nil && s.m != nil {
		transport = s.httpProxyTransport(httpExec{UseRecordingProxy: true})
		proxied = transport != nil
	}
	if transport == nil && s != nil && s.m != nil && strings.TrimSpace(s.m.GlobalProxy()) != "" {
		transport = s.httpProxyTransport(httpExec{Proxy: s.m.GlobalProxy()})
		proxied = transport != nil
	}
	if transport == nil {
		// "Direct" means direct even if the process inherited HTTP_PROXY. The
		// code above sets the recording and global proxy paths explicitly.
		transport = repeaterDirectTransport()
	}
	transport = transport.Clone()
	// Keep the response bytes faithful, and make body_bytes equal to the bytes
	// that came back. A transparent gzip decode can hide both values.
	transport.DisableCompression = true
	// Use the request's timeout_ms budget instead of inherited phase deadlines.
	transport.TLSHandshakeTimeout = 0
	transport.ExpectContinueTimeout = 0
	if !proxied {
		// Clear a custom TLS dialer before the guarded dialer goes in. When
		// DialTLSContext has a value, net/http bypasses DialContext entirely.
		transport.DialTLSContext = nil
		// Let the request context enforce timeout_ms for the entire dial.
		transport.DialContext = (&net.Dialer{
			KeepAlive: 30 * time.Second,
			Control:   repeaterBlockSensitiveDial,
		}).DialContext
	}
	if insecure {
		cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit user option for pentest targets
		if transport.TLSClientConfig != nil {
			cfg = transport.TLSClientConfig.Clone()
			cfg.InsecureSkipVerify = true
		}
		transport.TLSClientConfig = cfg
	}
	return transport
}

// repeaterDirectTransport returns a transport with the settings of the standard
// http.DefaultTransport, but with no proxy and no dialer. A new transport has no
// custom or deprecated dialer that can bypass the guarded DialContext.
func repeaterDirectTransport() *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2: true,
		MaxIdleConns:      100,
		IdleConnTimeout:   90 * time.Second,
	}
}

func repeaterAllowLocal() bool {
	v := strings.TrimSpace(os.Getenv(repeaterAllowLocalEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

func repeaterCheckURL(u *url.URL) error {
	assert.That(u != nil, "URL must not be nil")
	if repeaterAllowLocal() {
		return nil
	}
	host := strings.TrimSuffix(strings.TrimSpace(u.Hostname()), ".")
	// URL.Hostname can keep an IPv6 zone (for example fe80::1%eth0). The zone is
	// not part of the address class.
	if zone := strings.IndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	if ip == nil && repeaterLooksNumericHost(host) {
		var ok bool
		ip, ok = repeaterParseLegacyIPv4(host)
		if !ok {
			return fmt.Errorf("refusing unparseable numeric host address %q", host)
		}
	}
	if strings.EqualFold(host, "localhost") || (ip != nil && repeaterIsBlockedDialIP(ip)) {
		return fmt.Errorf("refusing to access local/link-local address (set %s=1 if you really need to reach a local service)", repeaterAllowLocalEnv)
	}
	return nil
}

// repeaterLooksNumericHost finds the legacy numeric spellings that common proxy
// and resolver implementations accept (decimal, octal, hexadecimal and dotted
// inet_aton forms). The repeater rejects a value that looks numeric but does
// not parse. It does not give that value to a proxy to interpret.
func repeaterLooksNumericHost(host string) bool {
	if host == "" || host[0] < '0' || host[0] > '9' {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c == '.':
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		case c == 'x' || c == 'X':
		default:
			return false
		}
	}
	return true
}

// repeaterParseLegacyIPv4 follows inet_aton's 1-, 2-, 3- and 4-part IPv4
// notation. Parts with a 0 prefix are octal and parts with 0x are hex.
func repeaterParseLegacyIPv4(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		value, ok := parseLegacyIPv4Part(part)
		if !ok {
			return nil, false
		}
		values[i] = value
	}
	value, ok := combineLegacyIPv4(values)
	if !ok {
		return nil, false
	}
	if value > 0xffffffff {
		return nil, false
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(value))
	return net.IPv4(b[0], b[1], b[2], b[3]), true
}

// parseLegacyIPv4Part parses one decimal, octal or hex part of an inet_aton
// address.
func parseLegacyIPv4Part(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	if len(digits) > 2 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X') {
		base, digits = 16, digits[2:]
	} else if len(digits) > 1 && digits[0] == '0' {
		base = 8
	}
	if digits == "" {
		return 0, false
	}
	value, err := strconv.ParseUint(digits, base, 32)
	if err != nil {
		return 0, false
	}
	return value, true
}

// combineLegacyIPv4 joins 1 to 4 inet_aton parts into one 32-bit address. It
// returns false when a part is too large for its place.
func combineLegacyIPv4(values []uint64) (uint64, bool) {
	assert.That(len(values) >= 1 && len(values) <= 4, "inet_aton address must have 1 to 4 parts")
	switch len(values) {
	case 1:
		return values[0], true
	case 2:
		if values[0] > 0xff || values[1] > 0xffffff {
			return 0, false
		}
		return values[0]<<24 | values[1], true
	case 3:
		if values[0] > 0xff || values[1] > 0xff || values[2] > 0xffff {
			return 0, false
		}
		return values[0]<<24 | values[1]<<16 | values[2], true
	default:
		for _, part := range values {
			if part > 0xff {
				return 0, false
			}
		}
		return values[0]<<24 | values[1]<<16 | values[2]<<8 | values[3], true
	}
}

func repeaterIsBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func repeaterBlockSensitiveDial(_, address string, _ syscall.RawConn) error {
	if repeaterAllowLocal() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot parse target address %q", host)
	}
	if repeaterIsBlockedDialIP(ip) {
		return fmt.Errorf("refusing to access local/link-local address %s (set %s=1 if you really need to reach a local service)", ip, repeaterAllowLocalEnv)
	}
	return nil
}

func repeaterRedactError(err error) string {
	assert.That(err != nil, "error must not be nil")
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		host := ""
		if parsed, parseErr := url.Parse(urlErr.URL); parseErr == nil {
			host = parsed.Host
		}
		if urlErr.Err != nil {
			return fmt.Sprintf("%s %s: %s", urlErr.Op, host, urlErr.Err)
		}
		return fmt.Sprintf("%s %s: unknown error", urlErr.Op, host)
	}
	return err.Error()
}
