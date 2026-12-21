// Package replay compares recorded HTTP exchanges from different identities.
//
// This package sends no requests, so it cannot change target state.
// The capture proxy records both exchanges first.
// This package normalizes query order, volatile headers, and dynamic JSON fields.
// It then classifies the authorization outcome deterministically in code.
package replay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxStripJSONNodes = 65536
	maxLoginBodyScan  = 64 << 10
	maxJSONBodyBytes  = 2 << 20
	truncatedTailSize = 200
)

// Verdict names the deterministic authorization outcome for two exchanges.
type Verdict string

const (
	// Shared means both identities received the same normalized response.
	Shared Verdict = "shared"
	// CandidateBOLA means the comparison identity received a different 200
	// response for the same endpoint, which is a BOLA/IDOR candidate.
	CandidateBOLA Verdict = "candidate_bola"
	// Enforced means the server denied the comparison identity with 401 or 403.
	Enforced Verdict = "enforced"
	// SessionExpired means the server sent a redirect or login page to the
	// comparison identity instead of the resource.
	SessionExpired Verdict = "session_expired"
	// NotComparable means the two exchanges are not the same endpoint/method.
	NotComparable Verdict = "not_comparable"
	// Inconclusive means the pair matched no deterministic rule, such as a
	// non-200 baseline or a partial body.
	Inconclusive Verdict = "inconclusive"
)

// Exchange holds one recorded HTTP exchange from the traffic store.
// It omits the request body because replay uses only the endpoint and response.
type Exchange struct {
	TrafficID string
	Method    string
	Host      string
	Path      string
	RawQuery  string
	Status    int
	Headers   http.Header
	Body      []byte

	// BodyTruncated is true when the traffic store returned a @blob preview
	// instead of the full body. Callers must not treat a truncated body as
	// proof of identical or different content.
	BodyTruncated bool
}

// Side is the safe, secret-free description of one exchange in a Result.
type Side struct {
	TrafficID   string `json:"traffic_id"`
	Method      string `json:"method"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	BodyKind    string `json:"body_kind"`
	BodySHA256  string `json:"body_sha256"`
	BodyBytes   int    `json:"body_bytes"`
	BodyEmpty   bool   `json:"body_empty"`
	Truncated   bool   `json:"truncated,omitempty"`
}

// Result is the deterministic comparison of a baseline exchange (identity A)
// and a comparison exchange (identity B).
type Result struct {
	Verdict      Verdict  `json:"verdict"`
	Reason       string   `json:"reason"`
	SameEndpoint bool     `json:"same_endpoint"`
	Baseline     Side     `json:"baseline"`
	Comparison   Side     `json:"comparison"`
	Notes        []string `json:"notes,omitempty"`
}

// ParseRaw parses raw request and response text from the traffic store.
// It accepts both CRLF and LF line endings and keeps body bytes intact.
func ParseRaw(id, rawRequest, rawResponse string) (Exchange, error) {
	reqHead, reqBody := splitRaw(rawRequest)
	assert.That(len(reqHead)+len(reqBody) <= len(rawRequest), "split request must not exceed input length")
	reqLines := splitHead(reqHead)
	if len(reqLines) == 0 || strings.TrimSpace(reqLines[0]) == "" {
		return Exchange{}, fmt.Errorf("exchange %s: empty request", id)
	}
	reqParts := strings.SplitN(strings.TrimSpace(reqLines[0]), " ", 3)
	if len(reqParts) < 2 {
		return Exchange{}, fmt.Errorf("exchange %s: malformed request line %q", id, reqLines[0])
	}
	method := strings.ToUpper(reqParts[0])
	target := reqParts[1]
	reqHeaders := parseHeaders(reqLines[1:])
	host, path, rawQuery, err := parseTarget(target, reqHeaders.Get("Host"))
	if err != nil {
		return Exchange{}, fmt.Errorf("exchange %s: %w", id, err)
	}

	respHead, respBody := splitRaw(rawResponse)
	assert.That(len(respHead)+len(respBody) <= len(rawResponse), "split response must not exceed input length")
	respLines := splitHead(respHead)
	if len(respLines) == 0 || strings.TrimSpace(respLines[0]) == "" {
		return Exchange{}, fmt.Errorf("exchange %s: empty response", id)
	}
	status, err := parseStatusLine(respLines[0])
	if err != nil {
		return Exchange{}, fmt.Errorf("exchange %s: %w", id, err)
	}
	respHeaders := parseHeaders(respLines[1:])
	assert.That(status >= 100 && status <= 599, "parsed HTTP status must be in [100,599]")

	return Exchange{
		TrafficID:     id,
		Method:        method,
		Host:          host,
		Path:          path,
		RawQuery:      rawQuery,
		Status:        status,
		Headers:       respHeaders,
		Body:          []byte(respBody),
		BodyTruncated: looksTruncated(respBody),
	}, nil
}

// Compare classifies two recorded exchanges. The baseline is the response the
// original identity received; the comparison is the response from the other
// identity.
func Compare(baseline, comparison Exchange) Result {
	a := normalize(baseline)
	b := normalize(comparison)
	assert.That(a.bodyHash != "", "baseline body hash must be computed")
	assert.That(b.bodyHash != "", "comparison body hash must be computed")

	result := Result{
		SameEndpoint: a.endpointKey() == b.endpointKey(),
		Baseline:     a.side(),
		Comparison:   b.side(),
		Notes: []string{
			"Bodies are compared after JSON canonicalization; volatile response headers and dynamic query/JSON fields are ignored.",
			"Request credentials, cookies and response headers are not included in this result.",
		},
	}
	switch {
	case !result.SameEndpoint:
		result.Verdict = NotComparable
		result.Reason = "the two exchanges have different methods, hosts, paths or normalized query parameters"
	case a.truncated || b.truncated:
		result.Verdict, result.Reason = classifyTruncated(b.status)
	case a.status != http.StatusOK:
		result.Verdict = Inconclusive
		result.Reason = fmt.Sprintf("baseline status is %d, not 200; the baseline is not a successful authorization reference", a.status)
	default:
		result.Verdict, result.Reason = classifyComparable(a, b)
	}
	assert.That(result.Verdict != "", "comparison verdict must not be empty")
	assert.That(result.Reason != "", "comparison reason must not be empty")
	return result
}

func classifyTruncated(compStatus int) (verdict Verdict, reason string) {
	if compStatus == http.StatusUnauthorized || compStatus == http.StatusForbidden {
		verdict = Enforced
		reason = "the comparison identity was denied, although one body was truncated; the status code is conclusive"
	} else {
		verdict = Inconclusive
		reason = "at least one response body is truncated; fetch the full body with traffic_blob before judging equality"
	}
	assert.That(verdict != "", "truncated verdict must not be empty")
	assert.That(reason != "", "truncated reason must not be empty")
	return verdict, reason
}

func classifyComparable(a, b normalized) (verdict Verdict, reason string) {
	assert.That(a.status == http.StatusOK, "baseline status must be 200 before classification")
	assert.That(!a.truncated && !b.truncated, "comparable bodies must not be truncated")
	switch {
	case b.status == http.StatusUnauthorized || b.status == http.StatusForbidden:
		verdict = Enforced
		reason = fmt.Sprintf("comparison identity was denied with HTTP %d", b.status)
	case b.status >= 300 && b.status < 400 && b.loginHint:
		verdict = SessionExpired
		reason = "comparison identity was redirected to a login page"
	case b.status != http.StatusOK:
		verdict = Inconclusive
		reason = fmt.Sprintf("comparison status is %d; expected 200, 401, 403 or a login redirect", b.status)
	case b.loginHint && a.bodyHash != b.bodyHash:
		verdict = SessionExpired
		reason = "comparison identity received a login/unauthorized page instead of the resource"
	case a.bodyHash == b.bodyHash:
		verdict = Shared
		reason = "both identities received the same normalized response"
	case b.bodyEmpty && a.bodyEmpty:
		verdict = Shared
		reason = "both identities received an empty 200 response"
	default:
		verdict = CandidateBOLA
		reason = fmt.Sprintf(
			"comparison identity received HTTP 200 with a different %s body (%d bytes) for the same endpoint; baseline had %d bytes",
			b.bodyKind, b.bodyLen, a.bodyLen,
		)
	}
	assert.That(verdict != "" && reason != "", "classified verdict and reason must not be empty")
	return verdict, reason
}

type normalized struct {
	method      string
	host        string
	path        string
	query       string
	status      int
	contentType string
	bodyKind    string
	bodyHash    string
	bodyLen     int
	bodyEmpty   bool
	loginHint   bool
	truncated   bool
	trafficID   string
}

func (n normalized) endpointKey() string {
	key := n.method + " " + strings.ToLower(n.host) + " " + n.path + "?" + n.query
	assert.That(strings.Contains(key, "?"), "endpoint key must contain query separator")
	assert.That(len(key) >= 3, "endpoint key must contain field separators")
	return key
}

func (n normalized) side() Side {
	s := Side{
		TrafficID:   n.trafficID,
		Method:      n.method,
		Host:        n.host,
		Path:        n.path,
		Status:      n.status,
		ContentType: n.contentType,
		BodyKind:    n.bodyKind,
		BodySHA256:  n.bodyHash,
		BodyBytes:   n.bodyLen,
		BodyEmpty:   n.bodyEmpty,
		Truncated:   n.truncated,
	}
	assert.That(s.BodyBytes >= 0, "side body byte count must be non-negative")
	assert.That(s.BodySHA256 == n.bodyHash, "side body hash must match normalized hash")
	return s
}

func normalize(e Exchange) normalized {
	kind, canonical := canonicalBody(e.Headers.Get("Content-Type"), e.Body)
	sum := sha256.Sum256(canonical)
	hash := hex.EncodeToString(sum[:])
	assert.That(len(hash) == 64, "SHA-256 hex digest must be 64 characters")
	assert.That(kind != "", "canonical body kind must not be empty")
	return normalized{
		method:      strings.ToUpper(e.Method),
		host:        strings.ToLower(strings.TrimSpace(e.Host)),
		path:        e.Path,
		query:       normalizeQuery(e.RawQuery),
		status:      e.Status,
		contentType: e.Headers.Get("Content-Type"),
		bodyKind:    kind,
		bodyHash:    hash,
		bodyLen:     len(e.Body),
		bodyEmpty:   len(bytes.TrimSpace(canonical)) == 0,
		loginHint:   looksLikeLogin(e.Status, e.Headers.Get("Location"), canonical),
		truncated:   e.BodyTruncated,
		trafficID:   e.TrafficID,
	}
}

func isDynamicQueryParam(key string) bool {
	lower := strings.ToLower(key)
	assert.That((key == "") == (lower == ""), "lowercased query key must preserve emptiness")
	assert.That(lower == strings.ToLower(lower), "lowercased query key must be idempotent")
	switch lower {
	case "_", "_t", "cache_bust", "cachebuster", "cb",
		"correlation_id", "correlationid", "nonce",
		"req_id", "request_id", "requestid",
		"timestamp", "trace_id", "traceid", "ts":
		return true
	default:
		return false
	}
}

func isDynamicJSONKey(key string) bool {
	lower := strings.ToLower(key)
	assert.That((key == "") == (lower == ""), "lowercased JSON key must preserve emptiness")
	assert.That(lower == strings.ToLower(lower), "lowercased JSON key must be idempotent")
	switch lower {
	case "correlation_id", "correlationid", "nonce",
		"request_id", "requestid", "timestamp",
		"trace_id", "traceid", "ts":
		return true
	default:
		return false
	}
}

func normalizeQuery(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return raw
	}
	assert.That(values != nil, "parsed query values must not be nil")
	for key := range values {
		if isDynamicQueryParam(key) {
			delete(values, key)
			continue
		}
		sort.Strings(values[key])
	}
	encoded := values.Encode()
	assert.That(len(values) > 0 || encoded == "", "empty query map must encode to empty string")
	return encoded
}

func canonicalBody(contentType string, body []byte) (kind string, canonical []byte) {
	if len(bytes.TrimSpace(body)) == 0 {
		assert.That(len(bytes.TrimSpace(body)) == 0, "empty body must have no non-space bytes")
		return "empty", nil
	}
	if !looksJSON(contentType, body) || len(body) > maxJSONBodyBytes {
		return "opaque", body
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	assert.That(dec != nil, "JSON decoder must not be nil")
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "opaque", body
	}
	canonical, err := json.Marshal(stripDynamicJSON(value))
	if err != nil {
		return "opaque", body
	}
	assert.That(len(canonical) > 0, "canonical JSON body must not be empty")
	return "json", canonical
}

func looksJSON(contentType string, body []byte) bool {
	if contentType != "" {
		mediaType, params, err := mime.ParseMediaType(contentType)
		if err == nil {
			assert.That(params != nil, "parsed media type params must not be nil")
			mediaType = strings.ToLower(mediaType)
			if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
				return true
			}
		}
	}
	trimmed := bytes.TrimSpace(body)
	assert.That(len(trimmed) <= len(body), "trimmed body must not exceed original length")
	isJSONStart := len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
	assert.That(!isJSONStart || len(trimmed) > 0, "JSON delimiter requires non-empty body")
	return isJSONStart
}

func stripDynamicJSON(value any) any {
	assert.That(maxStripJSONNodes > 0, "JSON node bound must be positive")
	stack := appendCompositeJSON(nil, value)
	visited := 0
	for len(stack) > 0 && visited < maxStripJSONNodes {
		top := len(stack) - 1
		cur := stack[top]
		stack = stack[:top]
		visited++
		switch typed := cur.(type) {
		case map[string]any:
			stack = stripDynamicJSONMap(typed, stack)
		case []any:
			for _, child := range typed {
				stack = appendCompositeJSON(stack, child)
			}
		}
	}
	assert.That(visited <= maxStripJSONNodes, "JSON traversal must respect node bound")
	assert.That(len(stack) <= maxStripJSONNodes, "JSON traversal stack must stay bounded")
	return value
}

func stripDynamicJSONMap(m map[string]any, stack []any) []any {
	assert.That(m != nil, "JSON object map must not be nil")
	for key, child := range m {
		if isDynamicJSONKey(key) {
			delete(m, key)
			continue
		}
		stack = appendCompositeJSON(stack, child)
	}
	assert.That(len(stack) <= maxStripJSONNodes, "JSON traversal stack must stay bounded")
	return stack
}

func appendCompositeJSON(stack []any, value any) []any {
	assert.That(len(stack) <= maxStripJSONNodes, "JSON stack must not exceed node bound")
	if len(stack) >= maxStripJSONNodes {
		return stack
	}
	switch value.(type) {
	case map[string]any, []any:
		stack = append(stack, value)
	}
	assert.That(len(stack) <= maxStripJSONNodes, "JSON stack must remain bounded after append")
	return stack
}

func looksLikeLogin(status int, location string, body []byte) bool {
	location = strings.ToLower(location)
	if location != "" {
		for _, marker := range []string{"login", "signin", "sign-in", "auth", "session"} {
			if strings.Contains(location, marker) {
				return true
			}
		}
	}
	if status != http.StatusOK {
		return false
	}
	if len(body) > maxLoginBodyScan {
		body = body[:maxLoginBodyScan]
	}
	assert.That(len(body) <= maxLoginBodyScan, "login body scan must stay within 64 KiB cap")
	assert.That(status == http.StatusOK, "login body check runs only on HTTP 200")
	text := strings.ToLower(string(body))
	for _, marker := range []string{
		"please log in",
		"please login",
		"not logged in",
		"sign in to continue",
		"authentication required",
		"unauthorized",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func splitRaw(raw string) (head, body string) {
	crlf := strings.Index(raw, "\r\n\r\n")
	lf := strings.Index(raw, "\n\n")
	switch {
	case crlf >= 0 && (lf < 0 || crlf <= lf):
		head, body = raw[:crlf], raw[crlf+4:]
	case lf >= 0:
		head, body = raw[:lf], raw[lf+2:]
	default:
		head, body = raw, ""
	}
	assert.That(len(head) <= len(raw), "split head must not exceed raw length")
	assert.That(len(body) <= len(raw), "split body must not exceed raw length")
	return head, body
}

func splitHead(head string) []string {
	head = strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(head, "\n")
	assert.That(!strings.Contains(head, "\r\n"), "normalized head must not contain CRLF")
	assert.That(len(lines) >= 1, "split head must produce at least one line")
	return lines
}

func parseHeaders(lines []string) http.Header {
	headers := make(http.Header)
	assert.That(headers != nil, "header map must be initialized")
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		headers.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	assert.That(len(headers) <= len(lines), "parsed headers must not exceed line count")
	return headers
}

func parseTarget(target, hostHeader string) (host, path, rawQuery string, err error) {
	if target == "*" {
		host = strings.ToLower(strings.TrimSpace(hostHeader))
		assert.That(host == strings.ToLower(strings.TrimSpace(host)), "wildcard host must be normalized")
		return host, "*", "", nil
	}
	var parsed *url.URL
	if strings.Contains(target, "://") {
		parsed, err = url.Parse(target)
	} else {
		parsed, err = url.ParseRequestURI(target)
	}
	if err != nil {
		return "", "", "", fmt.Errorf("parse request target: %w", err)
	}
	host = parsed.Host
	if host == "" {
		host = hostHeader
	}
	host = strings.ToLower(strings.TrimSpace(host))
	path = parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	assert.That(path != "", "parsed request path must not be empty")
	assert.That(host == strings.ToLower(strings.TrimSpace(host)), "parsed host must be normalized")
	return host, path, parsed.RawQuery, nil
}

func parseStatusLine(line string) (int, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return 0, fmt.Errorf("malformed status line %q", line)
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil || status < 100 || status > 599 {
		return 0, fmt.Errorf("malformed status code in %q", line)
	}
	assert.That(len(fields) >= 2, "valid status line must have at least two fields")
	assert.That(status >= 100 && status <= 599, "parsed HTTP status must be in [100,599]")
	return status, nil
}

func looksTruncated(body string) bool {
	if len(body) < 64 {
		return false
	}
	tail := body[max(0, len(body)-truncatedTailSize):]
	assert.That(len(tail) <= truncatedTailSize, "truncation check tail must not exceed tail size")
	assert.That(len(tail) <= len(body), "truncation check tail must not exceed body length")
	return strings.Contains(tail, "[truncated] @blob sha256:")
}
