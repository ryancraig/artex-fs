package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// autoCacheField is the top-level field that turns on the automatic prompt
// cache. The API puts a cache breakpoint on the last block that it can cache.
// It moves the breakpoint forward as the conversation grows. The model library
// puts a breakpoint only on the system prompt. Without this field, each turn
// of an agent loop pays the full input price for the whole history.
const autoCacheField = `"cache_control":{"type":"ephemeral"},`

// isClaudeModel reports whether model is a Claude model. Only these get the
// automatic cache: a gateway for another model can refuse the field.
func isClaudeModel(model string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(model)), "claude-")
}

// autoCacheTransport adds autoCacheField to each Messages API request body.
type autoCacheTransport struct {
	base http.RoundTripper
}

// RoundTrip sends a copy of the request with the field added. A request that
// it cannot change goes out as it is.
func (t autoCacheTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	assert.That(req != nil && t.base != nil, "request and base transport must not be nil")
	if req.Method != http.MethodPost || !strings.HasSuffix(req.URL.Path, "/v1/messages") || req.Body == nil {
		return t.base.RoundTrip(req)
	}
	body, err := io.ReadAll(req.Body)
	if closeErr := req.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	body = withAutoCache(body)
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.GetBody = func() (io.ReadCloser, error) { // semscope: allow(NASA-P10-09) http.Request.GetBody needs a function
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	return t.base.RoundTrip(out)
}

// withAutoCache returns body with autoCacheField as its first field. It
// returns body unchanged when body is not a JSON object with fields, or when
// it already has a top-level cache_control field.
func withAutoCache(body []byte) []byte {
	var top struct {
		CacheControl json.RawMessage `json:"cache_control"`
	}
	if json.Unmarshal(body, &top) != nil || top.CacheControl != nil {
		return body
	}
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	rest := bytes.TrimLeft(trimmed[1:], " \t\r\n")
	if len(rest) == 0 || rest[0] == '}' {
		return body
	}
	out := make([]byte, 0, len(trimmed)+len(autoCacheField))
	out = append(out, '{')
	out = append(out, autoCacheField...)
	out = append(out, trimmed[1:]...)
	assert.That(len(out) == len(trimmed)+len(autoCacheField), "the body grows by the field only")
	return out
}
