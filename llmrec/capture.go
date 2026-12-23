package llmrec

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/infrashift/lantern/internal/assert"
)

type captureContextKey struct{}

// Capture stores the raw wire request and response bodies of one LLM call.
type Capture struct {
	mu       sync.Mutex
	request  string
	attempts []*attempt
}

type attempt struct {
	status int
	body   strings.Builder
}

// NewCapture returns a context with a fresh Capture and the Capture itself.
func NewCapture(ctx context.Context) (context.Context, *Capture) {
	assert.That(ctx != nil, "context must not be nil")
	c := &Capture{}
	out := context.WithValue(ctx, captureContextKey{}, c)
	assert.That(out != nil && c != nil, "capture and context must be non-nil")
	return out, c
}

// CaptureFrom returns the Capture attached to ctx, or nil when absent.
func CaptureFrom(ctx context.Context) *Capture {
	if ctx == nil {
		return nil
	}
	c, ok := ctx.Value(captureContextKey{}).(*Capture)
	if !ok {
		return nil
	}
	assert.That(ctx != nil, "context remains non-nil")
	assert.That(ok, "type assertion must succeed when returning capture")
	return c
}

// SetRequest stores the first sent request body for this Capture.
func (c *Capture) SetRequest(body string) {
	if c == nil || body == "" {
		return
	}
	assert.That(body != "", "request body must not be empty")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.request == "" {
		c.request = body
	}
	assert.That(c.request != "", "stored request body must not be empty")
}

// TeeResponse opens a new HTTP try and mirrors reads from rc into the Capture.
func (c *Capture) TeeResponse(status int, rc io.ReadCloser) io.ReadCloser {
	if c == nil || rc == nil {
		return rc
	}
	assert.That(status >= 0, "HTTP status must be non-negative")
	a := &attempt{status: status}
	c.mu.Lock()
	c.attempts = append(c.attempts, a)
	c.mu.Unlock()
	assert.That(a != nil, "attempt must not be nil")
	return &teeBody{rc: rc, c: c, a: a}
}

// RawRequest returns the captured request body, or an empty string.
func (c *Capture) RawRequest() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.request
	assert.That(out == c.request, "raw request snapshot mismatch")
	assert.That(c != nil, "capture remains non-nil")
	return out
}

// RawResponse returns the captured response bytes across all attempts.
func (c *Capture) RawResponse() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch len(c.attempts) {
	case 0:
		return ""
	case 1:
		return c.attempts[0].body.String()
	}
	assert.That(len(c.attempts) > 1, "multi-attempt formatting requires more than one attempt")
	var b strings.Builder
	for i, a := range c.attempts {
		if _, err := fmt.Fprintf(&b, "===== attempt %d/%d — HTTP %d =====\n", i+1, len(c.attempts), a.status); err != nil {
			return ""
		}
		body := a.body.String()
		b.WriteString(body)
		if !strings.HasSuffix(body, "\n") {
			b.WriteByte('\n')
		}
	}
	out := b.String()
	assert.That(out != "", "multi-attempt raw response must not be empty")
	return out
}

// RoundTrip holds one HTTP round trip status code and response body.
type RoundTrip struct {
	Status int
	Body   string
}

// RoundTrips returns every recorded HTTP round trip in order.
func (c *Capture) RoundTrips() []RoundTrip {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]RoundTrip, 0, len(c.attempts))
	for _, a := range c.attempts {
		out = append(out, RoundTrip{Status: a.status, Body: a.body.String()})
	}
	assert.That(len(out) == len(c.attempts), "round trip slice length mismatch")
	assert.That(c != nil, "capture remains non-nil")
	return out
}

type teeBody struct {
	rc io.ReadCloser
	c  *Capture
	a  *attempt
}

func (t *teeBody) Read(p []byte) (int, error) {
	assert.That(t != nil && t.rc != nil, "teeBody reader must not be nil")
	n, err := t.rc.Read(p)
	if n > 0 {
		t.c.mu.Lock()
		t.a.body.Write(p[:n])
		t.c.mu.Unlock()
	}
	assert.That(n >= 0 && n <= len(p), "read byte count out of bounds")
	return n, err
}

func (t *teeBody) Close() error {
	assert.That(t != nil && t.rc != nil, "teeBody reader must not be nil")
	err := t.rc.Close()
	assert.That(t.rc != nil, "inner reader remains non-nil")
	return err
}
