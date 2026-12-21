package toolguard

import (
	"bytes"
	"io"

	"github.com/infrashift/lantern/internal/assert"
)

// outputCapture keeps the first limit bytes and discards overflow.
// With a streaming sink, it forwards that bounded prefix directly to stream.
type outputCapture struct {
	buf       bytes.Buffer
	writer    io.Writer
	remaining int
	truncated bool
}

func newOutputCapture(limit int, stream io.Writer) *outputCapture {
	assert.That(limit >= 0, "capture limit must be non-negative")
	c := &outputCapture{writer: stream, remaining: limit}
	if stream == nil {
		c.writer = &c.buf
	}
	assert.That(c.writer != nil, "capture writer must not be nil")
	return c
}

func (c *outputCapture) Write(p []byte) (int, error) {
	assert.That(c != nil && c.writer != nil, "outputCapture must be initialized")
	assert.That(c.remaining >= 0, "remaining capture capacity must be non-negative")
	n := min(c.remaining, len(p))
	if n > 0 {
		if _, err := c.writer.Write(p[:n]); err != nil {
			return 0, err
		}
		c.remaining -= n
	}
	c.truncated = c.truncated || n < len(p)
	assert.That(c.remaining >= 0, "remaining capture capacity must stay non-negative")
	return len(p), nil
}

func (c *outputCapture) output() string {
	assert.That(c != nil, "outputCapture must not be nil")
	assert.That(c.remaining >= 0, "outputCapture remaining must be non-negative")
	return c.buf.String()
}
