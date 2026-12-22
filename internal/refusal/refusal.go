// Package refusal reports a request that a Claude model declined.
//
// A declined request is a 200 response with the stop reason "refusal". The
// stop_details field gives a category and a text that tells why, and the
// request-id header gives the ID of the request. The model library of Lantern
// does not keep them. So an HTTP transport reads them from the response, and
// the provider changes the refusal into an Error.
//
// Lantern does not send a declined request again: the same conversation gets
// the same answer, and each try costs money.
package refusal

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/infrashift/lantern/internal/assert"
)

// StopReason is the stop reason of a declined request.
const StopReason = "refusal"

// Error is a request that a model declined.
type Error struct {
	Model       string
	Category    string // cyber, bio, reasoning_extraction and others; empty when the API gave none
	Explanation string
	RequestID   string
}

func (e *Error) Error() string {
	assert.That(e != nil, "a refusal error must not be nil")
	category := e.Category
	if category == "" {
		category = "none"
	}
	msg := fmt.Sprintf("the model %s declined the request (refusal category %s, request id %s)", e.Model, category, e.RequestID)
	assert.That(msg != "", "the message must not be empty")
	return msg
}

// From returns the refusal in err, or nil.
func From(err error) *Error {
	var target *Error
	if errors.As(err, &target) {
		return target
	}
	assert.That(target == nil, "no refusal was found")
	return nil
}

// Is reports whether err holds a refusal.
func Is(err error) bool {
	return From(err) != nil
}

// Capture holds the details of one response. The transport fills it in.
type Capture struct {
	mu          sync.Mutex
	category    string
	explanation string
	requestID   string
}

func (c *Capture) setRequestID(id string) {
	assert.That(c != nil, "the capture must not be nil")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requestID = strings.TrimSpace(id)
}

func (c *Capture) setDetails(category, explanation string) {
	assert.That(c != nil, "the capture must not be nil")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.category, c.explanation = category, explanation
}

// Error returns the refusal of model with the details that the transport read.
func (c *Capture) Error(model string) *Error {
	assert.That(c != nil, "the capture must not be nil")
	c.mu.Lock()
	defer c.mu.Unlock()
	return &Error{Model: model, Category: c.category, Explanation: c.explanation, RequestID: c.requestID}
}

type captureKey struct{}

// WithCapture returns a context whose HTTP responses fill in the returned capture.
func WithCapture(ctx context.Context) (context.Context, *Capture) {
	assert.That(ctx != nil, "the context must not be nil")
	c := &Capture{}
	out := context.WithValue(ctx, captureKey{}, c)
	assert.That(out != nil, "the context must not be nil")
	return out, c
}

func captureFrom(ctx context.Context) *Capture {
	assert.That(ctx != nil, "the context must not be nil")
	c, ok := ctx.Value(captureKey{}).(*Capture)
	if !ok {
		return nil
	}
	return c
}
