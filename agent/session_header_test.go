package agent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/transcript"
)

// fakeRT records the request it saw and returns a minimal 200 response.
type fakeRT struct{ seen *http.Request }

func (f *fakeRT) RoundTrip(req *http.Request) (*http.Response, error) {
	f.seen = req
	return &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

func newSessionHeaderReq(ctx context.Context, t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.example.com/v1/messages", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	return req
}

func TestSessionHeaderInjectedFromContext(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base, sessionHeaderKey: "x-session-id"}
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	resp, err := rt.RoundTrip(newSessionHeaderReq(ctx, t))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	closeRespBody(t, resp)
	if got := base.seen.Header.Get("x-session-id"); got != "conv-42" {
		t.Fatalf("x-session-id = %q, want conv-42", got)
	}
}

func TestSessionHeaderSkippedWhenKeyEmpty(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base}
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	resp, err := rt.RoundTrip(newSessionHeaderReq(ctx, t))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	closeRespBody(t, resp)
	// When no key exists, the transport adds no session header.
	if got := base.seen.Header.Get("x-session-id"); got != "" {
		t.Fatalf("unexpected session header %q with empty key", got)
	}
}

func TestSessionHeaderSkippedWhenNoSessionID(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base, sessionHeaderKey: "x-session-id"}
	// Context carries no session ID when transcript save is off.
	resp, err := rt.RoundTrip(newSessionHeaderReq(context.Background(), t))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	closeRespBody(t, resp)
	if got := base.seen.Header.Get("x-session-id"); got != "" {
		t.Fatalf("x-session-id = %q, want empty when no session id on context", got)
	}
}
