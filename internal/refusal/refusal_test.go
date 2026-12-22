package refusal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const sseRefusal = "event: message_start\n" +
	`data: {"type":"message_start","message":{"usage":{"input_tokens":10}}}` + "\n\n" +
	"event: message_delta\n" +
	`data: {"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber","explanation":"declined"}},"usage":{"output_tokens":0}}` + "\n\n" +
	"event: message_stop\n" + `data: {"type":"message_stop"}` + "\n\n"

// oneByte returns one byte for each read, to split each line across reads.
type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func roundTrip(t *testing.T, body, header string, split bool) (captured *Capture, read string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if header != "" {
			w.Header().Set("request-id", header)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	ctx, c := WithCapture(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Transport{}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	var r io.Reader = resp.Body
	if split {
		r = oneByte{resp.Body}
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return c, string(got)
}

func TestTransportReadsAStreamedRefusal(t *testing.T) {
	for _, split := range []bool{false, true} {
		c, got := roundTrip(t, sseRefusal, "req_abc", split)
		if got != sseRefusal {
			t.Fatalf("the body changed: %q", got)
		}
		e := c.Error("claude-sonnet-5-5")
		if e.Category != "cyber" || e.Explanation != "declined" || e.RequestID != "req_abc" {
			t.Fatalf("split=%v: %+v", split, e)
		}
	}
}

func TestTransportReadsAJSONRefusal(t *testing.T) {
	body := `{"id":"m","content":[],"stop_reason":"refusal","stop_details":{"type":"refusal","category":null,"explanation":null}}`
	c, _ := roundTrip(t, body, "req_x", false)
	if e := c.Error("m"); e.Category != "" || e.RequestID != "req_x" {
		t.Fatalf("%+v", e)
	}
	body = `{"id":"m","content":[],"stop_reason":"refusal","stop_details":{"type":"refusal","category":"bio","explanation":"no"}}`
	if c, _ = roundTrip(t, body, "", false); c.Error("m").Category != "bio" {
		t.Fatalf("%+v", c.Error("m"))
	}
}

func TestTransportIgnoresOtherResponses(t *testing.T) {
	c, _ := roundTrip(t, `{"stop_reason":"end_turn","stop_details":null}`+"\n", "", false)
	if e := c.Error("m"); e.Category != "" || e.Explanation != "" {
		t.Fatalf("%+v", e)
	}
	long := `data: {"delta":{"stop_details":{"type":"refusal","category":"cyber"}},"pad":"` + strings.Repeat("x", maxLine) + "\"}\n"
	c, got := roundTrip(t, long, "", false)
	if got != long || c.Error("m").Category != "" {
		t.Fatal("a line over the limit must pass through unread")
	}
}

func TestTransportWithoutCapture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, sseRefusal); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Transport{}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestErrorIsFoundThroughWrapping(t *testing.T) {
	e := &Error{Model: "m", Category: "cyber", RequestID: "req_1"}
	wrapped := fmt.Errorf("stream: %w", e)
	if !Is(wrapped) || From(wrapped) != e || Is(errors.New("other")) || Is(nil) {
		t.Fatal("Is and From must follow the wrapping")
	}
	if msg := e.Error(); !strings.Contains(msg, "cyber") || !strings.Contains(msg, "req_1") {
		t.Fatalf("message %q", msg)
	}
	if msg := (&Error{Model: "m"}).Error(); !strings.Contains(msg, "category none") {
		t.Fatalf("message %q", msg)
	}
}
