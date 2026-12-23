package refusal

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/infrashift/lantern/internal/assert"
)

// maxLine is the longest response line that the transport examines. A longer
// line passes through unread, and the refusal then has no category.
const maxLine = 4 << 20

// Transport reads the request-id header and the stop_details field of each
// response whose request context has a capture. The response bytes do not
// change.
type Transport struct {
	Base http.RoundTripper
}

// RoundTrip sends the request with the base transport.
func (t Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	assert.That(req != nil, "the request must not be nil")
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	c := captureFrom(req.Context())
	if err != nil || resp == nil || c == nil {
		return resp, err
	}
	c.setRequestID(resp.Header.Get("request-id"))
	if resp.Body != nil {
		resp.Body = &scanner{body: resp.Body, capture: c}
	}
	return resp, nil
}

// scanner passes the body through and examines each complete line.
type scanner struct {
	body     io.ReadCloser
	capture  *Capture
	line     []byte
	skipping bool
}

func (s *scanner) Read(p []byte) (int, error) {
	assert.That(s.body != nil, "the body must not be nil")
	n, err := s.body.Read(p)
	s.feed(p[:n])
	if err == io.EOF {
		s.examine()
	}
	return n, err
}

func (s *scanner) Close() error {
	assert.That(s.body != nil, "the body must not be nil")
	return s.body.Close()
}

func (s *scanner) feed(chunk []byte) {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			s.add(chunk)
			return
		}
		s.add(chunk[:i])
		s.examine()
		chunk = chunk[i+1:]
	}
}

func (s *scanner) add(part []byte) {
	if s.skipping {
		return
	}
	if len(s.line)+len(part) > maxLine {
		s.line, s.skipping = s.line[:0], true
		return
	}
	s.line = append(s.line, part...)
	assert.That(len(s.line) <= maxLine, "a line stays within maxLine")
}

// examine reads the stop details from the current line, then starts a new line.
func (s *scanner) examine() {
	assert.That(s.capture != nil, "a scanner has a capture")
	line := bytes.TrimSpace(s.line)
	s.line, s.skipping = s.line[:0], false
	if !bytes.Contains(line, []byte(`"stop_details"`)) {
		return
	}
	line = bytes.TrimPrefix(line, []byte("data:"))
	var msg struct {
		StopDetails *details `json:"stop_details"`
		Delta       struct {
			StopDetails *details `json:"stop_details"`
		} `json:"delta"`
	}
	if json.Unmarshal(bytes.TrimSpace(line), &msg) != nil {
		return
	}
	d := msg.StopDetails
	if d == nil {
		d = msg.Delta.StopDetails
	}
	if d != nil && d.Type == StopReason {
		s.capture.setDetails(d.Category, d.Explanation)
	}
}

type details struct {
	Type        string `json:"type"`
	Category    string `json:"category"`
	Explanation string `json:"explanation"`
}
