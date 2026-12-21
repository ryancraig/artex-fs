package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

// maxFileBodyBytes is the limit for a request that has file text or a large
// list. It agrees with the limit of the validator.
const maxFileBodyBytes = 16 << 20

func requireJSONContentType(r *http.Request) error {
	assert.That(r != nil, "request must not be nil")
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return errors.New("invalid Content-Type header")
	}
	if !strings.EqualFold(mediaType, "application/json") {
		return errors.New("Content-Type must be application/json")
	}
	assert.That(mediaType != "", "parsed media type must not be empty")
	return nil
}

// decodeBody reads a JSON body of maxBytes at most, compares it with a closed
// CUE definition, and then stores it in out. An unknown field is an error.
func decodeBody(w http.ResponseWriter, r *http.Request, maxBytes int64, definition string, out any) error {
	body, err := readBody(w, r, maxBytes)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return errors.New("request body must not be empty")
	}
	return verifyBody(definition, body, out)
}

// decodeOptionalBody is decodeBody for a request that can have no body. Then
// out does not change.
func decodeOptionalBody(w http.ResponseWriter, r *http.Request, maxBytes int64, definition string, out any) error {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	body, err := readBody(w, r, maxBytes)
	if err != nil || len(body) == 0 {
		return err
	}
	return verifyBody(definition, body, out)
}

func readBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	assert.That(maxBytes > 0 && maxBytes <= maxFileBodyBytes, "body limit is out of range")
	assert.That(r.Body != nil, "server requests always have a body")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, nil
	}
	return body, requireJSONContentType(r)
}

func verifyBody(definition string, body []byte, out any) error {
	assert.That(definition != "" && out != nil, "definition and output must be set")
	assert.That(len(body) > 0, "body must not be empty")
	v, err := cueschema.Shared()
	if err != nil {
		return fmt.Errorf("schema validator unavailable: %w", err)
	}
	if err := v.Verify(definition, body, nil); err != nil {
		return err
	}
	// The contract refuses each unknown field first. An unknown field here shows
	// that the contract and the Go type differ.
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode request body: %w", err)
	}
	return nil
}

// bodyErrorStatus returns 413 for a body that is too large, or 400.
func bodyErrorStatus(err error) int {
	assert.That(err != nil, "body error must not be nil")
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}
