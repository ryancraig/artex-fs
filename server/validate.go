package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	cueschema "github.com/infrashift/lantern/internal/schema"
)

func (s *Server) schemaValidator() (*cueschema.Validator, error) {
	if s.validator != nil {
		return s.validator, nil
	}
	v, err := cueschema.New()
	if err != nil {
		return nil, err
	}
	s.validator = v
	return v, nil
}

func requireJSONContentType(r *http.Request) error {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return fmt.Errorf("invalid Content-Type header")
	}
	if !strings.EqualFold(mediaType, "application/json") {
		return fmt.Errorf("Content-Type must be application/json")
	}
	return nil
}

// decodeValidatedJSON caps the body, checks JSON Content-Type, verifies the
// payload against the closed CUE definition, and decodes it into out.
func (s *Server) decodeValidatedJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, definition string, out any) error {
	if err := requireJSONContentType(r); err != nil {
		return err
	}
	if maxBytes <= 0 {
		maxBytes = defaultAPIMaxBodyBytes
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return fmt.Errorf("request body exceeds %d bytes", maxBytes)
		}
		return fmt.Errorf("read request body: %w", err)
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return fmt.Errorf("request body must not be empty")
	}
	v, err := s.schemaValidator()
	if err != nil {
		return fmt.Errorf("schema validator unavailable: %w", err)
	}
	if err := v.Verify(definition, body, out); err != nil {
		return err
	}
	return nil
}
