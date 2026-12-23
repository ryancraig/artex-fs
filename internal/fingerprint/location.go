package fingerprint

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const maxPathSegments = 256

// idSegmentRe matches a path segment that identifies one object: a number, a
// UUID, or a long hexadecimal value.
var idSegmentRe = regexp.MustCompile(`^(?:[0-9]+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,})$`) // semscope: allow(NASA-P10-06) compiled regexp constant

// Location is the structured position of a finding. It mirrors the CUE
// definition #FindingLocation. Its fields do not depend on the words of a model.
type Location struct {
	Weakness  string `json:"weakness,omitempty"`
	Target    string `json:"target,omitempty"`
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	Parameter string `json:"parameter,omitempty"`
}

// Scan reads a location from a JSON column.
func (l *Location) Scan(src any) error {
	assert.That(l != nil, "location must not be nil")
	*l = Location{}
	var raw []byte
	switch v := src.(type) {
	case nil:
		return nil
	case []byte:
		raw = v
	case string:
		raw = []byte(v)
	default:
		return fmt.Errorf("a finding location cannot have the column type %T", src)
	}
	if err := json.Unmarshal(raw, l); err != nil {
		return fmt.Errorf("read the finding location: %w", err)
	}
	assert.That(len(raw) > 0, "a JSON column must have text")
	return nil
}

// key returns the text that identifies the location. The result is empty when
// the location is not exact enough to identify one weakness.
func (l Location) key() string {
	weakness := strings.ToLower(strings.TrimSpace(l.Weakness))
	target := normalizeTarget(l.Target)
	path := pathTemplate(l.Path)
	parameter := strings.ToLower(strings.TrimSpace(l.Parameter))
	if weakness == "" || target == "" {
		return ""
	}
	if l.Path == "" && parameter == "" && !hostPortRe.MatchString(target) {
		return ""
	}
	out := strings.Join([]string{"location", weakness, target, strings.ToUpper(strings.TrimSpace(l.Method)), path, parameter}, "|")
	assert.That(strings.Contains(out, weakness), "a location key must have the weakness")
	assert.That(strings.Contains(out, target), "a location key must have the target")
	return out
}

// normalizeTarget changes a host to lower case and removes the default web port.
func normalizeTarget(target string) string {
	out := strings.ToLower(strings.TrimSpace(target))
	if strings.Count(out, ":") == 1 {
		out = strings.TrimSuffix(strings.TrimSuffix(out, ":443"), ":80")
	}
	assert.That(len(out) <= len(target), "a normalized target cannot be longer")
	assert.That(out == strings.ToLower(out), "a normalized target must be in lower case")
	return out
}

// pathTemplate replaces each object identifier in a path with {id}, so that
// /orders/17 and /orders/42 are the same location.
func pathTemplate(path string) string {
	path = strings.SplitN(path, "?", 2)[0]
	segments := strings.SplitN(normalizePath(path), "/", maxPathSegments)
	for i, segment := range segments {
		if idSegmentRe.MatchString(segment) {
			segments[i] = "{id}"
		}
	}
	out := strings.Join(segments, "/")
	assert.That(len(segments) <= maxPathSegments, "a path has too many segments")
	assert.That(out == "" || strings.HasPrefix(out, "/"), "a path must start with a slash")
	return out
}
