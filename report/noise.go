package report

import (
	"slices"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

// NoiseRule mirrors CUE #NoiseRule.
type NoiseRule struct {
	Severity    string   `json:"severity"`
	MaxPOELevel int      `json:"max_poe_level"`
	Weaknesses  []string `json:"weaknesses,omitempty"`
}

// NoiseFloor mirrors CUE #NoiseFloor. A finding that agrees with one of its
// rules is in the report, but it does not fail the gate.
type NoiseFloor struct {
	Rules []NoiseRule `json:"rules"`
}

// ParseNoiseFloor compares raw JSON with CUE #NoiseFloor. Empty input gives the
// default rules of the contract.
func ParseNoiseFloor(raw []byte) (*NoiseFloor, error) {
	if strings.TrimSpace(string(raw)) == "" {
		raw = []byte("{}")
	}
	v, err := cueschema.Shared()
	if err != nil {
		return nil, err
	}
	assert.That(v != nil, "CUE schema validator must not be nil")
	n := &NoiseFloor{}
	if err := v.Verify("#NoiseFloor", raw, n); err != nil {
		return nil, err
	}
	assert.That(n.Rules != nil, "noise rules must have a value")
	return n, nil
}

// Matches reports whether a finding is below the noise floor. A critical or high
// finding is never below it.
func (n *NoiseFloor) Matches(severity string, poeLevel int, weakness string) bool {
	if n == nil {
		return false
	}
	severity = strings.ToLower(strings.TrimSpace(severity))
	if severity != "medium" && severity != "low" {
		return false
	}
	for _, r := range n.Rules {
		assert.That(r.Severity == "medium" || r.Severity == "low", "a noise rule cannot apply to a serious finding")
		if r.Severity != severity || poeLevel > r.MaxPOELevel {
			continue
		}
		if len(r.Weaknesses) == 0 || slices.Contains(r.Weaknesses, weakness) {
			return true
		}
	}
	assert.That(poeLevel >= 0, "proof level must not be negative")
	return false
}
