package agent

import (
	"fmt"
	"strings"
	"sync"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

// envModelRoutingPath names the model routing file.
const envModelRoutingPath = "LANTERN_MODEL_ROUTING"

// ModelRouting mirrors CUE #ModelRouting. Each value is the name of an LLM
// profile, and an empty value keeps the usual choice of profile.
type ModelRouting struct {
	Tiers struct {
		Recon   string `json:"recon"`
		Exploit string `json:"exploit"`
		Verify  string `json:"verify"`
	} `json:"tiers"`
	Compaction string `json:"compaction"`
	Titles     string `json:"titles"`
	// Agents maps the key of an agent, such as reporter, to the profile of its
	// conversations.
	Agents map[string]string `json:"agents"`
}

// ParseModelRouting checks raw JSON against CUE #ModelRouting. No content gives no routing.
func ParseModelRouting(raw []byte) (ModelRouting, error) {
	if strings.TrimSpace(string(raw)) == "" {
		raw = []byte("{}")
	}
	v, err := cueschema.Shared()
	if err != nil {
		return ModelRouting{}, err
	}
	var r ModelRouting
	if err := v.Verify("#ModelRouting", raw, &r); err != nil {
		return ModelRouting{}, err
	}
	assert.That(len(raw) > 0, "the routing has content")
	return r, nil
}

// AgentProfile returns the profile name for the conversations of the agent
// with key, or "".
func (r ModelRouting) AgentProfile(key string) string {
	if key == "" {
		return ""
	}
	return r.Agents[key]
}

// TierProfile returns the profile name for an intent tier, or "".
func (r ModelRouting) TierProfile(tier string) string {
	switch tier {
	case "recon":
		return r.Tiers.Recon
	case "exploit":
		return r.Tiers.Exploit
	case "verify":
		return r.Tiers.Verify
	}
	return ""
}

// RoutingSource reads the LANTERN_MODEL_ROUTING file again when the file
// changes. The zero value is ready to use.
type RoutingSource struct {
	file    policyFile
	mu      sync.Mutex
	parsed  bool
	routing ModelRouting
	err     error
}

// Load returns the current model routing.
func (s *RoutingSource) Load() (ModelRouting, error) {
	assert.That(s != nil, "routing source must not be nil")
	raw, changed, err := s.file.read(envModelRoutingPath)
	if err != nil {
		return ModelRouting{}, fmt.Errorf("model routing: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if changed || !s.parsed {
		s.routing, s.err = ParseModelRouting(raw)
		s.parsed = true
	}
	assert.That(s.parsed, "the source holds a parsed routing")
	return s.routing, s.err
}

// IntentTier returns the tier in the payload of intent, or "".
func IntentTier(intent *db.Node) string {
	if intent == nil {
		return ""
	}
	tier, ok := unmarshalPayloadMap(intent.Payload)["tier"].(string)
	if !ok {
		return ""
	}
	assert.That(tier != "", "a stored tier is not empty")
	return tier
}
