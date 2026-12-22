package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/infrashift/lantern/db"
)

func TestModelRoutingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routing.json")
	if err := os.WriteFile(path, []byte(`{"tiers":{"recon":"low cost"},"compaction":"low cost"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envModelRoutingPath, path)
	var src RoutingSource
	r, err := src.Load()
	if err != nil {
		t.Fatal(err)
	}
	if r.TierProfile("recon") != "low cost" || r.TierProfile("exploit") != "" || r.TierProfile("other") != "" || r.Compaction != "low cost" || r.Titles != "" {
		t.Errorf("routing: %+v", r)
	}
	agents, err := ParseModelRouting([]byte(`{"agents":{"reporter":"low cost","asset_mapper":"other"}}`))
	if err != nil || agents.AgentProfile("reporter") != "low cost" || agents.AgentProfile("asset_mapper") != "other" ||
		agents.AgentProfile("planner") != "" || agents.AgentProfile("") != "" {
		t.Errorf("agent routes: %+v %v", agents, err)
	}
	for _, bad := range []string{`{"tiers":{"scan":"x"}}`, `{"titles":""}`, `{"titles":1}`, `{"other":"x"}`,
		`{"agents":{"bad key":"x"}}`, `{"agents":{"reporter":""}}`, `{"agents":["reporter"]}`} {
		if _, parseErr := ParseModelRouting([]byte(bad)); parseErr == nil {
			t.Errorf("ParseModelRouting accepted %s", bad)
		}
	}
	t.Setenv(envModelRoutingPath, "")
	if r, err = src.Load(); err != nil || r.Compaction != "" {
		t.Errorf("with no file there is no routing: %+v %v", r, err)
	}
}

func TestIntentTier(t *testing.T) {
	if got := IntentTier(&db.Node{Payload: []byte(`{"summary":"s","tier":"verify"}`)}); got != "verify" {
		t.Errorf("tier %q", got)
	}
	if IntentTier(&db.Node{Payload: []byte(`{"summary":"s"}`)}) != "" || IntentTier(nil) != "" {
		t.Error("an intent with no tier")
	}
}
