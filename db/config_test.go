package db

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// TestPoolProfilesOrder verifies failover chain order and exclusions.
// Keyless and excluded profiles stay out, and the rest sort by highest priority.
// The test leaves is_default untouched on the shared dev database.
func TestPoolProfilesOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	mk := func(name string, priority int, exclude bool, key string) int64 {
		id, saveErr := d.SaveProfile(&LLMProfile{
			Name: name, Format: "openai", Model: "m", APIKey: key,
			Priority: priority, PoolExclude: exclude,
		})
		if saveErr != nil {
			t.Fatal(saveErr)
		}
		t.Cleanup(func() { cleanupExec(d, `DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}
	lo := mk("t-pool-lo", 1, false, "k1")
	hi := mk("t-pool-hi", 9, false, "k2")
	mk("t-pool-excluded", 99, true, "k3") // excluded despite the top priority
	mk("t-pool-nokey", 50, false, "")     // no key → cannot serve anything

	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, p := range chain {
		switch p.Name {
		case "t-pool-lo", "t-pool-hi":
			got = append(got, p.ID)
		case "t-pool-excluded":
			t.Fatal("pool_exclude profile entered the failover chain")
		case "t-pool-nokey":
			t.Fatal("keyless profile entered the failover chain")
		}
	}
	if len(got) != 2 || got[0] != hi || got[1] != lo {
		t.Fatalf("chain order = %v, want [hi=%d lo=%d]", got, hi, lo)
	}
}

func TestDeleteProfileContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var d DB
	if err := d.DeleteProfileContext(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteProfileContext error=%v, want context cancellation", err)
	}
}

func assertProfileStoreFlow(t *testing.T, d *DB) {
	t.Helper()
	pid, err := d.SaveProfile(&LLMProfile{Name: "t-default", Format: "openai", Model: "gpt-x", APIKey: "secret123"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(d, `DELETE FROM llm_profiles WHERE id=$1`, pid) })
	if err = d.SetActiveProfile(pid); err != nil {
		t.Fatal(err)
	}
	if err = d.DeleteProfile(pid); !errors.Is(err, ErrActiveLLMProfileDelete) {
		t.Fatalf("deleting active profile error=%v, want %v", err, ErrActiveLLMProfileDelete)
	}
	act, err := d.ActiveProfile()
	if err != nil || act == nil || act.APIKey != "secret123" {
		t.Fatalf("active profile/key: %+v err=%v", act, err)
	}
	list, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.ID != pid {
			continue
		}
		b := mustMarshalJSON(t, p)
		if len(b) == 0 || contains(string(b), "secret123") {
			t.Fatalf("api key leaked in list json: %s", b)
		}
		if p.APIKeyHint != "…t123" {
			t.Fatalf("hint want …t123, got %q", p.APIKeyHint)
		}
	}
}

func assertPromptStoreFlow(t *testing.T, d *DB, agentID int64) {
	t.Helper()
	v1, err := d.SavePrompt(agentID, "You are the Planner {{.Goal}}", "init", "test")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := d.SavePrompt(agentID, "You are the Planner v2 {{.Goal}} {{.Scope}}", "edit", "test")
	if err != nil || v2 != v1+1 {
		t.Fatalf("version increment: %d -> %d err=%v", v1, v2, err)
	}
	cur, err := d.CurrentPrompt(agentID)
	if err != nil || cur != "You are the Planner v2 {{.Goal}} {{.Scope}}" {
		t.Fatalf("current prompt wrong: %q err=%v", cur, err)
	}
	vers, err := d.ListPromptVersions(agentID)
	if err != nil || len(vers) < 2 {
		t.Fatalf("want >=2 versions, got %d err=%v", len(vers), err)
	}
	pv, err := d.PromptVars(agentID)
	if err != nil || len(pv) < 2 {
		t.Fatalf("planner catalog want >=2 vars, got %d err=%v", len(pv), err)
	}
	cleanupExec(d, `DELETE FROM agent_prompts WHERE agent_id=$1`, agentID)
	cleanupExec(d, `UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, agentID)
}

func assertVisibilityStoreFlow(t *testing.T, d *DB, agentID int64) {
	t.Helper()
	cleanupExec(d, `DELETE FROM mcp_servers WHERE name = 't-gh'`)
	mid, err := d.SaveMCP(&MCPServer{Name: "t-gh", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["server-github"]`), Env: json.RawMessage(`{"GITHUB_TOKEN":"x"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	cleanupExec(d, `DELETE FROM agent_visibility WHERE agent_id = $1 AND resource_kind = 'mcp'`, agentID)
	if err = d.ToggleVisibility(agentID, "mcp", mid, true); err != nil {
		t.Fatal(err)
	}
	if err = d.SetAgentSkillVisibility(agentID, nil); err != nil {
		t.Fatal(err)
	}
	if err = d.ToggleSkillVisibility(agentID, "t-skill", true); err != nil {
		t.Fatal(err)
	}
	vm, err := d.AgentVisible(agentID, "mcp")
	if err != nil || len(vm) != 1 || vm[0] != mid {
		t.Fatalf("agent visible mcp: %+v err=%v", vm, err)
	}
	ra, err := d.ResourceAgents("mcp", mid)
	if err != nil || len(ra) != 1 || ra[0] != agentID {
		t.Fatalf("resource agents: %+v err=%v", ra, err)
	}
	if err = d.ToggleVisibility(agentID, "mcp", mid, false); err != nil {
		t.Fatal(err)
	}
	vm2, err := d.AgentVisible(agentID, "mcp")
	if err != nil || len(vm2) != 0 {
		t.Fatalf("after toggle off: %+v err=%v", vm2, err)
	}
	names, err := d.AgentSkillNames(agentID)
	if err != nil || len(names) != 1 || names[0] != "t-skill" {
		t.Fatalf("agent visible skills: %+v err=%v", names, err)
	}
	if err = d.DeleteSkillVisibility("t-skill"); err != nil {
		t.Fatal(err)
	}
	names2, err := d.AgentSkillNames(agentID)
	if err != nil || len(names2) != 0 {
		t.Fatalf("skill visibility should be cleared on delete: %+v err=%v", names2, err)
	}
	if err = d.DeleteMCP(mid); err != nil {
		t.Fatal(err)
	}
}

func TestConfigStores(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	assertProfileStoreFlow(t, d)
	ag, err := d.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent: %v", err)
	}
	assertPromptStoreFlow(t, d, ag.ID)
	assertVisibilityStoreFlow(t, d, ag.ID)
}

func TestJevProfileCannotBeActivatedOrAgentBound(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)
	id, err := d.SaveProfile(&LLMProfile{Name: "t-jev-only", Format: "jev", Model: "jev-latest", APIKey: "jev-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(d, `DELETE FROM llm_profiles WHERE id=$1`, id) })
	if err := d.SetActiveProfile(id); !errors.Is(err, ErrJevProfileJudgeOnly) {
		t.Fatalf("activate Jev error=%v, want %v", err, ErrJevProfileJudgeOnly)
	}
	if err := d.SetAgentLLMProfile("planner", &id); !errors.Is(err, ErrJevProfileJudgeOnly) {
		t.Fatalf("bind Jev error=%v, want %v", err, ErrJevProfileJudgeOnly)
	}
}

func TestJevProfileCannotBeSavedAsDefault(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)
	if _, err := d.SaveProfile(&LLMProfile{Name: "t-jev-default", Format: "jev", Model: "jev-latest", APIKey: "jev-key", IsDefault: true}); !errors.Is(err, ErrJevProfileJudgeOnly) {
		t.Fatalf("SaveProfile Jev default error=%v, want %v", err, ErrJevProfileJudgeOnly)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
