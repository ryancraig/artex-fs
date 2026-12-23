package server

import (
	"context"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
)

// TestChatUnavailableReasonDistinguishesStates pins the message that the operator sees
// to the actual configuration state. The message for no configuration must differ from
// the message for a configuration that is not active, so the user knows what to do.
func TestChatUnavailableReasonDistinguishesStates(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// The cleanups below use the database, so the close must run after them.
	t.Cleanup(func() { closeManagerForTest(t, m) })
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td, BuildInfo{})

	// Start from a clean profile table; other tests in the shared DB may have left rows.
	existing, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles: %v", err)
	}
	for _, p := range existing {
		if p.IsDefault {
			// The store cannot delete the active profile directly, so clear the flag first.
			g3Exec(t, m.pg, `UPDATE llm_profiles SET is_default=false WHERE id=$1`, p.ID)
		}
		if delErr := m.pg.DeleteProfile(p.ID); delErr != nil {
			t.Fatalf("DeleteProfile %d: %v", p.ID, delErr)
		}
	}

	if reason := s.chatUnavailableReason(); !strings.Contains(reason, "no LLM configured yet") {
		t.Fatalf("no-profile reason=%q, want no LLM configured yet", reason)
	}

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "p1", Format: "anthropic", Model: "claude-x", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		g3Exec(t, m.pg, `UPDATE llm_profiles SET is_default=false WHERE id=$1`, id)
		checkCleanup(t, "delete profile", m.pg.DeleteProfile(id))
	})

	// Profile exists but is not activated.
	if reason := s.chatUnavailableReason(); !strings.Contains(reason, "no active LLM") {
		t.Fatalf("inactive reason=%q, want no active LLM", reason)
	}

	// After the profile becomes active, the reason no longer says that the config is absent or inactive.
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	if reason := s.chatUnavailableReason(); strings.Contains(reason, "no LLM configured yet") || strings.Contains(reason, "no active LLM") {
		t.Fatalf("active reason=%q should not report missing/inactive", reason)
	}
}

// TestResolveChatAgentHonoursConversationProfile guards against the reported bug.
// A conversation that picked a valid profile must resolve a chat agent even when
// NO global profile is active. Then the send precheck does not reject it with
// "LLM not configured".
func TestResolveChatAgentHonoursConversationProfile(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// The cleanups below use the database, so the close must run after them.
	t.Cleanup(func() { closeManagerForTest(t, m) })
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td, BuildInfo{})

	// Force the global fallback to nil, so a non-nil result can ONLY come from the
	// conversation's own profile. The user had this problem (no usable global config).
	// This step also isolates the fix from the env of the test host.
	s.cfgMu.Lock()
	s.chatAgent = nil
	s.cfgMu.Unlock()

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "conv-pick", Format: "anthropic", Model: "claude-x", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "delete profile", m.pg.DeleteProfile(id)) })

	// A conversation that pinned this profile resolves a chat agent despite the
	// nil global fallback; without the fix the send precheck rejected it outright.
	conv := &db.Conversation{AgentKey: "mainagent", LLMProfileID: &id}
	if s.resolveChatAgent(conv) == nil {
		t.Fatalf("resolveChatAgent(conversation with valid profile) = nil; global fallback wrongly gates the pick")
	}

	// With neither a pick nor a global fallback there is genuinely nothing to run.
	if s.resolveChatAgent(&db.Conversation{AgentKey: "mainagent"}) != nil {
		t.Fatalf("resolveChatAgent with neither pick nor global config should be nil")
	}
}
