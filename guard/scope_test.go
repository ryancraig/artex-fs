package guard

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func TestScopeEnforcerDefaultDeniesMetadataAndEnforcesAllowlist(t *testing.T) {
	enforcer, err := ParseScopePolicy([]byte(`{
		"allowed_hosts": ["sfd-gateway", "sfd-gitd"],
		"allowed_ports": [2222, 8443, 9464]
	}`))
	if err != nil {
		t.Fatalf("ParseScopePolicy failed: %v", err)
	}

	if reason := enforcer.CheckTarget("169.254.169.254", 80); reason == "" {
		t.Fatalf("expected cloud metadata IP to be denied by default")
	}
	if reason := enforcer.CheckTarget("sfd-gateway", 8443); reason != "" {
		t.Fatalf("expected sfd-gateway:8443 allowed, got %q", reason)
	}
	if reason := enforcer.CheckTarget("sfd-gateway", 9999); reason == "" {
		t.Fatalf("expected port 9999 to be denied")
	}
	if reason := enforcer.CheckTarget("evil.example", 8443); reason == "" {
		t.Fatalf("expected out-of-scope host to be denied")
	}

	blocked, reason := enforcer.CheckToolInput("Bash", []byte(`{"command":"curl -s http://169.254.169.254/latest/meta-data/"}`))
	if !blocked || reason == "" {
		t.Fatalf("expected Bash metadata request blocked")
	}
	blocked, reason = enforcer.CheckToolInput("Bash", []byte(`{"command":"ssh -p 2222 git@sfd-gitd"}`))
	if blocked {
		t.Fatalf("expected allowed ssh command permitted, got %q", reason)
	}
}

func TestGuardPreToolUseEnforcesScopePolicy(t *testing.T) {
	enforcer, err := ParseScopePolicy([]byte(`{
		"allowed_hosts": ["sfd-gateway"],
		"allowed_ports": [8443]
	}`))
	if err != nil {
		t.Fatalf("ParseScopePolicy: %v", err)
	}
	g := New()
	g.SetScopeEnforcer(enforcer)

	denied := g.preToolUse(context.Background(), hook.Event{
		ToolName: "Bash",
		Input:    json.RawMessage(`{"command":"curl https://evil.example:8443/health"}`),
	})
	if denied.Decision != "block" {
		t.Fatalf("expected block for out-of-scope host, got %+v", denied)
	}

	allowed := g.preToolUse(context.Background(), hook.Event{
		ToolName: "Bash",
		Input:    json.RawMessage(`{"command":"curl https://sfd-gateway:8443/health"}`),
	})
	if allowed.Decision == "block" {
		t.Fatalf("expected allow for in-scope host, got %+v", allowed)
	}
}

func TestGuardFailsClosedOnInvalidScopePolicyEnv(t *testing.T) {
	t.Setenv(envScopePolicyPath, "/nonexistent/scope-policy.json")
	g := New()
	res := g.preToolUse(context.Background(), hook.Event{
		ToolName: "Bash",
		Input:    json.RawMessage(`{"command":"echo ok"}`),
	})
	if res.Decision != "block" {
		t.Fatalf("expected fail-closed block when LANTERN_SCOPE_POLICY fails to load, got %+v", res)
	}
}

func TestRepositorySSHadowForgeScopePolicyValid(t *testing.T) {
	t.Setenv(envScopePolicyPath, filepath.Join("..", "policy", "sshadowforge-scope.json"))
	enforcer, err := LoadScopePolicyFromEnv()
	if err != nil {
		t.Fatalf("LoadScopePolicyFromEnv on repo policy failed: %v", err)
	}
	if enforcer == nil {
		t.Fatal("expected non-nil enforcer")
	}
	if reason := enforcer.CheckTarget("sfd-gitd", 2222); reason != "" {
		t.Fatalf("expected sfd-gitd:2222 allowed, got %q", reason)
	}
	if reason := enforcer.CheckTarget("169.254.169.254", 80); reason == "" {
		t.Fatal("expected metadata IP denied")
	}
}
