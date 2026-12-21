package agent

import (
	"context"
	"strings"
	"testing"
)

func TestRenderSystemOverrideAndFallback(t *testing.T) {
	baseCtx := context.Background()
	if got := renderSystem(baseCtx, "planner", "DEFAULT", PlannerVars{Goal: "g"}); !strings.HasPrefix(got, "DEFAULT") || !strings.Contains(got, "UNTRUSTED_OUTPUT") {
		t.Fatalf("no override should give default plus untrusted boundary, got %q", got)
	}

	ctx := WithRuntimeHooks(baseCtx, &testRuntimeHooks{
		prompts: map[string]string{"planner": "goal:{{.Goal}} scope:{{.Scope}}"},
	})
	if got := renderSystem(ctx, "planner", "DEFAULT", PlannerVars{Goal: "take X", Scope: "*.x.com"}); !strings.HasPrefix(got, "goal:take X scope:*.x.com") || !strings.Contains(got, "UNTRUSTED_OUTPUT") {
		t.Fatalf("override render: %q", got)
	}

	badCtx := WithRuntimeHooks(baseCtx, &testRuntimeHooks{defaultPrompt: "{{.NotInCatalog}}"})
	if got := renderSystem(badCtx, "planner", "DEFAULT", PlannerVars{Goal: "x"}); !strings.HasPrefix(got, "DEFAULT") || !strings.Contains(got, "UNTRUSTED_OUTPUT") {
		t.Fatalf("bad var should fall back to default, got %q", got)
	}

	planCtx := WithRuntimeHooks(baseCtx, &testRuntimeHooks{defaultPrompt: "PLANNER {{.Goal}}"})
	got := plannerSystem(planCtx, "take X", "/data", "/data")
	if !strings.HasPrefix(got, "PLANNER take X") {
		t.Fatalf("plannerSystem body not honored: %q", got)
	}
	if !strings.Contains(got, "Intermediate artifact output rules") || !strings.Contains(got, "/data") {
		t.Fatalf("plannerSystem missing code-owned artifact tail: %q", got)
	}

	workerCtx := WithRuntimeHooks(baseCtx, &testRuntimeHooks{
		defaultPrompt: "{{if .ProxyAddr}}via proxy {{.ProxyAddr}}{{else}}manual{{end}}",
	})
	recording := workerSystem(workerCtx, "127.0.0.1:8080", "/ca.pem", "/data") + workerArtifactSpec("/data")
	if !strings.HasPrefix(recording, "via proxy 127.0.0.1:8080") {
		t.Fatalf("worker proxy branch body: %q", recording)
	}
	if !strings.Contains(recording, "traffic_search") {
		t.Fatalf("worker while recording should inject trafficTool: %q", recording)
	}
	if strings.Contains(recording, "traffic_refs") {
		t.Fatalf("worker bypassed shared optional evidence policy: %q", recording)
	}
	if !strings.Contains(recording, "Intermediate artifact output rules") {
		t.Fatalf("worker missing artifact tail: %q", recording)
	}
	egressOnly := workerSystem(workerCtx, "127.0.0.1:8080", "", "/data")
	if !strings.HasPrefix(egressOnly, "via proxy 127.0.0.1:8080") {
		t.Fatalf("worker egress-only branch body: %q", egressOnly)
	}
	if strings.Contains(egressOnly, "traffic_search") {
		t.Fatalf("worker without recording must NOT inject trafficTool: %q", egressOnly)
	}
	noProxy := workerSystem(workerCtx, "", "", "/data")
	if !strings.HasPrefix(noProxy, "manual") {
		t.Fatalf("worker no-proxy branch body: %q", noProxy)
	}
	if strings.Contains(noProxy, "traffic_search") {
		t.Fatalf("worker without proxy must NOT inject trafficTool: %q", noProxy)
	}
}
