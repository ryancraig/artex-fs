package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func verifyFindingWorkflowForRole(ctx context.Context, t *testing.T, ts *ToolSet, role string, on bool) {
	t.Helper()
	out, def, cleanup := AugmentTools(ctx, role, []actool.CoreTool{ts.addFinding(), ts.addHint()})
	cleanup.Cleanup()
	system, _ := deferredSystem("USER CUSTOM PROMPT", def)
	if !strings.HasPrefix(system[0], "USER CUSTOM PROMPT") {
		t.Fatal("custom prompt replaced")
	}
	if strings.Contains(system[0], "traffic_refs") != on {
		t.Fatalf("%s: guidance ignored switch: %v", role, on)
	}
	if on && (!strings.Contains(system[0], "TCP") || !strings.Contains(system[0], "evidence_hint_id")) {
		t.Fatal("missing optional/handoff contract")
	}
	if on && (!strings.Contains(system[0], "not a list row number") || !strings.Contains(system[0], "full ID")) {
		t.Fatal("missing stable traffic ID handoff contract")
	}
	for _, tool := range out {
		if !strings.HasPrefix(tool.Description(), "CUSTOM DESCRIPTION") {
			t.Fatal("custom description replaced")
		}
		verifyFindingToolSchema(t, tool, role, on)
	}
}

func verifyFindingToolSchema(t *testing.T, tool actool.CoreTool, role string, on bool) {
	t.Helper()
	raw := mustMarshalJSON(t, tool.InputSchema())
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	props := mustAsMap(t, schema["properties"])
	if (props["traffic_refs"] != nil) != on {
		t.Fatalf("%s: binding schema ignored switch", role)
	}
	if tool.Name() != "add_hint" {
		return
	}
	hints := mustAsMap(t, props["hints"])
	items := mustAsMap(t, hints["items"])
	nested := mustAsMap(t, items["properties"])
	if (nested["traffic_refs"] != nil) != on {
		t.Fatal("nested hint schema ignored switch")
	}
}

func TestFindingWorkflowSharedAssemblyAndSwitch(t *testing.T) {
	on := false
	hooks := &testRuntimeHooks{
		trafficBinding: &on,
		decorateDesc:   "CUSTOM DESCRIPTION",
	}
	ctx := WithRuntimeHooks(t.Context(), hooks)
	ts := NewToolSet(nil, "fixture")
	for _, role := range []string{"worker", "planner", "mainagent", "auto", "pentest", "custom-agent"} {
		for _, enabled := range []bool{false, true, false} {
			on = enabled
			verifyFindingWorkflowForRole(ctx, t, ts, role, on)
		}
	}
	on = true
	hooks.dropAllResolved = true
	out, def, cleanup := AugmentTools(ctx, "planner", []actool.CoreTool{ts.addFinding()})
	defer cleanup.Cleanup()
	if len(out) != 0 || def.FindingGuidance != "" {
		t.Fatal("reintroduced disabled tool or its guidance")
	}
}
