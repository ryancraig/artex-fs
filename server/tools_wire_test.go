package server

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

func names(tools []actool.CoreTool) map[string]actool.CoreTool {
	m := map[string]actool.CoreTool{}
	for _, t := range tools {
		m[t.Name()] = t
	}
	return m
}

// TestWireTools verifies end-to-end against the live dev PG. wireTools seeds the
// catalog. ToolResolve keeps record_fact for worker but drops it for planner (not
// bound). An edited description + injected default flow through.
func TestWireTools(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// t.Cleanup runs the restore below first, then this close.
	t.Cleanup(func() { checkCleanup(t, "close database", pg.Close()) })

	seedTools(pg)
	hooks := newServerRuntimeHooks(pg, "", "", nil, nil, nil)
	// Do not let the interactive shell change the Bash tool. If the worker agent has
	// interactive_shell=true in the DB, ToolResolve appends a note to
	// Bash's description. Disable that for this test so the undecorated
	// pass-through assertion holds regardless of DB state.
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")

	// The seed step populated the catalog.
	rf, err := pg.GetTool("record_fact")
	if err != nil || rf == nil {
		t.Fatalf("record_fact not seeded: %v", err)
	}

	// Build a base as the worker does: its domain tools + defaults, resolved for
	// "worker" then for "planner".
	ts := agent.NewToolSet(nil, "")
	base := append(ts.WorkerTools(), actool.DefaultTools()...)
	ctx := context.Background()

	worker := names(hooks.ResolveTools(ctx, "worker", base))
	if _, ok := worker["record_fact"]; !ok {
		t.Error("worker lost record_fact")
	}
	// SDK generic tools aren't seeded → ToolResolve passes them through unchanged
	// (same object, original description — not decorated). No startup prune touches
	// non-catalog rows, so future user-defined custom tools survive too.
	if bash, ok := worker["Bash"]; !ok {
		t.Error("worker lost Bash (should pass through)")
	} else if bash.Description() != actool.NewBash().Description() {
		t.Error("Bash should pass through undecorated, but description changed")
	}
	// planner is not bound to record_fact → ResolveTools drops it from a base that contains it.
	planner := names(hooks.ResolveTools(ctx, "planner", base))
	if _, ok := planner["record_fact"]; ok {
		t.Error("planner should not get record_fact (not bound)")
	}

	// Edit description + add a default to a scalar param, then verify that the resolved
	// worker tool reflects both. Restore from code default on cleanup.
	restoreAgents := mustJSON(t, rf.Agents)
	t.Cleanup(func() {
		checkCleanup(t, "restore record_fact", pg.UpsertToolForce(rf.Key, rf.Description, rf.Schema, restoreAgents))
	})
	var schema map[string]any
	if decodeErr := json.Unmarshal(rf.Schema, &schema); decodeErr != nil {
		t.Fatalf("decode record_fact schema: %v", decodeErr)
	}
	if props, ok := schema["properties"].(map[string]any); ok {
		if conf, ok := props["confidence"].(map[string]any); ok {
			conf["default"] = "inferred"
		}
	}
	edited := mustJSON(t, schema)
	if err := pg.UpdateTool(rf.Key, "EDITED DESC", edited, mustJSON(t, []string{"worker"}), true); err != nil {
		t.Fatal(err)
	}

	worker2 := names(hooks.ResolveTools(ctx, "worker", base))
	got := worker2["record_fact"]
	if got == nil {
		t.Fatal("record_fact missing after edit")
	}
	if got.Description() != "EDITED DESC" {
		t.Errorf("description = %q, want EDITED DESC", got.Description())
	}
	// Default value: omit `confidence` → handler input must carry the default.
	// We can't run the real handler (nil store), but InputSchema must show the default.
	sc := got.InputSchema()
	props := g3As[map[string]any](t, sc["properties"], "schema properties")
	conf := g3As[map[string]any](t, props["confidence"], "confidence schema")
	if conf["default"] != "inferred" {
		t.Errorf("confidence.default = %v, want inferred", conf["default"])
	}
}

// mustJSON returns the JSON of v, or stops the test.
func mustJSON(t testing.TB, v any) json.RawMessage {
	t.Helper()
	return mustMarshal(t, v)
}
