package db

import (
	"encoding/json"
	"log"
	"testing"
)

func cleanupDeleteCustomTool(d *DB, key string) {
	if err := d.DeleteCustomTool(key); err != nil {
		log.Printf("[db-test] cleanup delete custom tool %s: %v", key, err)
	}
}

func assertCustomToolListed(t *testing.T, d *DB, key string) {
	t.Helper()
	customs, err := d.ListCustomTools()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range customs {
		if c.Key == key {
			if c.System {
				t.Fatal("custom tool should have system=false")
			}
			return
		}
	}
	t.Fatal("created tool not in ListCustomTools")
}

// TestCustomToolCRUD verifies create, list, update, and delete on custom tools.
func TestCustomToolCRUD(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	key := "ct_test_tool"
	cleanupDeleteCustomTool(d, key)

	in := &Tool{
		Key:         key,
		Description: "test",
		Schema:      json.RawMessage(`{"type":"object","properties":{"x":{"type":"string"}}}`),
		Agents:      []string{"worker"},
		Enabled:     true,
		Kind:        "script",
		Exec:        json.RawMessage(`{"code":"print(1)"}`),
		Deferred:    true,
	}
	if err = d.CreateCustomTool(in); err != nil {
		t.Fatalf("create: %v", err)
	}
	t.Cleanup(func() { cleanupDeleteCustomTool(d, key) })

	got, err := d.GetTool(key)
	if err != nil || got == nil {
		t.Fatalf("get after create: %v (nil=%v)", err, got == nil)
	}
	if got.System || got.Kind != "script" || !got.Deferred || len(got.Agents) != 1 {
		t.Fatalf("unexpected row: %+v", got)
	}
	assertCustomToolListed(t, d, key)

	in.Kind = "command"
	in.Exec = json.RawMessage(`{"command":"echo hi"}`)
	in.Enabled = false
	in.Agents = []string{"worker", "planner"}
	in.Deferred = false
	if err = d.UpdateCustomTool(in); err != nil {
		t.Fatalf("update: %v", err)
	}
	got2, err := d.GetTool(key)
	if err != nil {
		t.Fatal(err)
	}
	if got2.Kind != "command" || got2.Enabled || got2.Deferred || len(got2.Agents) != 2 {
		t.Fatalf("update not applied: %+v", got2)
	}

	if err = d.DeleteCustomTool(key); err != nil {
		t.Fatalf("delete: %v", err)
	}
	g, err := d.GetTool(key)
	if err != nil {
		t.Fatal(err)
	}
	if g != nil {
		t.Fatal("tool still present after delete")
	}
}
