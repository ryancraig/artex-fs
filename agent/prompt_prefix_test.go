package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
)

func workerTailFor(runDir string, intent *db.Node) string {
	return workerArtifactSpec(runDir) + renderIntentTask(intent) + "\n\nStart executing the intent above: do only it, produce only facts, assets and findings, and stop when done."
}

func TestWorkerSystemHasNoPerIntentData(t *testing.T) {
	ctx := context.Background()
	a := workerSystem(ctx, "127.0.0.1:8080", "/ca.pem", "/data")
	b := workerSystem(ctx, "127.0.0.1:8080", "/ca.pem", "/data")
	if a != b {
		t.Fatalf("worker system body not deterministic across builds")
	}
	if strings.Contains(a, "/data/tasks/") {
		t.Fatalf("worker system body must not carry the per-intent run dir: %q", a)
	}
}

func TestWorkerSystemPrefixStableAcrossIntents(t *testing.T) {
	ctx := context.Background()
	def := DeferredInfo{
		FindingGuidance: "\n\nFINDING GUIDANCE",
		Deferred:        []string{"mcp__b__x", "mcp__a__y"},
		GlobalNames:     []string{"mcp__b__x", "mcp__a__y"},
	}
	base := workerSystem(ctx, "127.0.0.1:8080", "/ca.pem", "/data")
	i1 := &db.Node{ID: 11, Payload: json.RawMessage(`{"summary":"probe login"}`)}
	i2 := &db.Node{ID: 22, Payload: json.RawMessage(`{"summary":"probe upload"}`)}
	s1, b1 := deferredSystemWithTail(base, workerTailFor("/data/tasks/1/i11", i1), def)
	s2, b2 := deferredSystemWithTail(base, workerTailFor("/data/tasks/1/i22", i2), def)

	if len(s1) != 3 || len(s2) != 3 {
		t.Fatalf("want [body, deferred block, intent tail], got %d and %d segments", len(s1), len(s2))
	}
	if !reflect.DeepEqual(s1[:2], s2[:2]) {
		t.Fatalf("static segments differ between intents")
	}
	if s1[2] == s2[2] {
		t.Fatalf("intent tails should differ")
	}
	if b1 != 2 || b2 != 2 {
		t.Fatalf("boundary should split static prefix from intent tail, got %d/%d", b1, b2)
	}
	for _, seg := range s1[:2] {
		if strings.Contains(seg, "/data/tasks/1/i11") || strings.Contains(seg, "probe login") {
			t.Fatalf("per-intent data leaked into static prefix: %q", seg)
		}
	}
	if !strings.Contains(s1[2], "/data/tasks/1/i11") || !strings.Contains(s1[2], "probe login") || !strings.Contains(s1[2], "Intent id: 11") {
		t.Fatalf("intent tail missing per-intent content: %q", s1[2])
	}
}

func TestDeferredSystemWithTailEmptyTailMatchesDeferredSystem(t *testing.T) {
	def := DeferredInfo{GlobalNames: []string{"mcp__a__y"}}
	got, gb := deferredSystemWithTail("SYS", "", def)
	want, wb := deferredSystem("SYS", def)
	if !reflect.DeepEqual(got, want) || gb != wb {
		t.Fatalf("empty tail changed output: %v,%d vs %v,%d", got, gb, want, wb)
	}
	// With no deferred block, the boundary still splits the static prompt from
	// the tail, so workers with different intents share the cached prefix.
	got, gb = deferredSystemWithTail("SYS", "TAIL", DeferredInfo{})
	if !reflect.DeepEqual(got, []string{"SYS", "TAIL"}) || gb != 1 {
		t.Fatalf("no deferred block: got %v,%d", got, gb)
	}
}
