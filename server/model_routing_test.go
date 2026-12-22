package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

func TestModelRoutingPicksProfiles(t *testing.T) {
	m := proxyTestManager(t)
	task, err := m.CreateTask("routing task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(context.Background(), task.ID, DeleteTaskOptions{}) })
	s := newAdmissionTestServer(m, nil)
	s.taskAgents = map[string]*taskAgentBundle{}
	low, err := m.pg.SaveProfile(&db.LLMProfile{Name: "routing low cost", Format: "anthropic", Model: "claude-haiku-5-5", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(low) })

	// With no routing file, nothing changes.
	t.Setenv("LANTERN_MODEL_ROUTING", "")
	if w, err := s.workerForTier(task, "recon"); w != nil || err != nil {
		t.Fatalf("no routing: %v %v", w, err)
	}
	if pin := (&taskLLMRuntime{s: s, taskID: task.ID, routeKind: routeCompaction}).profilePin(); pin != nil {
		t.Fatalf("no routing gave the pin %d", *pin)
	}
	fallback := int64(99)
	if got := s.routedTitleProfile(&fallback); got != &fallback {
		t.Fatal("no routing changed the title profile")
	}

	path := filepath.Join(t.TempDir(), "routing.json")
	body := `{"tiers":{"recon":"routing low cost","verify":"no such profile"},"compaction":"routing low cost","titles":"routing low cost"}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LANTERN_MODEL_ROUTING", path)
	recon, err := s.workerForTier(task, "recon")
	if err != nil || recon == nil {
		t.Fatalf("recon worker: %v %v", recon, err)
	}
	if again, _ := s.workerForTier(task, "recon"); again != recon {
		t.Error("the worker of a profile is not reused")
	}
	if w, err := s.workerForTier(task, "exploit"); w != nil || err != nil {
		t.Errorf("a tier with no entry: %v %v", w, err)
	}
	if _, err := s.workerForTier(task, "verify"); err == nil {
		t.Error("a missing profile name gave no error")
	}
	if pin := (&taskLLMRuntime{s: s, taskID: task.ID, routeKind: routeCompaction}).profilePin(); pin == nil || *pin != low {
		t.Errorf("the compaction pin: %v", pin)
	}
	if got := s.routedTitleProfile(&fallback); got == nil || *got != low {
		t.Errorf("the title profile: %v", got)
	}
	if id, err := s.taskTitleProfile(); err != nil || id != low {
		t.Errorf("the task title profile: %d %v", id, err)
	}

	// The engine runs a tiered intent on the routed worker and keeps the slot's worker for the rest.
	s.engine.SetTierWorkerResolver(s.workerForTier)
	slotWorker := new(agent.Worker)
	tiered := &db.Node{ID: 1, Payload: []byte(`{"summary":"map the site","tier":"recon"}`)}
	plain := &db.Node{ID: 2, Payload: []byte(`{"summary":"map the site"}`)}
	broken := &db.Node{ID: 3, Payload: []byte(`{"summary":"confirm","tier":"verify"}`)}
	if s.engine.workerForTier(task, tiered, slotWorker) != recon {
		t.Error("the tiered intent did not get the routed worker")
	}
	if s.engine.workerForTier(task, plain, slotWorker) != slotWorker || s.engine.workerForTier(task, broken, slotWorker) != slotWorker {
		t.Error("an intent with no usable route did not keep the slot's worker")
	}
}
