package server

import (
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
	t.Cleanup(func() { g1CleanupDeleteTask(t, m, task.ID) })
	s := newAdmissionTestServer(m, nil)
	s.taskAgents = map[string]*taskAgentBundle{}
	low, err := m.pg.SaveProfile(&db.LLMProfile{Name: "routing low cost", Format: "anthropic", Model: "claude-haiku-5-5", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "delete profile", m.pg.DeleteProfile(low)) })

	// With no routing file, nothing changes.
	t.Setenv("LANTERN_MODEL_ROUTING", "")
	fallback := int64(99)
	checkNoModelRouting(t, s, task, &fallback)

	path := filepath.Join(t.TempDir(), "routing.json")
	body := `{"tiers":{"recon":"routing low cost","verify":"no such profile"},"compaction":"routing low cost","titles":"routing low cost",` +
		`"agents":{"reporter":"routing low cost","asset_mapper":"no such profile"}}`
	if writeErr := os.WriteFile(path, []byte(body), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	t.Setenv("LANTERN_MODEL_ROUTING", path)
	recon, err := s.workerForTier(task, "recon")
	if err != nil || recon == nil {
		t.Fatalf("recon worker: %v %v", recon, err)
	}
	if again, againErr := s.workerForTier(task, "recon"); againErr != nil || again != recon {
		t.Errorf("the worker of a profile is not reused: %v", againErr)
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
	checkAgentRoutes(t, s, low)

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

// checkAgentRoutes checks the profile of the conversations of an agent. The
// pin of a conversation comes before the route. A route to a profile that does
// not exist, or no route, gives the usual profile.
func checkAgentRoutes(t *testing.T, s *Server, low int64) {
	t.Helper()
	if got := s.conversationProfile("reporter", nil); got == nil || *got != low {
		t.Errorf("the reporter route: %v", got)
	}
	pin := int64(77)
	if got := s.conversationProfile("reporter", &pin); got == nil || *got != pin {
		t.Errorf("the pin of a conversation: %v", got)
	}
	if got := s.conversationProfile("asset_mapper", nil); got != nil {
		t.Errorf("a route to a missing profile: %v", *got)
	}
	if got := s.conversationProfile("main", nil); got != nil {
		t.Errorf("an agent with no route: %v", *got)
	}
}

// checkNoModelRouting checks that with no routing file, no tier gets a
// worker, compaction gets no pin and the title profile does not change.
func checkNoModelRouting(t *testing.T, s *Server, task *Task, fallback *int64) {
	t.Helper()
	if w, workerErr := s.workerForTier(task, "recon"); w != nil || workerErr != nil {
		t.Fatalf("no routing: %v %v", w, workerErr)
	}
	if pin := (&taskLLMRuntime{s: s, taskID: task.ID, routeKind: routeCompaction}).profilePin(); pin != nil {
		t.Fatalf("no routing gave the pin %d", *pin)
	}
	if got := s.routedTitleProfile(fallback); got != fallback {
		t.Fatal("no routing changed the title profile")
	}
	if got := s.conversationProfile("reporter", nil); got != nil {
		t.Fatalf("no routing gave the reporter the profile %d", *got)
	}
}
