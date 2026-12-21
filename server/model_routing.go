package server

import (
	"errors"
	"fmt"
	"log"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/internal/assert"
)

// Kinds of work that the model routing names, other than intent tiers.
const (
	routeCompaction = "compaction"
	routeTitles     = "titles"
)

// routedProfileID returns the LLM profile that LANTERN_MODEL_ROUTING names for
// kind, which is an intent tier, routeCompaction or routeTitles. It returns
// false when the routing names no profile for kind.
func (s *Server) routedProfileID(kind string) (id int64, found bool, err error) {
	assert.That(s != nil && kind != "", "server and kind must be set")
	r, err := s.routing.Load()
	if err != nil {
		return 0, false, err
	}
	name := r.TierProfile(kind)
	switch kind {
	case routeCompaction:
		name = r.Compaction
	case routeTitles:
		name = r.Titles
	}
	if name == "" {
		return 0, false, nil
	}
	if s.m == nil || s.m.pg == nil {
		return 0, false, errors.New("model routing needs the database")
	}
	id, err = s.m.pg.ProfileIDByName(name)
	if err != nil {
		return 0, false, err
	}
	if id == 0 {
		return 0, false, fmt.Errorf("model routing: no LLM profile has the name %q", name)
	}
	assert.That(id > 0, "a routed profile has an ID")
	return id, true, nil
}

// workerForTier returns the worker of the LLM profile for an intent tier, or
// nil when the model routing names no profile for the tier.
func (s *Server) workerForTier(t *Task, tier string) (*agent.Worker, error) {
	assert.That(t != nil && tier != "", "a tier route has a task and a tier")
	id, ok, err := s.routedProfileID(tier)
	if err != nil || !ok {
		return nil, err
	}
	return s.workerForTaskSlot(t, WorkerSlot{ProfileID: id})
}

// routedTitleProfile returns the titles profile of the model routing, or fallback.
func (s *Server) routedTitleProfile(fallback *int64) *int64 {
	assert.That(s != nil, "server must not be nil")
	id, ok, err := s.routedProfileID(routeTitles)
	if err != nil {
		log.Printf("[auto-title] %v; the title uses the usual profile", err)
	}
	if !ok {
		return fallback
	}
	return &id
}

// taskTitleProfile returns the profile that writes a task title: the titles
// profile of the model routing, else the active profile. It returns 0 when
// there is neither.
func (s *Server) taskTitleProfile() (int64, error) {
	if id := s.routedTitleProfile(nil); id != nil {
		return *id, nil
	}
	active, err := s.m.pg.ActiveProfile()
	if err != nil || active == nil {
		return 0, err
	}
	assert.That(active.ID > 0, "the active profile has an ID")
	return active.ID, nil
}

// profilePin returns the profile that this runtime must use: its pin, or the
// profile that the model routing names for its kind of work. It returns nil
// when the runtime uses the usual order of profiles.
func (r *taskLLMRuntime) profilePin() *int64 {
	assert.That(r != nil && r.s != nil, "a runtime has a server")
	if r.pinProfileID != nil || r.routeKind == "" {
		return r.pinProfileID
	}
	id, ok, err := r.s.routedProfileID(r.routeKind)
	if err != nil {
		log.Printf("[llm] task %s, %s: %v; the usual profile is used", r.taskID, r.routeKind, err)
	}
	if !ok {
		return nil
	}
	return &id
}
