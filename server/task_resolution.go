package server

import (
	"fmt"
	"net/http"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

type taskLLMResolution struct {
	ProfileID *int64 `json:"profile_id,omitempty"`
	Name      string `json:"name"`
	Format    string `json:"format"`
	Model     string `json:"model"`
	Source    string `json:"source"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

func (s *Server) resolutionFromProfile(p *db.LLMProfile, source string) taskLLMResolution {
	assert.That(s != nil && source != "", "server and source must be valid")
	if p == nil {
		return taskLLMResolution{Source: source, Reason: "LLM profile not found"}
	}
	id := p.ID
	result := taskLLMResolution{
		ProfileID: &id,
		Name:      p.Name,
		Format:    p.Format,
		Model:     p.Model,
		Source:    source,
	}
	if p.APIKey == "" {
		result.Reason = "LLM profile has no API key set"
		return result
	}
	if _, _, ok := s.providerForProfile(p.ID); !ok {
		result.Reason = "LLM profile format or parameters are invalid"
		return result
	}
	result.Available = true
	assert.That(result.Available, "resolved profile must be available")
	return result
}

func (s *Server) resolveAgentBoundLLM(agentKey string) (taskLLMResolution, bool, error) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil {
		return taskLLMResolution{}, false, fmt.Errorf("load agent %q: %w", agentKey, err)
	}
	if a == nil || a.LLMProfileID == nil {
		return taskLLMResolution{}, false, nil
	}
	p, profErr := s.m.pg.ProfileByID(*a.LLMProfileID)
	if profErr != nil {
		return taskLLMResolution{}, false, fmt.Errorf("load agent LLM profile: %w", profErr)
	}
	if p == nil {
		return taskLLMResolution{}, false, nil
	}
	resolved := s.resolutionFromProfile(p, "agent_binding")
	assert.That(resolved.Source == "agent_binding", "agent binding source mismatch")
	return resolved, resolved.Available, nil
}

func (s *Server) resolveGlobalFallbackLLM() (taskLLMResolution, error) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	p, err := s.m.pg.ActiveProfile()
	if err != nil {
		return taskLLMResolution{}, fmt.Errorf("load global LLM profile: %w", err)
	}
	if p != nil {
		resolved := s.resolutionFromProfile(p, "global_profile")
		if resolved.Available {
			return resolved, nil
		}
	}
	s.cfgMu.Lock()
	on, name, cfg := s.llmOn, s.llmProf, s.llmCfg
	s.cfgMu.Unlock()
	if !on {
		return taskLLMResolution{Source: "global", Reason: "no usable LLM profile"}, nil
	}
	if name == "" {
		name = "Global configuration"
	}
	assert.That(name != "", "global configuration name must not be empty")
	return taskLLMResolution{
		Name: name, Format: cfg.Provider(), Model: cfg.Model,
		Source: "environment", Available: true,
	}, nil
}

// resolveTaskRoleLLM matches taskLLMRuntime.current and does not create a provider:
// role agent binding, explicit task chain, then active or global environment config.
func (s *Server) resolveTaskRoleLLM(t *Task, agentKey string) (taskLLMResolution, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return taskLLMResolution{}, fmt.Errorf("database unavailable")
	}
	assert.That(t != nil && agentKey != "", "task and agent key must be valid")
	if resolved, ok, err := s.resolveAgentBoundLLM(agentKey); err != nil || ok {
		return resolved, err
	}
	state := t.llmStateSnapshot()
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID == nil {
			return taskLLMResolution{Source: "task_chain", Reason: "the task's LLM profile chain has exhausted its quota"}, nil
		}
		p, err := s.m.pg.ProfileByID(*state.ActiveID)
		if err != nil {
			return taskLLMResolution{}, fmt.Errorf("load task LLM profile: %w", err)
		}
		assert.That(state.ActiveID != nil, "active task profile id must not be nil")
		return s.resolutionFromProfile(p, "task_chain"), nil
	}
	return s.resolveGlobalFallbackLLM()
}

func (s *Server) taskLLMResolutionHandler(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	roles := map[string]taskLLMResolution{}
	for responseKey, agentKey := range map[string]string{
		"mainagent": "mainagent",
		"planner":   "planner",
		"worker":    "worker",
	} {
		resolved, err := s.resolveTaskRoleLLM(t, agentKey)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		roles[responseKey] = resolved
	}
	assert.That(len(roles) == 3, "all three role resolutions must be populated")
	writeJSON(w, http.StatusOK, roles)
}
