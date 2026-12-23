package server

import (
	"log"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/llmpool"
)

// Server setup for LLM failover pools.
// The global active path fails over by priority, and bound paths fail over only
// when llm_pool_bind_fallback is on.

// pgLLMHealthStore saves circuit-breaker state to PostgreSQL in the background.
type pgLLMHealthStore struct{ pg *db.DB }

func (s pgLLMHealthStore) Persist(id int64, st llmpool.State) {
	assert.That(s.pg != nil, "health store db must not be nil")
	h := db.LLMHealth{ProfileID: id, Fails: st.Fails, Trips: st.Trips, LastError: st.LastError}
	if !st.OpenUntil.IsZero() {
		t := st.OpenUntil
		h.OpenUntil = &t
	}
	assert.That(id > 0, "profile id must be positive")
	go func() {
		if err := s.pg.SaveLLMHealth(h); err != nil {
			log.Printf("[llmpool] failed to persist circuit-breaker state: %v", err)
		}
	}()
}

func (s pgLLMHealthStore) Forget(id int64) {
	assert.That(s.pg != nil && id > 0, "health store db and profile id must be valid")
	go func() {
		if err := s.pg.ClearLLMHealth(id); err != nil {
			log.Printf("[llmpool] failed to clear circuit-breaker state: %v", err)
		}
	}()
}

func newLLMHealthRegistry(pg *db.DB) *llmpool.Registry {
	if pg == nil {
		return llmpool.NewRegistry(nil)
	}
	reg := llmpool.NewRegistry(pgLLMHealthStore{pg: pg})
	if rows, err := pg.LoadLLMHealth(); err == nil {
		for _, h := range rows {
			st := llmpool.State{Fails: h.Fails, Trips: h.Trips, LastError: h.LastError, LastAt: h.LastAt}
			if h.OpenUntil != nil {
				st.OpenUntil = *h.OpenUntil
			}
			reg.Restore(h.ProfileID, st)
			log.Printf("[llmpool] restored circuit-breaker state: profile #%d cooling down until %s", h.ProfileID, st.OpenUntil.Format(time.RFC3339))
		}
	}
	assert.That(reg != nil, "llm health registry must not be nil")
	return reg
}

// poolMember builds one chain member from the shared per-profile provider cache.
func (s *Server) poolMember(p *db.LLMProfile, rank int) *llmpool.Member {
	assert.That(s != nil && p != nil, "server and profile must not be nil")
	prov, cfg, ok := s.providerForProfile(p.ID)
	if !ok {
		return nil
	}
	return &llmpool.Member{
		ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format,
		Priority: p.Priority, Active: p.IsDefault, Rank: rank,
		WindowTokens: cfg.CompactionWindow(), Prov: prov,
	}
}

// poolChain builds the failover chain from DB profiles. It returns nil if
// failover is off or fewer than two members are ready.
func (s *Server) poolChain(headID int64, headProv llm.Provider, headCfg agent.Config) *llmpool.Pool {
	assert.That(s != nil, "server must not be nil")
	if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return nil
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		log.Printf("[llmpool] failed to read the failover chain: %v", err)
		return nil
	}
	var head *db.LLMProfile
	for _, p := range profs {
		if p.ID == headID {
			head = p
			break
		}
	}
	if head == nil {
		if p, profErr := s.m.pg.ProfileByID(headID); profErr == nil && p != nil {
			head = p
		} else {
			return nil
		}
	}
	members := []*llmpool.Member{{
		ID: head.ID, Name: head.Name, Model: head.Model, Format: head.Format,
		Priority: head.Priority, Active: head.IsDefault, Rank: llmpool.RankActive,
		WindowTokens: headCfg.CompactionWindow(), Prov: headProv,
	}}
	for _, p := range profs {
		if p.ID == headID {
			continue
		}
		rank := p.Priority
		if p.IsDefault {
			rank = llmpool.RankActive - 1
		}
		if m := s.poolMember(p, rank); m != nil {
			members = append(members, m)
		}
	}
	if len(members) < 2 {
		return nil
	}
	assert.That(len(members) >= 2, "failover pool must have at least two members")
	return llmpool.New(members, s.llmHealth)
}

// poolForActive wraps the active provider in the failover pool when enabled.
func (s *Server) poolForActive(activeID int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	assert.That(s != nil, "server must not be nil")
	pool := s.poolChain(activeID, prov, cfg)
	if pool == nil {
		return prov
	}
	names := make([]string, 0, len(pool.Members()))
	for _, m := range pool.Members() {
		names = append(names, m.Name+"/"+m.Model)
	}
	assert.That(len(names) >= 2, "active failover pool must have at least two members")
	log.Printf("[llmpool] LLM failover enabled, chain (%d): %v", len(names), names)
	return pool
}

// poolForBinding wraps a bound provider when both pool and bind fallback are on.
func (s *Server) poolForBinding(id int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	assert.That(s != nil, "server must not be nil")
	if s.m == nil || !s.m.LLMPoolEnabled() || !s.m.LLMPoolBindFallback() {
		return prov
	}
	if pool := s.poolChain(id, prov, cfg); pool != nil {
		return pool
	}
	return prov
}

// LLMPoolMemberStatus describes one failover chain entry for API callers.
type LLMPoolMemberStatus struct {
	ProfileID    string `json:"profile_id"`
	Name         string `json:"name"`
	Model        string `json:"model"`
	Format       string `json:"format"`
	Priority     int    `json:"priority"`
	Active       bool   `json:"active"`
	Excluded     bool   `json:"excluded"`
	State        string `json:"state"`
	Fails        int    `json:"fails"`
	Trips        int    `json:"trips"`
	CooldownSecs int    `json:"cooldown_secs"`
	LastError    string `json:"last_error,omitempty"`
	LastAt       string `json:"last_at,omitempty"`
}

// llmPoolStatus returns pool flags, chain order, and breaker state per profile.
func (s *Server) llmPoolStatus() map[string]any {
	assert.That(s != nil, "server must not be nil")
	out := map[string]any{
		"enabled":       false,
		"bind_fallback": false,
		"chain":         []LLMPoolMemberStatus{},
	}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	out["enabled"] = s.m.LLMPoolEnabled()
	out["bind_fallback"] = s.m.LLMPoolBindFallback()

	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return out
	}
	health := s.llmHealth.Snapshot()
	now := time.Now()
	chain := make([]LLMPoolMemberStatus, 0, len(all))
	for _, p := range all {
		st := health[p.ID]
		m := LLMPoolMemberStatus{
			ProfileID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format,
			Priority: p.Priority, Active: p.IsDefault, Excluded: p.PoolExclude,
			State: "ok", Fails: st.Fails, Trips: st.Trips,
			LastError: st.LastError,
		}
		if st.Open() {
			m.State = "tripped"
			m.CooldownSecs = int(st.OpenUntil.Sub(now).Seconds()) + 1
		} else if st.Fails > 0 {
			m.State = "degraded"
		}
		if !st.LastAt.IsZero() {
			m.LastAt = st.LastAt.Format(time.RFC3339)
		}
		chain = append(chain, m)
	}
	sortPoolStatus(chain)
	out["chain"] = chain
	assert.That(len(chain) == len(all), "pool status count must match profiles")
	return out
}

// sortPoolStatus sorts rows by active status first and highest priority next.
func sortPoolStatus(in []LLMPoolMemberStatus) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && poolLess(in[j], in[j-1]); j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func poolLess(a, b LLMPoolMemberStatus) bool {
	if a.Active != b.Active {
		return a.Active
	}
	return a.Priority > b.Priority
}
