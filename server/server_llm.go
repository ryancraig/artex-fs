package server

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept/jev"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/authz"
	"github.com/infrashift/lantern/llmrec"
)

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the set wall-clock run budget (seconds) for an agent
// key. 0 is no limit. With no DB or no row it returns 1200, as the schema does.
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 1200
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

// loadLLMConfig reads the active LLM profile from PG (llm_profiles).
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	if p.Format == "jev" {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" {
		return cfg, false
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true
}

// saveLLMConfig saves the LLM config as the active "default" profile in PG.
func (s *Server) saveLLMConfig(cfg agent.Config) error {
	if cfg.Jev || cfg.Provider() == "jev" {
		return db.ErrJevProfileJudgeOnly
	}
	// cfg.Provider() returns one of the chat format strings (anthropic, openai,
	// openai-responses, gemini), as the DB CHECK constraint does. The intercept
	// path has its own code for Jev.
	format := cfg.Provider()
	// The request body of this legacy endpoint has no failover, transport-mode or
	// output-cap parameters. So the save keeps the values that the DB has. If not,
	// each save resets the priority, pool_exclude, streaming and output cap
	// (max_tokens, max_tokens_field) of the profile to their zero values.
	prev, err := s.defaultProfileSettings()
	if err != nil {
		return err
	}
	newID, err := s.m.pg.SaveProfile(&db.LLMProfile{
		ID: prev.ID, Name: "default", Format: format, Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true,
		Priority: prev.Priority, PoolExclude: prev.PoolExclude, Streaming: prev.Streaming,
		MaxTokens: prev.MaxTokens, MaxTokensField: prev.MaxTokensField, SessionHeaderKey: prev.SessionHeaderKey,
		Retry: prev.Retry,
	})
	if err != nil {
		return err
	}
	return s.m.pg.SetActiveProfile(newID)
}

// defaultProfileSettings returns the saved "default" profile. When there is no
// such profile, it returns an empty profile with streaming on: old DBs and new
// profiles use streaming.
func (s *Server) defaultProfileSettings() (db.LLMProfile, error) {
	profs, err := s.m.pg.ListProfiles()
	if err != nil {
		return db.LLMProfile{}, fmt.Errorf("list LLM profiles: %w", err)
	}
	for _, p := range profs {
		if p.Name == "default" {
			return *p, nil
		}
	}
	return db.LLMProfile{Streaming: true}, nil
}

// reapplyActiveProfile hot-reloads the engine from the active DB profile. So a
// saved or activated profile has an effect without a restart. On a failure it
// logs the error and does not change the running engine.
func (s *Server) reapplyActiveProfile() {
	cfg, ok := s.loadLLMConfig()
	if !ok {
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[engine] reapply active profile failed: %v", err)
		return
	}
	log.Printf("[engine] LLM reapplied from active profile: %s / %s", cfg.Provider(), cfg.Model)
}

// webSearchFor applies the web_search flag of an agent to the global web-search
// opts. The backend and key come from the global config. Each agent sets on or off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// errJevChatProvider is the error of applyLLM for a Jev config.
const errJevChatProvider authz.SentinelError = "Jev System One can only be used as the intercept verdict model, not as a chat provider"

// applyLLM builds the planner, worker and main agent from cfg again. It puts
// them on the running engine as the GLOBAL active pair. A call at run time is
// safe (the UI sets the LLM).
func (s *Server) applyLLM(cfg agent.Config) error {
	if cfg.Jev {
		return errJevChatProvider
	}
	prov, err := s.providerForConfig(cfg)
	if err != nil {
		return err
	}
	s.cfgMu.Lock()
	s.llmDirect = prov
	s.cfgMu.Unlock()
	// LLM failover (off by default) puts the active profile in a failover chain.
	// So the next profile takes over when the current profile is not available.
	// This applies only to the "global active profile" path. Agent bindings and
	// task pins go through providerForProfile, and by default use only that
	// profile (see poolForBinding). When failover is off or has no alternates, it
	// returns the original provider and the behavior does not change.
	if act, err := s.m.pg.ActiveProfile(); err == nil && act != nil {
		prov = s.poolForActive(act.ID, prov, cfg)
	}
	// There is no global planner and worker pair. Each task runs on its own
	// task-routed pair (agentsForTask), which the resolver of the engine finds.
	// s.llmOn (set below) gives the global readiness (Ready(), llm_configured).
	s.installChatAgent(prov, cfg)
	s.invalidateTaskAgents()

	// Wake the active task, so that a task that came while idle starts to explore.
	if t := s.m.ActiveTask(); t != nil {
		t.Wake()
	}
	return nil
}

// providerForConfig returns the provider for the global config cfg. A saved active
// profile uses the same cached provider as task chains and agent bindings. If
// not, each path has its own rate limiter.
func (s *Server) providerForConfig(cfg agent.Config) (llm.Provider, error) {
	active, err := s.m.pg.ActiveProfile()
	if err != nil {
		log.Printf("[engine] load active LLM profile: %v", err)
	}
	if active != nil {
		if activeCfg, ok := s.loadProfileConfig(active.ID); ok && activeCfg == cfg {
			if prov, _, ok := s.providerForProfile(active.ID); ok {
				return prov, nil
			}
		}
	}
	prov, err := cfg.NewProviderWithLimiter(s.requestLimiterForProfile(0))
	if err != nil {
		return nil, err
	}
	// A config that is not saved, or that comes from the env, has no profile cache key.
	s.cfgMu.Lock()
	profName := s.llmProf
	s.cfgMu.Unlock()
	prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m)
	return bindSideProvider(prov, cfg, 0, profName), nil
}

// installChatAgent builds the global chat agent on prov and sets prov and cfg
// as the active LLM.
func (s *Server) installChatAgent(prov llm.Provider, cfg agent.Config) {
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	// Chat stays the GLOBAL fallback, because one ChatAgent serves many agent
	// keys. Chat finds the binding of each agent at Chat time (runConversationSync
	// to chatAgentForProfile). The main agent has no global instance. Each task
	// builds its own through agentsForTask (task-routed), so this builds nothing
	// for it.
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	// The chat agent serves MANY custom agents by key. So it holds the GLOBAL
	// opts (backend, key) and sets Enabled for each conversation agent at Chat
	// time. Chat always uses the active profile.
	s.chatAgent = agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win) // chat page runner
	s.chatAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	s.chatAgent.SetProxyProvider(managerProxyAddr{m: s.m})
	s.chatAgent.SetWebSearch(s.m.WebSearchOpts())
	s.chatAgent.SetGuard(s.chatGuard())
	s.chatAgent.SetNonStreaming(agent.StaticBool(!cfg.Stream))
	s.chatAgent.SetMaxTokens(agent.StaticInt(cfg.MaxTokens))
	s.chatAgent.SetNoaEnabled(managerNoaEnabled{m: s.m}) // experimental: noa context compaction (read per run)
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmOn = true
}

// loadProfileConfig builds an agent.Config from a profile id, with its key.
// ok=false when the profile is not there or has no api key.
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	return s.profileConfig(p)
}

func (s *Server) profileConfig(p *db.LLMProfile) (agent.Config, bool) {
	if p == nil {
		return agent.Config{}, false
	}
	if p.Format == "jev" {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" {
		return cfg, false
	}
	return cfg, true
}

// effectiveProfileForAgent finds the LLM profile id for an agent, in this order:
// the agent binding (agents.llm_profile_id), then the pin (task or
// conversation), then nil. With nil, the caller uses the global active profile.
// A binding to a deleted profile cannot occur (FK ON DELETE SET NULL).
// loadProfileConfig later ignores a binding that is not valid, and the caller
// then uses its fallback.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		a, err := s.m.pg.GetAgentByKey(agentKey)
		if err != nil {
			log.Printf("[engine] load agent %s for its LLM profile: %v", agentKey, err)
		}
		if a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
	}
	return pinID
}

// conversationProfile finds the LLM profile id for a conversation of an agent.
// The order is the binding of the agent, the pin of the conversation, then the
// profile that the model routing names for the agent. With nil, the caller
// uses the global active profile.
func (s *Server) conversationProfile(agentKey string, pinID *int64) *int64 {
	if eff := s.effectiveProfileForAgent(agentKey, pinID); eff != nil {
		return eff
	}
	if agentKey == "" {
		return nil
	}
	r, err := s.routing.Load()
	if err != nil {
		log.Printf("[llm] agent %s: %v; the usual profile is used", agentKey, err)
		return nil
	}
	name := r.AgentProfile(agentKey)
	if name == "" || s.m == nil || s.m.pg == nil {
		return nil
	}
	id, err := s.m.pg.ProfileIDByName(name)
	if err != nil || id == 0 {
		log.Printf("[llm] agent %s: the model routing names the LLM profile %q, which Lantern cannot use (%v); the usual profile is used", agentKey, name, err)
		return nil
	}
	assert.That(id > 0, "a routed profile has an ID")
	return &id
}

// resolveChatAgent picks the ChatAgent for one conversation. First it uses the
// binding of the agent or the profile of this conversation. It uses the global
// active config only as a fallback. The send precheck and the background runner
// MUST both use this. In the past the two paths found different agents. Then
// the server refused a conversation with a valid profile as "LLM not
// configured", when no global config was active.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	ca := s.chatAgentRef()
	if eff := s.conversationProfile(c.AgentKey, c.LLMProfileID); eff != nil {
		if pa := s.chatAgentForProfile(*eff); pa != nil {
			ca = pa
		}
	}
	return ca
}

// chatUnavailableReason tells why the server found no ChatAgent. So the user
// knows if they must add a config, activate one, or pick one for this
// conversation. A plain "not configured" does not tell which of these applies.
func (s *Server) chatUnavailableReason() string {
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "no LLM configured yet: go to System → LLM and add a profile"
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active == nil {
			return "no active LLM profile: go to System → LLM and activate one, or pick a profile for this conversation"
		}
	}
	return "LLM not ready, cannot chat: check that System → LLM has a usable, activated profile"
}

// providerBuildAttempts is the maximum number of provider builds for one call of
// providerForProfile, when profile writes change the cache version.
const providerBuildAttempts = 8

// providerForProfile returns a cached provider and cfg for a profile id. So all
// agents that bind or pin the same profile share one provider instance (one
// rate limiter). ok=false when the profile is not there or is not valid. Pinned
// callers show that error, while legacy callers keep their current fallback.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	for range providerBuildAttempts {
		prov, cfg, ok, retry := s.providerForProfileOnce(id)
		if !retry {
			return prov, cfg, ok
		}
	}
	log.Printf("[engine] build provider for LLM profile %d: the profile cache changed %d times", id, providerBuildAttempts)
	return nil, agent.Config{}, false
}

// result returns the provider and cfg of a cache entry. ok=false for a Jev entry.
func (e *provEntry) result() (llm.Provider, agent.Config, bool) {
	if e.jev {
		return nil, agent.Config{}, false
	}
	return e.prov, e.cfg, true
}

// cachedProvider returns the cache entry of id, or nil, and the version of
// the cache.
func (s *Server) cachedProvider(id int64) (e *provEntry, generation uint64) {
	s.provCacheMu.Lock()
	defer s.provCacheMu.Unlock()
	if s.provByProfile == nil {
		s.provByProfile = make(map[int64]*provEntry)
	}
	return s.provByProfile[id], s.provCacheGen
}

// providerForProfileOnce does one try of providerForProfile. retry=true
// when the cache version changed while it loaded the profile.
func (s *Server) providerForProfileOnce(id int64) (prov llm.Provider, cfg agent.Config, ok, retry bool) {
	e, generation := s.cachedProvider(id)
	if e != nil {
		prov, cfg, ok = e.result()
		return prov, cfg, ok, false
	}
	// Only a cache miss gets to the DB. This keeps a chat provider that is
	// already built during a short profile lookup failure. It also prevents a
	// query for each agent or task lookup.
	profile, err := s.m.pg.ProfileByID(id)
	if err != nil || profile == nil {
		return nil, agent.Config{}, false, false
	}
	if profile.Format == "jev" {
		s.cacheJevProfile(id, generation)
		return nil, agent.Config{}, false, false
	}
	cfg, ok = s.profileConfig(profile)
	if !ok {
		return nil, agent.Config{}, false, false
	}
	return s.buildProfileProvider(id, generation, profile, cfg)
}

// cacheJevProfile caches the negative result of a Jev profile. Profile writes
// and activations make this version not valid. A short DB error on a cached
// chat profile still returns the provider that is already built.
func (s *Server) cacheJevProfile(id int64, generation uint64) {
	s.provCacheMu.Lock()
	defer s.provCacheMu.Unlock()
	if generation == s.provCacheGen {
		if s.provByProfile == nil {
			s.provByProfile = map[int64]*provEntry{}
		}
		s.provByProfile[id] = &provEntry{jev: true}
	}
}

// buildProfileProvider builds the provider of a profile and caches it. retry=true
// when the cache version is no longer the given one.
func (s *Server) buildProfileProvider(id int64, generation uint64, profile *db.LLMProfile, cfg agent.Config) (prov llm.Provider, out agent.Config, ok, retry bool) {
	s.provCacheMu.Lock()
	defer s.provCacheMu.Unlock()
	if generation != s.provCacheGen {
		return nil, agent.Config{}, false, true
	}
	if e := s.provByProfile[id]; e != nil { // lost the race → keep the winner
		prov, out, ok = e.result()
		return prov, out, ok, false
	}
	// The build of the HTTP client does no network I/O. Keep this step under
	// the version lock. So an old build cannot write over the limiter
	// settings after the server installed a newer config.
	prov, err := cfg.NewProviderWithLimiter(s.requestLimiterForProfileLocked(id))
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", id, err)
		return nil, agent.Config{}, false, false
	}
	prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profile.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m)
	prov = bindSideProvider(prov, cfg, id, profile.Name)
	s.provByProfile[id] = &provEntry{prov: prov, cfg: cfg, jev: false}
	log.Printf("[engine] built provider for LLM profile %d (%s / %s)", id, cfg.Provider(), cfg.Model)
	return prov, cfg, true, false
}

func (s *Server) requestLimiterForProfile(id int64) *agent.RequestLimiter {
	s.provCacheMu.Lock()
	defer s.provCacheMu.Unlock()
	return s.requestLimiterForProfileLocked(id)
}

func (s *Server) requestLimiterForProfileLocked(id int64) *agent.RequestLimiter {
	if s.requestLimiters == nil {
		s.requestLimiters = make(map[int64]*agent.RequestLimiter)
	}
	if s.requestLimiters[id] == nil {
		s.requestLimiters[id] = &agent.RequestLimiter{}
	}
	return s.requestLimiters[id]
}

// chatAgentForProfile returns a ChatAgent built from an LLM profile, cached for
// each profile id. It returns nil if the profile is not there or has no API key.
func (s *Server) chatAgentForProfile(id int64) *agent.ChatAgent {
	s.profMu.Lock()
	cached := s.profChatAgents[id]
	s.profMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	ca := agent.NewChatAgent(s.poolForBinding(id, prov, cfg), cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetProxyProvider(managerProxyAddr{m: s.m})
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(agent.StaticBool(!cfg.Stream))
	ca.SetMaxTokens(agent.StaticInt(cfg.MaxTokens))
	ca.SetNoaEnabled(managerNoaEnabled{m: s.m}) // experimental: noa context compaction (read per run)
	s.profMu.Lock()
	if ex := s.profChatAgents[id]; ex != nil { // lost the race → keep the winner
		ca = ex
	} else {
		s.profChatAgents[id] = ca
	}
	s.profMu.Unlock()
	return ca
}

// invalidateProfileAgents clears the ChatAgent and provider caches of each
// profile. After a profile save, activate or delete, or a change of an agent
// binding, the agents of pinned tasks build again on their next round. Each
// agent also finds its bound model again.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[int64]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

// getLLM returns the current LLM config. It never shows the key.
func (s *Server) getLLM(w http.ResponseWriter, _ *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            s.llmCfg.Proxy,
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM sets the LLM at run time. A blank api_key keeps the current key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#SetLLMRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey // keep the current key if the user did not type it again
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		writeErr(w, 400, "api_key required")
		return
	}
	// Make sure that the provider builds before it becomes the active profile.
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	if err := s.saveLLMConfig(cfg); err != nil {
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	s.invalidateProfileAgents()
	if _, ok := s.loadLLMConfig(); !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLMReq is the body of the LLM connection test.
type testLLMReq struct {
	Provider         string `json:"provider"`
	Model            string `json:"model"`
	BaseURL          string `json:"base_url"`
	Proxy            string `json:"proxy"`
	APIKey           string `json:"api_key"`
	ThinkingType     string `json:"thinking_type"`
	ReasoningEffort  string `json:"reasoning_effort"`
	ProfileID        *int64 `json:"profile_id"`         // set for the test of a saved profile: if api_key is empty, the test uses the saved key
	Streaming        *bool  `json:"streaming"`          // omitted = streaming, the same default as for a profile save
	SessionHeaderKey string `json:"session_header_key"` // non-empty = the test also sends this custom session header, with a random session id for one use
}

// msgReenterKey is the test answer when a saved key does not apply to a new endpoint.
const msgReenterKey = "re-enter api_key when changing provider, base_url, or proxy"

// testLLM sends a real, minimal request to the model to make sure that the
// config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req testLLMReq
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#TestLLMRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if strings.TrimSpace(req.Provider) == "jev" {
		s.testJevLLM(w, r, &req)
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	// Do the same as a real run: send the SAME thinking params. So a provider
	// that refuses the reasoning_effort or thinking field fails the test too (no
	// false "test ok, run 400").
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	// Also, the transport mode is the choice of this profile. The test must show
	// here an endpoint that supports only one of the two channels. If not, the
	// user finds in a conversation that "the profile that passed the test cannot
	// run at all".
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	// The custom session header name is the one of this profile. When it is not
	// empty, the test request also sends the header, with a random session id for
	// one use (see TestConnection). Endpoints such as opencode zen that need
	// x-opencode-session return 400 without it. So the test path must send it
	// too. If not, "chat works, test 400s".
	cfg.SessionHeaderKey = req.SessionHeaderKey
	if msg := s.fillTestLLMKey(&cfg, &req); msg != "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
		return
	}
	// The test does NOT use the retry parameters. The test has a hard 30s
	// timeout. The set retry counts and long intervals on top only turn a good
	// endpoint into a "timed out" failure. The test tells "can the server get to
	// this endpoint". The retry schedule is important only at run time.
	lat, reply, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// Return the actual reply of the model, so that "test passed" has evidence.
	// The user can see that the model said something, and not only an HTTP 200.
	writeJSON(w, 200, map[string]any{
		"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
	})
}

// fillTestLLMKey sets the API key and the session header name of cfg for the
// test. It returns a message for the user when the test cannot run.
//
// The API key comes from, in this order: the form, the saved key of the given
// profile, the key of the global config. The server never sends a saved key
// back to the browser. So the form is empty for the test of a saved profile, and
// the key must come from the DB. The same applies to the session header name:
// when the form does not have it, the test uses the value of the saved profile.
func (s *Server) fillTestLLMKey(cfg *agent.Config, req *testLLMReq) string {
	if req.ProfileID != nil && (cfg.APIKey == "" || cfg.SessionHeaderKey == "") {
		if msg := s.fillFromTestProfile(cfg, req); msg != "" {
			return msg
		}
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		savedKey := s.llmCfg.APIKey
		savedBase := s.llmCfg.BaseURL
		savedProv := string(s.llmCfg.Format)
		savedProxy := s.llmCfg.Proxy
		s.cfgMu.Unlock()
		if savedKey != "" {
			if !savedKeyAllowedForEndpoint(savedProv, savedBase, savedProxy, req.Provider, req.BaseURL, req.Proxy) {
				return msgReenterKey
			}
			cfg.APIKey = savedKey
		}
	}
	if cfg.APIKey == "" {
		return "no API key provided"
	}
	return ""
}

// fillFromTestProfile sets the empty API key and session header name of cfg
// from the saved profile of the test. It returns a message for the user when
// the saved key does not apply to the endpoint of the form.
func (s *Server) fillFromTestProfile(cfg *agent.Config, req *testLLMReq) string {
	p, err := s.m.pg.ProfileByID(*req.ProfileID)
	if err != nil || p == nil {
		return ""
	}
	if cfg.APIKey == "" {
		if !savedKeyAllowedForEndpoint(p.Format, p.BaseURL, p.Proxy, req.Provider, req.BaseURL, req.Proxy) {
			return msgReenterKey
		}
		cfg.APIKey = p.APIKey
	}
	if cfg.SessionHeaderKey == "" {
		cfg.SessionHeaderKey = p.SessionHeaderKey
	}
	return ""
}

// testJevLLM tests the connection of a Jev verdict model.
func (s *Server) testJevLLM(w http.ResponseWriter, r *http.Request, req *testLLMReq) {
	jc, msg := s.jevTestConfig(req)
	if msg != "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
		return
	}
	testCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	lat, reply, err := jc.TestConnection(testCtx)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "latency_ms": lat.Milliseconds(), "model": jc.Model, "reply": truncateReply(reply)})
}

// jevTestConfig returns the Jev config for the test, with the empty fields from
// the saved profile. It returns a message for the user when the test cannot run.
func (s *Server) jevTestConfig(req *testLLMReq) (jc jev.Config, msg string) {
	jc = jev.Config{
		BaseURL: strings.TrimSpace(req.BaseURL),
		APIKey:  strings.TrimSpace(req.APIKey),
		Model:   strings.TrimSpace(req.Model),
	}
	if req.ProfileID != nil {
		if msg := s.fillJevFromProfile(&jc, req); msg != "" {
			return jev.Config{}, msg
		}
	}
	if jc.APIKey == "" {
		return jev.Config{}, "no API key provided"
	}
	jc.Model = cmp.Or(jc.Model, jev.DefaultModel)
	jc.Proxy = strings.TrimSpace(req.Proxy)
	if jc.Proxy == "" && req.ProfileID != nil {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			jc.Proxy = p.Proxy
		}
	}
	return jc, ""
}

// fillJevFromProfile sets the empty key, base URL and model of jc from the saved
// profile of the test. It returns a message for the user when the saved key
// does not apply to the endpoint of the form.
func (s *Server) fillJevFromProfile(jc *jev.Config, req *testLLMReq) string {
	p, err := s.m.pg.ProfileByID(*req.ProfileID)
	if err != nil || p == nil {
		return ""
	}
	if jc.APIKey == "" {
		if !savedKeyAllowedForEndpoint(p.Format, p.BaseURL, p.Proxy, req.Provider, req.BaseURL, req.Proxy) {
			return msgReenterKey
		}
		jc.APIKey = p.APIKey
	}
	jc.BaseURL = cmp.Or(jc.BaseURL, p.BaseURL)
	jc.Model = cmp.Or(jc.Model, p.Model)
	return ""
}

// truncateReply cuts the reply of a connection test for display. A model that
// must answer "OK" can still give a long answer, or think aloud. The UI needs
// only enough text to show that the model said something. It counts runes, so
// it never cuts a multibyte character.
func truncateReply(s string) string {
	const limit = 200
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "…"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}
