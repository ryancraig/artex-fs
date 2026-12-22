package server

import (
	"context"
	"log"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

// getSettings returns the run-time app settings that the UI can change. For the
// Brave API key it returns only a flag (brave_key_set), never the value. So the
// UI can show "configured" and does not get the secret back.
func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

// settingsPayload returns the settings that getSettings and putSettings send to
// the UI.
func (s *Server) settingsPayload() map[string]any {
	out := s.generalSettingsPayload()
	maps.Copy(out, s.proxySettingsPayload())
	return out
}

// generalSettingsPayload returns the settings that are not about the proxy.
func (s *Server) generalSettingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, proxy := s.m.WebSearch()
	pyStored, _, err := s.m.pg.GetSetting(settingPythonInterp)
	if err != nil {
		log.Printf("[settings] read python interpreter setting: %v", err)
	}
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // also when off, send a good default back to the UI
	}
	return map[string]any{
		"traffic_capture":                      s.m.TrafficEnabled(),
		"browser_screenshot_enabled":           s.m.pg.GetBool(settingBrowserScreenshot, defaultBrowserScreenshot),
		"browser_screenshot_timestamp_enabled": s.m.pg.GetBool(settingScreenshotTimestamp, defaultScreenshotTimestamp),
		"opsec_enabled":                        s.m.pg.GetBool(settingOpsecEnabled, false),
		"agent_traffic_binding":                s.m.pg.GetBool(settingAgentTrafficBinding, defaultAgentTrafficBinding),
		"task_intelligence_enabled":            s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence),
		db.SettingTaskAutoTitle:                s.m.pg.GetBool(db.SettingTaskAutoTitle, false),
		db.SettingChatAutoTitle:                s.m.pg.GetBool(db.SettingChatAutoTitle, false),
		db.SettingCredentialAgent:              s.m.pg.GetBool(db.SettingCredentialAgent, false),
		db.SettingCredentialTraffic:            s.m.pg.GetBool(db.SettingCredentialAgent, false) && s.m.pg.GetBool(db.SettingCredentialTraffic, false),
		"llm_record":                           s.m.LLMRecordEnabled(),
		"web_search_enabled":                   on,
		"web_search_backend":                   backend,
		"brave_key_set":                        strings.TrimSpace(braveKey) != "",
		"tavily_key_set":                       strings.TrimSpace(tavilyKey) != "",
		"deepseek_search_key_set":              s.m.deepSeekSearchKey() != "",
		"web_search_proxy":                     maskSecrets(proxy),          // own egress proxy (http/https/socks5), empty = direct
		"python_interpreter":                   strings.TrimSpace(pyStored), // value from the user or the auto-detect (empty = detect at run time)
		"workers":                              s.m.Workers(),               // number of worker agents at the same time (default 3); live-updates tasks that use the global default
		"worker_pools":                         s.m.WorkerPools(),           // when not empty, worker sessions bind in pool order
		"task_concurrency_enabled":             concOn,                      // switch of the task concurrency cap (off by default)
		"task_concurrency_limit":               concLimit,                   // cap of tasks that run at the same time (default 5 when on)
		// LLM failover. Off by default. When on, agents on the global active profile
		// change to the next profile when the current one is not available.
		// bind_fallback is important only while failover is on (off by default).
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// Scope of the operation constraints (both on by default): put the allow
		// and deny constraints of this task in the system prompt of that agent.
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// Experimental: noa context compaction by the model (off by default). When
		// on, noa does the context compaction for the four agent types of the
		// platform, in place of the built-in compaction. Each run reads it one time
		// at its start.
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// Global settings for finding IM notices. The channels are a different API
		// resource. Only the three settings for all channels are in this map.
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
	}
}

// proxySettingsPayload returns the settings of the global proxy, the proxy
// pool and the egress probe.
func (s *Server) proxySettingsPayload() map[string]any {
	poolEntries, poolActive, poolLog := s.m.ProxyPoolSnapshot()
	reconnectMax, reconnectInterval := s.proxyReconnectConfig()
	return map[string]any{
		"global_proxy":                        maskSecrets(s.m.GlobalProxy()), // global egress proxy (http/https/socks5) for all target traffic, empty = direct
		"proxy_pool":                          poolEntries,
		"proxy_pool_active_id":                poolActive,
		"proxy_pool_switch_log":               poolLog,
		"proxy_rotate_timed_enabled":          s.m.pg.GetBool(settingProxyRotateTimed, false),
		"proxy_rotate_interval_seconds":       proxyIntSetting(s.m.pg, settingProxyRotateInterval, defaultProxyRotateInterval),
		"proxy_rotate_on_failure":             s.m.pg.GetBool(settingProxyRotateFailure, false),
		"proxy_rotate_strategy":               proxyRotateStrategySetting(s.m.pg),
		"proxy_health_fail_threshold":         proxyIntSetting(s.m.pg, settingProxyHealthThreshold, defaultProxyHealthThreshold),
		"proxy_health_cooldown_seconds":       proxyIntSetting(s.m.pg, settingProxyHealthCooldown, defaultProxyHealthCooldown),
		"proxy_health_check_interval_seconds": proxyIntSetting(s.m.pg, settingProxyHealthInterval, defaultProxyHealthInterval),
		"proxy_reconnect_max_attempts":        reconnectMax,
		"proxy_reconnect_interval_seconds":    int(reconnectInterval / time.Second),
		"show_egress_ip":                      s.m.pg.GetBool(settingShowEgressIP, false),
		"egress_probe_url":                    s.m.EgressProbeURL(),
	}
}

// proxyRotateStrategySetting returns the saved proxy rotate strategy, or
// "sequential" when the saved value is not known.
func proxyRotateStrategySetting(pg *db.DB) string {
	v, ok, err := pg.GetSetting(settingProxyRotateStrategy)
	if err != nil {
		log.Printf("[settings] read proxy rotate strategy: %v", err)
	}
	if ok && (v == "random" || v == "sequential") {
		return v
	}
	return "sequential"
}

// notifyPublicBaseURL reads the external address of the notice back-links.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, err := pg.GetSetting(settingNotifyPublicBaseURL)
	if err != nil {
		log.Printf("[settings] read notify base URL: %v", err)
	}
	return v
}

// notifyDigestIntervalMin reads the digest interval (minutes). It returns the
// default when the value is not valid or not set. It returns the default, and
// not an empty string, so that the UI can show the value that applies.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, err := pg.GetSetting(settingNotifyDigestMinutes)
	if err != nil {
		log.Printf("[settings] read notify digest interval: %v", err)
	}
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython finds the interpreter again, saves it and returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, _ *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "python not detected (neither python3 nor python is in PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// settingsReq is the body of PUT /api/settings. A nil field keeps its value.
type settingsReq struct {
	TrafficCapture      *bool `json:"traffic_capture"`
	BrowserScreenshot   *bool `json:"browser_screenshot_enabled"`
	ScreenshotTimestamp *bool `json:"browser_screenshot_timestamp_enabled"`
	OpsecEnabled        *bool `json:"opsec_enabled"`
	AgentTrafficBinding *bool `json:"agent_traffic_binding"`
	TaskIntelligence    *bool `json:"task_intelligence_enabled"`
	TaskAutoTitle       *bool `json:"task_auto_title_enabled"`
	ChatAutoTitle       *bool `json:"chat_auto_title_enabled"`
	CredentialAgent     *bool `json:"credential_agent_enabled"`
	CredentialTraffic   *bool `json:"credential_traffic_binding"`
	LLMRecord           *bool `json:"llm_record"` // LLM record switch (off by default); applies at once, with no agent build
	// Web search. WebSearchEnabled and WebSearchBackend set the tool and the
	// backend. BraveKey and TavilyKey are optional: omit (null) to keep a saved
	// key, send "" to clear it.
	WebSearchEnabled       *bool         `json:"web_search_enabled"`
	WebSearchBackend       *string       `json:"web_search_backend"`
	BraveKey               *string       `json:"brave_search_api_key"`
	TavilyKey              *string       `json:"tavily_search_api_key"`
	DeepSeekSearchKey      *string       `json:"deepseek_search_api_key"`
	WebSearchProxy         *string       `json:"web_search_proxy"` // own egress proxy (http/https/socks5); null = no change, "" = clear
	GlobalProxy            *string       `json:"global_proxy"`     // global egress proxy (http/https/socks5); null = no change, "" = clear (direct)
	ProxyRotateTimed       *bool         `json:"proxy_rotate_timed_enabled"`
	ProxyRotateInterval    *int          `json:"proxy_rotate_interval_seconds"`
	ProxyRotateFailure     *bool         `json:"proxy_rotate_on_failure"`
	ProxyRotateStrategy    *string       `json:"proxy_rotate_strategy"`
	ProxyHealthThreshold   *int          `json:"proxy_health_fail_threshold"`
	ProxyHealthCooldown    *int          `json:"proxy_health_cooldown_seconds"`
	ProxyHealthInterval    *int          `json:"proxy_health_check_interval_seconds"`
	ProxyReconnectMax      *int          `json:"proxy_reconnect_max_attempts"`
	ProxyReconnectInterval *int          `json:"proxy_reconnect_interval_seconds"`
	ShowEgressIP           *bool         `json:"show_egress_ip"`     // show the direct or global-proxy egress IP in the top bar; off by default
	EgressProbeURL         *string       `json:"egress_probe_url"`   // null = no change; empty string = the default public probe service
	PythonInterp           *string       `json:"python_interpreter"` // python interpreter path for custom script tools
	Workers                *int          `json:"workers"`            // number of worker agents at the same time (1..50); live-updates tasks that use the global default
	WorkerPools            *[]WorkerPool `json:"worker_pools"`
	// Task concurrency cap: the maximum number of tasks that are "running" at the
	// same time. Off = no limit. When on, the server queues new tasks above the
	// cap, and starts them when a slot is free.
	ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
	ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
	// The LLM failover switch, and the switch "use the failover chain when a
	// bound profile also fails". Both need a new provider chain, through the
	// changed → applyLLM path below.
	LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
	LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
	// Scope switches of the operation constraints (both on by default). They
	// apply at once, because the planner and worker read them each round.
	ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
	ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
	// Experimental: noa context compaction switch (off by default). Each run
	// reads it at its start, so it applies to the next runs with no agent build.
	NoaCompaction *bool `json:"noa_compaction"`
	// Global settings for finding IM notices. The delivery engine reads all three
	// each round, so a change applies at once, with no agent build or restart.
	NotifyEnabled    *bool   `json:"notify_enabled"`
	NotifyBaseURL    *string `json:"notify_public_base_url"`
	NotifyDigestMins *int    `json:"notify_digest_interval_min"`
}

// settingsFailure is the HTTP status and message of a settings step that failed.
type settingsFailure struct {
	status int
	msg    string
}

// settingsFail returns the failure of a settings step with status and the text
// of err.
func settingsFail(status int, err error) *settingsFailure {
	return &settingsFailure{status: status, msg: err.Error()}
}

// putSettings applies a settings change. A traffic_capture change builds the
// agents again (applyLLM), so that the new proxy, traffic tools and prompt
// apply. When it is off, agents get no proxy config, no traffic tools and no
// proxy prompt text.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req settingsReq
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#SettingsRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if f := s.putEarlySettings(context.WithoutCancel(r.Context()), &req); f != nil {
		writeErr(w, f.status, f.msg)
		return
	}
	changed, f := s.putLLMPoolSettings(&req)
	if f != nil {
		writeErr(w, f.status, f.msg)
		return
	}
	if req.TaskIntelligence != nil || req.CredentialAgent != nil || req.CredentialTraffic != nil {
		if err := s.m.pg.SetIntelligenceSettings(r.Context(), req.TaskIntelligence, req.CredentialAgent, req.CredentialTraffic); err != nil {
			intelligenceError(w, err)
			return
		}
	}
	agentChanged, f := s.putAgentSettings(&req)
	if f != nil {
		writeErr(w, f.status, f.msg)
		return
	}
	f = s.putProxySettings(r.Context(), &req)
	if f != nil {
		writeErr(w, f.status, f.msg)
		return
	}
	searchChanged, f := s.putWebSearchSettings(&req)
	if f != nil {
		writeErr(w, f.status, f.msg)
		return
	}
	if changed || agentChanged || searchChanged {
		// Build the agents again, so that the new proxy, tools, prompt and web
		// search apply (only when the user set an LLM).
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if on {
			if err := s.applyLLM(cfg); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	writeJSON(w, 200, s.settingsPayload())
}

// setBoolSetting saves the bool setting key when v is not nil.
func (s *Server) setBoolSetting(key string, v *bool) *settingsFailure {
	if v == nil {
		return nil
	}
	if err := s.m.pg.SetBool(key, *v); err != nil {
		return settingsFail(500, err)
	}
	return nil
}

// putEarlySettings applies the probe URL check, the constraint, noa, notice,
// worker, concurrency, python and LLM record settings, in this order.
func (s *Server) putEarlySettings(ctx context.Context, req *settingsReq) *settingsFailure {
	if req.EgressProbeURL != nil {
		value := strings.TrimSpace(*req.EgressProbeURL)
		if value != "" {
			checked, err := validateProbeURL(value)
			if err != nil {
				return settingsFail(400, err)
			}
			value = checked
		}
		req.EgressProbeURL = &value
	}
	if f := s.setBoolSetting(settingConstraintsInjectPlanner, req.ConstraintsInjectPlanner); f != nil {
		return f
	}
	if f := s.setBoolSetting(settingConstraintsInjectWorker, req.ConstraintsInjectWorker); f != nil {
		return f
	}
	if req.NoaCompaction != nil {
		// Each run reads the resolver at its start, so a change applies at once
		// to the next runs. No applyLLM build is necessary.
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			return settingsFail(500, err)
		}
	}
	if f := s.putNotifySettings(req); f != nil {
		return f
	}
	if f := s.putWorkerSettings(ctx, req); f != nil {
		return f
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			return settingsFail(500, err)
		}
	}
	if req.LLMRecord != nil {
		// The recorder reads this flag on each call, so a change applies at once.
		// No applyLLM build is necessary.
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			return settingsFail(500, err)
		}
	}
	return nil
}

// putNotifySettings saves the global notice settings. The delivery engine reads
// them again each round, so they apply at once with no restart.
func (s *Server) putNotifySettings(req *settingsReq) *settingsFailure {
	if f := s.setBoolSetting(settingNotifyEnabled, req.NotifyEnabled); f != nil {
		return f
	}
	if req.NotifyBaseURL != nil {
		// Always remove the slash at the end. The back-links come from
		// fmt.Sprintf("%s/function/..."), so a slash at the end gives a
		// double-slash path such as "//function/...".
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			return &settingsFailure{status: 400, msg: "back-link address must start with http:// or https://"}
		}
		if err := s.m.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			return settingsFail(500, err)
		}
	}
	if req.NotifyDigestMins != nil {
		// The minimum is 1 minute. A shorter interval is the same as real-time
		// delivery. For that, set the channel to realtime mode.
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			return &settingsFailure{status: 400, msg: "digest interval must be between 1 and 1440 minutes"}
		}
		if err := s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			return settingsFail(500, err)
		}
	}
	return nil
}

// putWorkerSettings saves the worker pools, the worker count and the task
// concurrency cap.
func (s *Server) putWorkerSettings(ctx context.Context, req *settingsReq) *settingsFailure {
	if f := s.putWorkerPools(ctx, req); f != nil {
		return f
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// Partial PUT: a field that is not in the body keeps its current value.
		// So a change of one does not reset the other.
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on := derefOr(req.ConcurrencyEnabled, curOn)
		limit := derefOr(req.ConcurrencyLimit, curLimit)
		if err := s.m.SetConcurrency(on, limit); err != nil {
			return settingsFail(400, err)
		}
		// Do one pass at once. When off, start all queued tasks. When the cap
		// goes up, fill the new slots. Do not wait for the next tick.
		go s.reconcileConcurrency(context.WithoutCancel(ctx))
	}
	return nil
}

// putWorkerPools saves the worker pools or the legacy worker count.
//
// When both fields are in the body, a non-empty pool list wins and sets the
// worker count to its total. An empty list clears the pools. When workers is
// also in the body, it sets the legacy count for the legacy mode that comes
// back.
func (s *Server) putWorkerPools(ctx context.Context, req *settingsReq) *settingsFailure {
	if req.WorkerPools != nil {
		legacyWorkers := []int(nil)
		if req.Workers != nil {
			legacyWorkers = []int{*req.Workers}
		}
		if err := s.m.setWorkerPoolsContext(ctx, *req.WorkerPools, legacyWorkers...); err != nil {
			return settingsFail(400, err)
		}
		return nil
	}
	// When worker_pools is not in the body, the saved mode does not change. If
	// the DB has a non-empty pool config, its total stays the concurrency, and
	// the server ignores workers on purpose.
	if req.Workers != nil && len(s.m.WorkerPools()) == 0 {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			return settingsFail(400, err)
		}
	}
	return nil
}

// putLLMPoolSettings saves the LLM failover switches. It returns true when the
// agents must build again.
func (s *Server) putLLMPoolSettings(req *settingsReq) (bool, *settingsFailure) {
	changed := false
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			return false, settingsFail(500, err)
		}
		changed = true // the shape of the provider chain changes → build again
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			return false, settingsFail(500, err)
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		// The planner and worker of pinned tasks, and the chat agents of each
		// profile, hold providers from the OLD switch state. Clear them, so that
		// they get the new one.
		s.invalidateProfileAgents()
	}
	return changed, nil
}

// putAgentSettings saves the title, traffic binding, screenshot, opsec and
// traffic capture settings. It returns true when the agents must build again.
func (s *Server) putAgentSettings(req *settingsReq) (bool, *settingsFailure) {
	changed := false
	if f := s.setBoolSetting(db.SettingTaskAutoTitle, req.TaskAutoTitle); f != nil {
		return false, f
	}
	if f := s.setBoolSetting(db.SettingChatAutoTitle, req.ChatAutoTitle); f != nil {
		return false, f
	}
	if f := s.setBoolSetting(settingAgentTrafficBinding, req.AgentTrafficBinding); f != nil {
		return false, f
	}
	if req.BrowserScreenshot != nil {
		if err := s.setReporterBrowserScreenshotVisibility(*req.BrowserScreenshot); err != nil {
			return false, settingsFail(500, err)
		}
		if err := s.m.pg.SetBool(settingBrowserScreenshot, *req.BrowserScreenshot); err != nil {
			return false, settingsFail(500, err)
		}
		// The agent build sets the MCP visibility and the prompt of the reporter.
		// Build again at once, so that the setting applies to the next run, and
		// not only after a later LLM or settings change.
		changed = true
	}
	if f := s.setBoolSetting(settingScreenshotTimestamp, req.ScreenshotTimestamp); f != nil {
		return false, f
	}
	if f := s.setBoolSetting(settingOpsecEnabled, req.OpsecEnabled); f != nil {
		return false, f
	}
	if req.TrafficCapture != nil {
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			return false, settingsFail(500, err)
		}
		changed = true
	}
	return changed, nil
}

// putProxySettings saves the global proxy, the reconnect, rotate and health
// settings, and the egress probe settings.
func (s *Server) putProxySettings(ctx context.Context, req *settingsReq) *settingsFailure {
	if req.GlobalProxy != nil {
		if f := s.putGlobalProxy(ctx, *req.GlobalProxy); f != nil {
			return f
		}
	}
	if req.ProxyReconnectMax != nil || req.ProxyReconnectInterval != nil {
		if err := s.setProxyReconnectSettings(req.ProxyReconnectMax, req.ProxyReconnectInterval); err != nil {
			return settingsFail(400, err)
		}
	}
	if f := s.putProxyPoolSettings(ctx, req); f != nil {
		return f
	}
	if req.EgressProbeURL != nil {
		if err := s.m.pg.SetSetting(settingEgressProbeURL, *req.EgressProbeURL); err != nil {
			return settingsFail(500, err)
		}
	}
	return s.setBoolSetting(settingShowEgressIP, req.ShowEgressIP)
}

// putGlobalProxy saves the global proxy. A masked value keeps the saved proxy.
func (s *Server) putGlobalProxy(ctx context.Context, raw string) *settingsFailure {
	globalProxyValue := strings.TrimSpace(raw)
	if strings.Contains(globalProxyValue, "***") || strings.Contains(globalProxyValue, "******") {
		globalProxyValue = s.m.GlobalProxy()
	}
	var proxyGuards map[string]proxyReconnectGuard
	if globalProxyValue == "" {
		proxyGuards = s.snapshotProxyReconnectGuards(false)
	}
	// A check failure (bad scheme or host) is a client error, not a 500.
	if err := s.m.SetGlobalProxy(globalProxyValue); err != nil {
		return settingsFail(400, err)
	}
	if globalProxyValue == "" && (s.m.proxyPool == nil || len(s.m.proxyPoolEntries()) == 0) {
		s.proxyReconnectSuccessWithGuards(ctx, proxyGuards, nil)
	}
	return nil
}

// putProxyPoolSettings saves the rotate and health settings of the proxy pool
// when the body has one of them. A field that is not in the body keeps its value.
func (s *Server) putProxyPoolSettings(ctx context.Context, req *settingsReq) *settingsFailure {
	if req.ProxyRotateTimed == nil && req.ProxyRotateInterval == nil && req.ProxyRotateFailure == nil && req.ProxyRotateStrategy == nil &&
		req.ProxyHealthThreshold == nil && req.ProxyHealthCooldown == nil && req.ProxyHealthInterval == nil {
		return nil
	}
	rotate := s.m.proxyRotateConfig()
	threshold, cooldown, healthInterval := s.m.proxyHealthConfig()
	timed := derefOr(req.ProxyRotateTimed, rotate.timed)
	interval := secondsOr(req.ProxyRotateInterval, rotate.interval)
	onFailure := derefOr(req.ProxyRotateFailure, rotate.onFailure)
	strategy := rotate.strategy
	if req.ProxyRotateStrategy != nil {
		strategy = strings.TrimSpace(*req.ProxyRotateStrategy)
	}
	threshold = derefOr(req.ProxyHealthThreshold, threshold)
	cooldown = secondsOr(req.ProxyHealthCooldown, cooldown)
	healthInterval = secondsOr(req.ProxyHealthInterval, healthInterval)
	if err := s.m.SetProxyPoolSettings(ctx, timed, int(interval/time.Second), onFailure, strategy, threshold, int(cooldown/time.Second), int(healthInterval/time.Second)); err != nil {
		return settingsFail(400, err)
	}
	select {
	case s.proxyPoolWake <- struct{}{}:
	default:
	}
	return nil
}

// derefOr returns *v, or def when v is nil.
func derefOr[T any](v *T, def T) T {
	if v == nil {
		return def
	}
	return *v
}

// secondsOr returns *v seconds as a duration, or def when v is nil.
func secondsOr(v *int, def time.Duration) time.Duration {
	if v == nil {
		return def
	}
	return time.Duration(*v) * time.Second
}

// putWebSearchSettings saves the web search and DeepSeek search settings. It
// returns true when the agents must build again.
func (s *Server) putWebSearchSettings(req *settingsReq) (bool, *settingsFailure) {
	changed := false
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.DeepSeekSearchKey != nil || req.WebSearchProxy != nil {
		// Use the current state for the fields that are not in the body, so that
		// a partial PUT does not reset them.
		on, backend, _, _, savedSearchProxy := s.m.WebSearch()
		on = derefOr(req.WebSearchEnabled, on)
		backend = derefOr(req.WebSearchBackend, backend)
		if req.WebSearchProxy != nil && (strings.Contains(*req.WebSearchProxy, "***") || strings.Contains(*req.WebSearchProxy, "******")) {
			req.WebSearchProxy = &savedSearchProxy
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.WebSearchProxy); err != nil {
			return false, settingsFail(500, err)
		}
		changed = true
	}
	if req.DeepSeekSearchKey != nil {
		if strings.Contains(*req.DeepSeekSearchKey, "***") {
			*req.DeepSeekSearchKey = s.m.deepSeekSearchKey()
		}
		if err := s.m.setDeepSeekSearchKey(*req.DeepSeekSearchKey); err != nil {
			return false, settingsFail(500, err)
		}
		changed = true
	}
	return changed, nil
}

// setReporterBrowserScreenshotVisibility keeps the browser MCP permission of the
// report writer the same as the screenshot setting. Other agents keep their
// explicit MCP permissions.
func (s *Server) setReporterBrowserScreenshotVisibility(enabled bool) error {
	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || reporter == nil {
		return err
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		return err
	}
	for _, server := range servers {
		if server.Name == browserMCPName {
			// A user who turns screenshots on opts in explicitly. Make the browser
			// MCP usable in the shipped root-based container together with the
			// permission switch. Then the next reporter run gets a browser that
			// works, and not a certain Chromium sandbox error.
			if enabled {
				server.Args = encodeJSON(ensureBrowserMCPArgs(decodeStrSlice(server.Args), true))
				server.Enabled = true
				if _, err := s.m.pg.SaveMCP(server); err != nil {
					return err
				}
			}
			return s.m.pg.ToggleVisibility(reporter.ID, "mcp", server.ID, enabled)
		}
	}
	// An administrator can delete the built-in browser MCP. Keep the setting
	// writable, so that it applies automatically if the server comes back.
	return nil
}

// testWebSearch runs a real "test" search with the given or saved backend,
// proxy and key. It makes sure that the config can get to a search backend, as
// testLLM does. The backend and proxy come from the request, so the test uses
// the changes of the form that are not saved. For an empty API key it uses the
// saved value, so the user does not type it again. It always returns 200 with
// {ok, error?, count?, backend?}.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend           string `json:"web_search_backend"`
		Proxy             string `json:"web_search_proxy"`
		BraveKey          string `json:"brave_search_api_key"`
		TavilyKey         string `json:"tavily_search_api_key"`
		DeepSeekSearchKey string `json:"deepseek_search_api_key"`
	}
	// An empty body is correct: then the test uses only the saved config below.
	if err := decodeOptionalBody(w, r, defaultAPIMaxBodyBytes, "#TestWebSearchRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	_, backend, storedBraveKey, storedTavilyKey, _ := s.m.WebSearch() // semscope: allow(NASA-P10-07) the last result is the saved proxy, not an error
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	// The proxy comes from the form as it is (empty = direct). So the test uses
	// exactly what the form shows. This includes a proxy that the user cleared on purpose
	// to test a direct connection before a save.
	proxy := strings.TrimSpace(req.Proxy)
	// The form does not send saved API keys, because they are secrets. So use
	// the saved keys.
	braveKey := storedBraveKey
	if strings.TrimSpace(req.BraveKey) != "" {
		braveKey = req.BraveKey
	}
	tavilyKey := storedTavilyKey
	if strings.TrimSpace(req.TavilyKey) != "" {
		tavilyKey = req.TavilyKey
	}
	deepSeekKey := s.m.deepSeekSearchKey()
	if strings.TrimSpace(req.DeepSeekSearchKey) != "" {
		deepSeekKey = strings.TrimSpace(req.DeepSeekSearchKey)
	}
	cfg := actool.WebSearchConfig{Backend: backend, BraveAPIKey: braveKey, TavilyAPIKey: tavilyKey, Proxy: proxy}
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		testDeepSeekSearch(w, r, deepSeekKey, proxy, backend)
		return
	}
	// A hard limit, so that a slow or blocked proxy cannot stop the request.
	ctx, cancel := context.WithTimeout(r.Context(), webSearchTestWall)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, cfg, "test", 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "search returned 0 results (possibly rate-limited, or the proxy is unreachable)", "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

// webSearchTestWall is the time limit of a web search test.
const webSearchTestWall = 30 * time.Second

// testDeepSeekSearch runs the web search test with the DeepSeek backend.
func testDeepSeekSearch(w http.ResponseWriter, r *http.Request, key, proxy, backend string) {
	ctx, cancel := context.WithTimeout(r.Context(), webSearchTestWall)
	defer cancel()
	count, err := agent.DeepSeekSearchProbe(ctx, key, proxy, "DeepSeek company official website", 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": count > 0, "count": count, "backend": backend})
}
