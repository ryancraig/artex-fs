package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, proxy := s.m.WebSearch()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // even when disabled, echo a sensible default back to the UI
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
		"web_search_proxy":                     maskSecrets(proxy),             // dedicated egress proxy (http/https/socks5), empty = direct
		"global_proxy":                         maskSecrets(s.m.GlobalProxy()), // global egress proxy (http/https/socks5), all target traffic goes through it, empty = direct
		"proxy_pool":                           func() []ProxyPoolEntry { e, _, _ := s.m.ProxyPoolSnapshot(); return e }(),
		"proxy_pool_active_id":                 func() string { _, a, _ := s.m.ProxyPoolSnapshot(); return a }(),
		"proxy_pool_switch_log":                func() []ProxySwitchLog { _, _, l := s.m.ProxyPoolSnapshot(); return l }(),
		"proxy_rotate_timed_enabled":           s.m.pg.GetBool(settingProxyRotateTimed, false),
		"proxy_rotate_interval_seconds":        proxyIntSetting(s.m.pg, settingProxyRotateInterval, defaultProxyRotateInterval),
		"proxy_rotate_on_failure":              s.m.pg.GetBool(settingProxyRotateFailure, false),
		"proxy_rotate_strategy": func() string {
			v, ok, _ := s.m.pg.GetSetting(settingProxyRotateStrategy)
			if ok && (v == "random" || v == "sequential") {
				return v
			}
			return "sequential"
		}(),
		"proxy_health_fail_threshold":         proxyIntSetting(s.m.pg, settingProxyHealthThreshold, defaultProxyHealthThreshold),
		"proxy_health_cooldown_seconds":       proxyIntSetting(s.m.pg, settingProxyHealthCooldown, defaultProxyHealthCooldown),
		"proxy_health_check_interval_seconds": proxyIntSetting(s.m.pg, settingProxyHealthInterval, defaultProxyHealthInterval),
		"proxy_reconnect_max_attempts":        func() int { n, _ := s.proxyReconnectConfig(); return n }(),
		"proxy_reconnect_interval_seconds":    func() int { _, d := s.proxyReconnectConfig(); return int(d / time.Second) }(),
		"show_egress_ip":                      s.m.pg.GetBool(settingShowEgressIP, false),
		"egress_probe_url":                    s.m.EgressProbeURL(),
		"python_interpreter":                  strings.TrimSpace(pyStored), // user-set/auto-set value (empty = use runtime detection)
		"workers":                             s.m.Workers(),               // number of concurrent worker agents (default 3); live-updates tasks that use the global default
		"worker_pools":                        s.m.WorkerPools(),           // when non-empty, worker sessions are bound in pool order
		"task_concurrency_enabled":            concOn,                      // task concurrency cap switch (off by default)
		"task_concurrency_limit":              concLimit,                   // cap on simultaneously running tasks (default 5 once enabled)
		// LLM failover. Off by default; when on, agents on the global active profile switch
		// to the next profile automatically when the current one is unavailable.
		// bind_fallback only matters while failover is on (off by default).
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// Operation-constraint injection scope (both on by default): splice this task's allow/deny constraints into the corresponding agent's system prompt.
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// Experimental: noa model-driven context compaction (off by default). When on, noa
		// takes over context compaction for the four agent types the platform wires in,
		// replacing the built-in compaction; read once per run, applies to runs started afterwards.
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// Global settings for finding IM notifications. Channels themselves are a separate
		// resource managed via /api/notify/*; only the three "apply to every channel"
		// settings live here.
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
	}
}

// notifyPublicBaseURL reads the external address used for notification back-links.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin reads the digest interval (minutes), falling back to the default
// when invalid or unconfigured. The default is echoed rather than an empty string so the UI
// can fill the input with the value actually in effect.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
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

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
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
		LLMRecord           *bool `json:"llm_record"` // LLM recording switch (off by default); takes effect immediately, no agent rebuild needed
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear.
		WebSearchEnabled       *bool         `json:"web_search_enabled"`
		WebSearchBackend       *string       `json:"web_search_backend"`
		BraveKey               *string       `json:"brave_search_api_key"`
		TavilyKey              *string       `json:"tavily_search_api_key"`
		DeepSeekSearchKey      *string       `json:"deepseek_search_api_key"`
		WebSearchProxy         *string       `json:"web_search_proxy"` // dedicated egress proxy (http/https/socks5); null = unchanged, "" = clear
		GlobalProxy            *string       `json:"global_proxy"`     // global egress proxy (http/https/socks5); null = unchanged, "" = clear (direct)
		ProxyRotateTimed       *bool         `json:"proxy_rotate_timed_enabled"`
		ProxyRotateInterval    *int          `json:"proxy_rotate_interval_seconds"`
		ProxyRotateFailure     *bool         `json:"proxy_rotate_on_failure"`
		ProxyRotateStrategy    *string       `json:"proxy_rotate_strategy"`
		ProxyHealthThreshold   *int          `json:"proxy_health_fail_threshold"`
		ProxyHealthCooldown    *int          `json:"proxy_health_cooldown_seconds"`
		ProxyHealthInterval    *int          `json:"proxy_health_check_interval_seconds"`
		ProxyReconnectMax      *int          `json:"proxy_reconnect_max_attempts"`
		ProxyReconnectInterval *int          `json:"proxy_reconnect_interval_seconds"`
		ShowEgressIP           *bool         `json:"show_egress_ip"`     // show the direct/global-proxy egress IP in the top bar; off by default
		EgressProbeURL         *string       `json:"egress_probe_url"`   // null = unchanged; empty string = the default public probe service
		PythonInterp           *string       `json:"python_interpreter"` // python interpreter path for custom script tools
		Workers                *int          `json:"workers"`            // number of concurrent worker agents (1..50); live-updates tasks that use the global default
		WorkerPools            *[]WorkerPool `json:"worker_pools"`
		// Task concurrency cap: the maximum number of simultaneously "running" tasks. Off = unlimited; when on, new tasks beyond the cap are queued and start automatically once a slot frees up.
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		// The LLM failover switch + the "fall back to the failover chain when a bound profile
		// fails too" switch. Both need the provider chain rebuilt to take effect, via the
		// changed → applyLLM path below.
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// Operation-constraint injection scope switches (both on by default); take effect immediately (planner/worker read them every round), no agent rebuild needed.
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// Experimental: noa context compaction switch (off by default); read per run, applies to runs started afterwards, no agent rebuild needed.
		NoaCompaction *bool `json:"noa_compaction"`
		// Global settings for finding IM notifications. The delivery engine reads all three
		// once per round, so changes take effect immediately with no agent rebuild or restart.
		NotifyEnabled    *bool   `json:"notify_enabled"`
		NotifyBaseURL    *string `json:"notify_public_base_url"`
		NotifyDigestMins *int    `json:"notify_digest_interval_min"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#SettingsRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if req.EgressProbeURL != nil {
		value := strings.TrimSpace(*req.EgressProbeURL)
		if value != "" {
			checked, err := validateProbeURL(value)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			value = checked
		}
		req.EgressProbeURL = &value
	}
	if req.ConstraintsInjectPlanner != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NoaCompaction != nil {
		// The resolver is read per run, so a toggle applies immediately to runs started afterwards; no applyLLM rebuild needed.
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// Global notification settings: the delivery engine re-reads them every round, so they take effect immediately with no restart.
	if req.NotifyEnabled != nil {
		if err := s.m.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyBaseURL != nil {
		// Always trim the trailing slash: back-links are built with
		// fmt.Sprintf("%s/function/..."), so keeping it would produce a double-slash path
		// like "//function/...".
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "back-link address must start with http:// or https://")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyDigestMins != nil {
		// Floor of 1 minute: a shorter interval amounts to real-time delivery, in which case the channel should simply be switched to realtime mode.
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			writeErr(w, 400, "digest interval must be between 1 and 1440 minutes")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// A non-empty pool list takes precedence when both fields are present and
	// synchronizes workers to its total. An empty list clears pools; when workers
	// is also present it sets the legacy count for the newly restored legacy mode.
	if req.WorkerPools != nil {
		legacyWorkers := []int(nil)
		if req.Workers != nil {
			legacyWorkers = []int{*req.Workers}
		}
		if err := s.m.SetWorkerPools(*req.WorkerPools, legacyWorkers...); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	} else if req.Workers != nil {
		// An omitted worker_pools field leaves the saved mode unchanged. If a
		// non-empty pool configuration is already saved, its total remains the
		// authoritative concurrency and workers is deliberately ignored.
		if len(s.m.WorkerPools()) == 0 {
			if err := s.m.SetWorkers(*req.Workers); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// Partial PUT: fields not provided fall back to the current values, so changing one does not reset the other.
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on, limit := curOn, curLimit
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// Reconcile once right away: release everything queued when disabled, fill the new slots when the cap is raised, without waiting for the next tick.
		go s.reconcileConcurrency()
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecord != nil {
		// The recorder reads this flag on every call, so a toggle takes effect immediately; no applyLLM rebuild needed.
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	changed := false
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true // the provider chain itself changes shape → rebuild
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
	}
	if req.TaskIntelligence != nil || req.CredentialAgent != nil || req.CredentialTraffic != nil {
		if err := s.m.pg.SetIntelligenceSettings(r.Context(), req.TaskIntelligence, req.CredentialAgent, req.CredentialTraffic); err != nil {
			intelligenceError(w, err)
			return
		}
	}
	if req.TaskAutoTitle != nil {
		if err := s.m.pg.SetBool(db.SettingTaskAutoTitle, *req.TaskAutoTitle); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ChatAutoTitle != nil {
		if err := s.m.pg.SetBool(db.SettingChatAutoTitle, *req.ChatAutoTitle); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AgentTrafficBinding != nil {
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.BrowserScreenshot != nil {
		if err := s.setReporterBrowserScreenshotVisibility(*req.BrowserScreenshot); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := s.m.pg.SetBool(settingBrowserScreenshot, *req.BrowserScreenshot); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		// The reporter's MCP visibility and prompt are assembled when agents are
		// built. Rebuild immediately so the setting applies to the next run,
		// rather than only after a later unrelated LLM/settings change.
		changed = true
	}
	if req.ScreenshotTimestamp != nil {
		if err := s.m.pg.SetBool(settingScreenshotTimestamp, *req.ScreenshotTimestamp); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.OpsecEnabled != nil {
		if err := s.m.pg.SetBool(settingOpsecEnabled, *req.OpsecEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficCapture != nil {
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.GlobalProxy != nil {
		globalProxyValue := strings.TrimSpace(*req.GlobalProxy)
		if strings.Contains(globalProxyValue, "***") || strings.Contains(globalProxyValue, "******") {
			globalProxyValue = s.m.GlobalProxy()
		}
		var proxyGuards map[string]proxyReconnectGuard
		if globalProxyValue == "" {
			proxyGuards = s.snapshotProxyReconnectGuards(false)
		}
		// Validation failure (bad scheme/host) is a client error, not a 500.
		if err := s.m.SetGlobalProxy(globalProxyValue); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if globalProxyValue == "" && (s.m.proxyPool == nil || len(s.m.proxyPoolEntries()) == 0) {
			s.proxyReconnectSuccessWithGuards(proxyGuards, nil)
		}
	}
	if req.ProxyReconnectMax != nil || req.ProxyReconnectInterval != nil {
		if err := s.setProxyReconnectSettings(req.ProxyReconnectMax, req.ProxyReconnectInterval); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.ProxyRotateTimed != nil || req.ProxyRotateInterval != nil || req.ProxyRotateFailure != nil || req.ProxyRotateStrategy != nil || req.ProxyHealthThreshold != nil || req.ProxyHealthCooldown != nil || req.ProxyHealthInterval != nil {
		timed, interval, onFailure, strategy := s.m.proxyRotateConfig()
		threshold, cooldown, healthInterval := s.m.proxyHealthConfig()
		if req.ProxyRotateTimed != nil {
			timed = *req.ProxyRotateTimed
		}
		if req.ProxyRotateInterval != nil {
			interval = time.Duration(*req.ProxyRotateInterval) * time.Second
		}
		if req.ProxyRotateFailure != nil {
			onFailure = *req.ProxyRotateFailure
		}
		if req.ProxyRotateStrategy != nil {
			strategy = strings.TrimSpace(*req.ProxyRotateStrategy)
		}
		if req.ProxyHealthThreshold != nil {
			threshold = *req.ProxyHealthThreshold
		}
		if req.ProxyHealthCooldown != nil {
			cooldown = time.Duration(*req.ProxyHealthCooldown) * time.Second
		}
		if req.ProxyHealthInterval != nil {
			healthInterval = time.Duration(*req.ProxyHealthInterval) * time.Second
		}
		if err := s.m.SetProxyPoolSettings(timed, int(interval/time.Second), onFailure, strategy, threshold, int(cooldown/time.Second), int(healthInterval/time.Second)); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		select {
		case s.proxyPoolWake <- struct{}{}:
		default:
		}
	}
	if req.EgressProbeURL != nil {
		if err := s.m.pg.SetSetting(settingEgressProbeURL, *req.EgressProbeURL); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ShowEgressIP != nil {
		if err := s.m.pg.SetBool(settingShowEgressIP, *req.ShowEgressIP); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.DeepSeekSearchKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if req.WebSearchProxy != nil && (strings.Contains(*req.WebSearchProxy, "***") || strings.Contains(*req.WebSearchProxy, "******")) {
			_, _, _, _, savedSearchProxy := s.m.WebSearch()
			req.WebSearchProxy = &savedSearchProxy
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.WebSearchProxy); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.DeepSeekSearchKey != nil {
		if strings.Contains(*req.DeepSeekSearchKey, "***") {
			*req.DeepSeekSearchKey = s.m.deepSeekSearchKey()
		}
		if err := s.m.setDeepSeekSearchKey(*req.DeepSeekSearchKey); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if changed {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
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

// setReporterBrowserScreenshotVisibility keeps the report writer's browser MCP
// permission in sync with the screenshot setting. Other agents retain their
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
			// Turning screenshots on is an explicit opt-in. Make the browser MCP
			// usable in the shipped root-based container at the same time as the
			// permission toggle, so the next reporter run gets a working browser
			// instead of a deterministic Chromium sandbox error.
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
	// The built-in browser MCP may be deleted by an administrator. Keep the
	// setting writable so it takes effect automatically if the server returns.
	return nil
}

// testWebSearch runs a real "test" search with the given (or currently saved)
// backend/proxy/key to verify the config can actually reach a search backend —
// mirroring testLLM. Backend/proxy come from the request (so the form's unsaved
// edits are tested); empty API keys fall back to stored values so the user need
// not retype them. Always 200 with {ok, error?, count?, backend?}.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend           string `json:"web_search_backend"`
		Proxy             string `json:"web_search_proxy"`
		BraveKey          string `json:"brave_search_api_key"`
		TavilyKey         string `json:"tavily_search_api_key"`
		DeepSeekSearchKey string `json:"deepseek_search_api_key"`
	}
	// Empty body is fine — fall back entirely to the saved config below.
	if err := decodeOptionalBody(w, r, defaultAPIMaxBodyBytes, "#TestWebSearchRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	_, backend, storedBraveKey, storedTavilyKey, _ := s.m.WebSearch()
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	// Proxy is taken from the form as-is (empty = direct), so testing reflects exactly
	// what's shown — including an intentional "clear proxy to test direct" before saving.
	proxy := strings.TrimSpace(req.Proxy)
	// API keys are secrets the form omits when already saved, so fall back to stored.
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
	// Hard cap so a slow/blocked proxy can't hang the request.
	wall := 30 * time.Second
	probeQuery := "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		ctx, cancel := context.WithTimeout(r.Context(), wall)
		defer cancel()
		count, err := agent.DeepSeekSearchProbe(ctx, deepSeekKey, proxy, "DeepSeek company official website", 3)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": count > 0, "count": count, "backend": backend})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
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
