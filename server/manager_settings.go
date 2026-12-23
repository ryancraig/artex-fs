package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/agent"
	pgdb "github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/traffic"
)

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture      = "traffic_capture"
	settingBrowserScreenshot   = "browser_screenshot_enabled"
	settingScreenshotTimestamp = "browser_screenshot_timestamp_enabled"
	settingOpsecEnabled        = "opsec_enabled"
	settingAgentTrafficBinding = "agent_traffic_binding"
	settingWebSearchOn         = "web_search_enabled"
	settingWebSearchBackend    = "web_search_backend"
	settingBraveKey            = "brave_search_api_key"
	settingTavilyKey           = "tavily_search_api_key"
	settingDeepSeekSearchKey   = "deepseek_search_api_key"
	settingWebSearchProxy      = "web_search_proxy"
	// settingGlobalProxy is the global egress proxy for all target traffic
	// (http/https/socks5). Empty = direct. Distinct from web_search_proxy (which
	// only routes the search backend) and the per-profile LLM proxy.
	settingGlobalProxy  = "global_proxy"
	settingShowEgressIP = "show_egress_ip"
	settingWorkers      = "workers"
	settingWorkerPools  = "worker_pools"
	settingLLMRecord    = "llm_record"
	// LLM failover. Off by default. When on, the agents that use the "globally active profile"
	// change automatically to the next profile when the current one is not available.
	// Examples: insufficient balance / invalid key / rate limit / service error.
	// settingLLMPoolBindFallback is important only while failover is on. It is off by default:
	// an agent or task with an explicit profile binding uses only that profile and fails when it fails.
	// When on, a bound profile that fails also falls back to the failover chain.
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// Task concurrency limit: switch + limit value. Off by default; when on the default limit is 5 (see defaultConcurrencyLimit).
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// Experimental: noa model-driven context compaction (norma v0.4.0). Off by default. When on,
	// noa does the context compaction for the four agent kinds of the platform
	// (planner/worker/main agent/chat) in place of the built-in compaction.
	// The server reads it one time for each run; a change affects only the runs that start after it.
	settingNoaCompaction = "noa_compaction"
	// defaultWebSearchBackend applies when web search is on but the user selected no backend.
	defaultWebSearchBackend = "ddgs"
	// deepSeekWebSearchBackend calls DeepSeek's independent web-search API.
	deepSeekWebSearchBackend = "deepseek"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
	// defaultConcurrencyLimit is the cap of tasks that run at the same time when the feature
	// is on but the user saved no explicit limit.
	defaultConcurrencyLimit = 5
	// Default states for core evidence/intelligence toggles when unset in DB.
	// Browser screenshots stay off until an operator turns them on. When an operator turns them on,
	// this also turns on the built-in browser MCP, which runs Chromium without its
	// sandbox against target pages. Upstream v0.3.32 sets this to on by default.
	defaultBrowserScreenshot   = false
	defaultScreenshotTimestamp = true
	defaultAgentTrafficBinding = true
)

// WorkerPool binds a number of worker slots to one LLM profile. The JSON form keeps profile IDs
// as strings, the same as the frontend LLMProfile API.
type WorkerPool struct {
	ProfileID int64 `json:"profile_id,string"`
	Workers   int   `json:"workers"`
}

// UnmarshalJSON accepts profile_id as a JSON integer or as a numeric string.
func (p *WorkerPool) UnmarshalJSON(data []byte) error {
	var raw struct {
		ProfileID json.RawMessage `json:"profile_id"`
		Workers   int             `json:"workers"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var id int64
	if err := json.Unmarshal(raw.ProfileID, &id); err != nil {
		var text string
		if err := json.Unmarshal(raw.ProfileID, &text); err != nil {
			return fmt.Errorf("profile_id must be an integer or a numeric string")
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			return fmt.Errorf("profile_id must be an integer or a numeric string")
		}
		id = parsed
	}
	p.ProfileID, p.Workers = id, raw.Workers
	return nil
}

// WorkerSlot is the concrete routing plan for one task run.
type WorkerSlot struct {
	Name      string
	ProfileID int64 // zero means legacy task-router resolution
}

// ValidateWorkerPools checks the pool shape and does not need a database. It refuses pool
// entries with duplicate profile IDs, so each profile has one
// clear slot group in the saved order.
func ValidateWorkerPools(pools []WorkerPool) error {
	if len(pools) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(pools))
	total := 0
	for _, pool := range pools {
		if pool.ProfileID <= 0 {
			return fmt.Errorf("profile_id in worker_pools must be greater than 0")
		}
		if pool.Workers <= 0 {
			return fmt.Errorf("workers in worker_pools must be greater than 0")
		}
		if seen[pool.ProfileID] {
			return fmt.Errorf("duplicate profile_id %d in worker_pools", pool.ProfileID)
		}
		seen[pool.ProfileID] = true
		if total > 50-pool.Workers {
			return fmt.Errorf("the total Worker count in worker_pools must be between 1 and 50")
		}
		total += pool.Workers
	}
	if total < 1 || total > 50 {
		return fmt.Errorf("the total Worker count in worker_pools must be between 1 and 50")
	}
	return nil
}

// ExpandWorkerSlots expands pools in their saved order; invalid or empty legacy
// settings use the historical worker count (default 3).
func ExpandWorkerSlots(pools []WorkerPool, legacy int) ([]WorkerSlot, error) {
	if err := ValidateWorkerPools(pools); err != nil {
		return nil, err
	}
	if len(pools) == 0 {
		if legacy <= 0 {
			legacy = defaultWorkers
		}
		if legacy > pgdb.MaxTaskWorkerCount {
			legacy = pgdb.MaxTaskWorkerCount
		}
		slots := make([]WorkerSlot, legacy)
		for i := range slots {
			slots[i] = WorkerSlot{Name: fmt.Sprintf("work#%d", i+1)}
		}
		return slots, nil
	}
	slots := make([]WorkerSlot, 0)
	for _, pool := range pools {
		for i := 0; i < pool.Workers; i++ {
			slots = append(slots, WorkerSlot{ProfileID: pool.ProfileID})
		}
	}
	for i := range slots {
		slots[i].Name = fmt.Sprintf("work#%d", i+1)
	}
	return slots, nil
}

// ConcurrencyLimit tells if the cap of tasks that run at the same time is on.
// It also gives its limit (default 5 when on but not set). limit is always >=1 when on.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, ok := storedSetting(m.pg, settingConcurrencyOn)
	if !ok || strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok := storedSetting(m.pg, settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency stores the concurrency cap of running tasks. A limit<1 becomes the default limit.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

// Workers returns the configured concurrent work-agent count (default 3),
// capped at the supported maximum even for settings saved by older versions.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	if n > pgdb.MaxTaskWorkerCount {
		return pgdb.MaxTaskWorkerCount
	}
	return n
}

// WorkerPools returns the saved worker pools, or an empty list when the setting is not set or not valid.
func (m *Manager) WorkerPools() []WorkerPool {
	v, ok, err := m.pg.GetSetting(settingWorkerPools)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return []WorkerPool{}
	}
	var pools []WorkerPool
	if json.Unmarshal([]byte(v), &pools) != nil || ValidateWorkerPools(pools) != nil {
		return []WorkerPool{}
	}
	if pools == nil {
		return []WorkerPool{}
	}
	return pools
}

// SetWorkerPools checks the profile references when it saves, and atomically
// makes the legacy workers setting equal to the pool total. An empty slice
// puts back the legacy mode; an optional legacy count applies when it clears the pools.
func (m *Manager) SetWorkerPools(pools []WorkerPool, legacyWorkers ...int) error {
	return m.setWorkerPoolsContext(context.Background(), pools, legacyWorkers...)
}

// setWorkerPoolsContext is SetWorkerPools with the context of the caller for the database write.
func (m *Manager) setWorkerPoolsContext(ctx context.Context, pools []WorkerPool, legacyWorkers ...int) error {
	if pools == nil {
		pools = []WorkerPool{}
	}
	if err := ValidateWorkerPools(pools); err != nil {
		return err
	}
	if err := m.checkPoolProfiles(pools); err != nil {
		return err
	}
	b, err := json.Marshal(pools)
	if err != nil {
		return err
	}
	workerCount, err := m.poolWorkerCount(pools, legacyWorkers)
	if err != nil {
		return err
	}
	if err := m.pg.SetSettingsAtomic(ctx, map[string]string{
		settingWorkerPools: string(b),
		settingWorkers:     strconv.Itoa(workerCount),
	}); err != nil {
		return err
	}
	m.notifyWorkerConfigChanged()
	return nil
}

// checkPoolProfiles makes sure that each pool profile is there and is not a judge-only (jev) profile.
func (m *Manager) checkPoolProfiles(pools []WorkerPool) error {
	for _, pool := range pools {
		profile, err := m.pg.ProfileByID(pool.ProfileID)
		if err != nil {
			return err
		}
		if profile == nil {
			return fmt.Errorf("profile_id %d in worker_pools does not exist", pool.ProfileID)
		}
		if profile.Format == "jev" {
			return pgdb.ErrJevProfileJudgeOnly
		}
	}
	return nil
}

// poolWorkerCount returns the legacy workers value to save with pools: the pool total,
// else the optional legacy count, else the current count.
func (m *Manager) poolWorkerCount(pools []WorkerPool, legacyWorkers []int) (int, error) {
	workerCount := m.Workers()
	if len(pools) > 0 {
		workerCount = 0
		for _, pool := range pools {
			workerCount += pool.Workers
		}
		return workerCount, nil
	}
	if len(legacyWorkers) > 0 {
		if legacyWorkers[0] <= 0 || legacyWorkers[0] > pgdb.MaxTaskWorkerCount {
			return 0, fmt.Errorf("workers must be between 1 and %d", pgdb.MaxTaskWorkerCount)
		}
		workerCount = legacyWorkers[0]
	}
	return workerCount, nil
}

// SetWorkers stores the count of concurrent work agents and updates the live tasks.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 || n > pgdb.MaxTaskWorkerCount {
		return fmt.Errorf("workers must be between 1 and %d", pgdb.MaxTaskWorkerCount)
	}
	if err := m.pg.SetSetting(settingWorkers, strconv.Itoa(n)); err != nil {
		return err
	}
	m.notifyWorkerConfigChanged()
	return nil
}

// TrafficEnabled tells if traffic capture is on (default off). When off,
// the server gives no proxy, traffic tools or prompt to the agents (it records nothing).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// SetTrafficEnabled stores and applies the traffic-capture switch. Callers must
// make the agents again (applyLLM) after it, so that the new proxy, tools and prompt apply.
func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficOn = on
	m.mu.Unlock()
	// Add (on) or remove (off) the recording proxy and CA on the browser MCP, so that
	// Playwright goes through the MITM. This must run after the flag change above,
	// because ProxyAddr/ProxyCACert obey it. putSettings then makes the agents again (applyLLM),
	// which starts the MCP again with the new args/env.
	m.syncBrowserMCPProxy()
	return nil
}

// LLMRecordEnabled tells if the record of LLM requests and responses is on
// (default off; settings.llm_record). The recorder reads this on each call, so a
// change applies at once, and the agents stay the same.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// SetLLMRecordEnabled stores and applies the LLM-record switch. It applies at
// once: applyLLM is not necessary, because the recorder reads the flag on each call.
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

// NoaCompactionEnabled tells if the experimental noa context compaction
// is on (default off; settings.noa_compaction). The resolver reads it for each agent run,
// so a change applies on the next run, and the agents stay the same.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// SetNoaCompaction stores the noa switch. It applies on the next agent run:
// the resolver reads it for each run, so the agents stay the same.
func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

// LLMPoolEnabled tells if LLM failover is on (default off;
// settings.llm_pool_enabled). applyLLM reads it when it makes the provider chain,
// so a change needs new agents. putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled stores the failover switch. Callers make the agents again
// (applyLLM) after it, so that it applies.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback tells if an agent or task with a binding to a specific
// profile still falls back to the chain when that profile fails. The default is off:
// a binding is exclusive and fails when it fails. It is important only while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// SetLLMPoolBindFallback stores the fallback switch for bound profiles. Callers
// make the agents again (applyLLM) after it.
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

// WebSearch returns the current web-search config: the on/off state and the
// backend ("ddgs" | "brave-free" | "tavily"). It also gives the Brave API key and the Tavily API
// key (each empty unless set), and the dedicated egress proxy (empty = direct).
func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.webSearchProxy
}

// WebSearchOpts returns the config as the agent-package struct that the server gives
// to each agent. It is off when the switch is off. It is also off when the selected backend needs a key but has no key.
// So a backend with half a config never removes the tool with no message when the session starts.
func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	if on && backend == deepSeekWebSearchBackend && m.deepSeekSearchKey() == "" {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekAPIKey = m.deepSeekSearchKey()
	}
	return o
}

func (m *Manager) deepSeekSearchKey() string {
	key, ok := storedSetting(m.pg, settingDeepSeekSearchKey)
	if !ok {
		return ""
	}
	return strings.TrimSpace(key)
}

func (m *Manager) setDeepSeekSearchKey(key string) error {
	return m.pg.SetSetting(settingDeepSeekSearchKey, strings.TrimSpace(key))
}

// SetWebSearch stores and applies the web-search settings. When braveKey, tavilyKey or
// proxy is nil, the function does not change it. So a change of the switch does not remove a saved
// key or proxy; give a pointer to "" to clear it. Callers must make the agents again (applyLLM)
// after it, so that the settings apply.
func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn = on
	m.webSearchBackend = backend
	m.mu.Unlock()
	if braveKey != nil {
		if err := m.pg.SetSetting(settingBraveKey, *braveKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.braveKey = *braveKey
		m.mu.Unlock()
	}
	if tavilyKey != nil {
		if err := m.pg.SetSetting(settingTavilyKey, *tavilyKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.tavilyKey = *tavilyKey
		m.mu.Unlock()
	}
	if proxy != nil {
		p := strings.TrimSpace(*proxy)
		if err := m.pg.SetSetting(settingWebSearchProxy, p); err != nil {
			return err
		}
		m.mu.Lock()
		m.webSearchProxy = p
		m.mu.Unlock()
	}
	return nil
}

// browserMCPName is the seeded Playwright MCP. The server keeps its proxy args and CA env
// the same as the traffic-capture switch.
const browserMCPName = "browser"

// syncBrowserMCPProxy makes the proxy args and CA env of the seeded browser MCP agree with
// the current traffic-capture state. Capture on → send Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS).
// Capture off → remove both. It is idempotent, and it does nothing if the user deleted or renamed the
// MCP. Call it WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
func (m *Manager) syncBrowserMCPProxy() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser proxy sync: failed to read the MCP list: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return // user removed/renamed it — leave it alone
	}

	proxy := m.ProxyAddr()  // "" when capture off
	cert := m.ProxyCACert() // "" when capture off

	screenshotOn := m.pg.GetBool(settingBrowserScreenshot, defaultBrowserScreenshot)
	args := ensureBrowserMCPArgs(stripProxyArgs(decodeStrSlice(srv.Args)), screenshotOn)
	env := decodeStrMap(srv.Env)
	// The enabled flag belongs to the operator. This sync only keeps the launch
	// arguments correct, and it never turns a disabled browser MCP back on. The
	// explicit action that turns it on is the screenshot setting
	// (setReporterBrowserScreenshotVisibility).
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser proxy sync failed: %v", err)
		return
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP now uses capture proxy %s (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP capture proxy config removed")
	}
}

// ensureBrowserMCPArgs keeps the built-in Playwright MCP able to run in the
// application container. The release image intentionally runs the service
// as root. In that mode Chromium does not start unless it gets --no-sandbox.
// When report screenshots are on, also use the isolated profile mode of Playwright.
// Then each MCP stdio client gets a browser context in memory. So report writers
// that run at the same time cannot compete for the same persistent profile lock.
// Keep this change idempotent, so that the server repairs an old database
// when it next aligns the browser MCP (also after a restart).
func ensureBrowserMCPArgs(args []string, screenshotEnabled bool) []string {
	out := append([]string(nil), args...)
	if !hasBrowserArg(out, "--browser") {
		// @playwright/mcp uses channel="chrome" (/opt/google/chrome/chrome) by default,
		// and slim/arm64 containers do not have it. Explicitly select the bundled
		// Chromium of Playwright, unless the user set another browser.
		out = append(out, "--browser", "chromium")
	}
	if !hasBrowserArg(out, "--headless") {
		out = append(out, "--headless")
	}
	if !hasBrowserArg(out, "--no-sandbox") {
		out = append(out, "--no-sandbox")
	}
	if screenshotEnabled && !hasBrowserArg(out, "--ignore-https-errors") {
		out = append(out, "--ignore-https-errors")
	}
	if screenshotEnabled && !hasBrowserArg(out, "--isolated") {
		// Playwright refuses --isolated together with --user-data-dir. The
		// screenshot opt-in intentionally prefers independent contexts for each run.
		// So remove an old or custom persistent profile flag before the isolated mode
		// starts. So an old database row cannot add back
		// the shared-profile lock after an upgrade.
		out = append(dropUserDataDir(out), "--isolated")
	}
	return out
}

// hasBrowserArg tells if args has the flag want, as "--flag" or as "--flag=value".
func hasBrowserArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want || strings.HasPrefix(arg, want+"=") {
			return true
		}
	}
	return false
}

// dropUserDataDir removes the --user-data-dir flag and its value from args.
func dropUserDataDir(args []string) []string {
	filtered := make([]string, 0, len(args)+1)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--user-data-dir" {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "--user-data-dir=") {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}

// stripProxyArgs removes all --proxy-server/--proxy-bypass flags (as "--flag val"
// and as "--flag=val"). So the caller can add them again cleanly from the current state.
// It does not change the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // also skip the value after it
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// decodeStrSlice decodes a stored JSON string array, the same as jsonStrSlice.
func decodeStrSlice(raw json.RawMessage) []string { return jsonStrSlice(raw) }

// decodeStrMap decodes a stored JSON string map, the same as jsonStrMap.
func decodeStrMap(raw json.RawMessage) map[string]string { return jsonStrMap(raw) }

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// ProxyAddr returns the egress proxy address that agents send target traffic through.
//   - capture ON  → the recording MITM proxy. It goes out through the global
//     proxy when one is set. Agents also get its CA (see ProxyCACert).
//   - capture OFF → the global egress proxy directly (empty CA: real target
//     certs). It is "" when no global proxy is set (direct, no recording).
//
// So the global proxy applies in both modes. When capture is on, it is the upstream of the MITM.
// When capture is off, it is in the bash env / WebFetch of the agent.
func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.ProxyAddr()
	}
	m.mu.RLock()
	global := m.globalProxy
	m.mu.RUnlock()
	if (global != "" || m.proxyPoolConfigured.Load()) && m.forwardProxy != nil {
		return m.forwardProxy.Addr()
	}
	return maskSecrets(global)
}

// ProxyCACert returns the CA cert path that agents must trust to verify HTTPS through
// the egress proxy. It is not empty ONLY when traffic capture is on (the MITM signs
// the certs again). When capture is off, the agents use the global proxy directly.
// That proxy is a plain forwarder that keeps the real target certs, so it needs no custom CA. An empty value is
// also the "recording off" signal for the worker (see workerSystem).
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

// GlobalProxy returns the configured global egress proxy URL (empty = direct).
func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// SetGlobalProxy checks, stores and applies the global egress proxy
// (http/https/socks5, optional user:pass; empty = direct). It changes the upstream of the MITM
// at once. Callers must make the agents again (applyLLM) after it, so that the
// capture-off path (bash env / WebFetch) also gets the change.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return fmt.Errorf("%s", maskSecrets(err.Error()))
		}
	}
	if m.proxyPool != nil {
		if handled, err := m.setGlobalProxyPool(raw); handled {
			return err
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			return err
		}
	}
	m.syncBrowserMCPProxy()
	return nil
}

// setGlobalProxyPool applies raw to the proxy pool. It returns handled=true when the pool
// owns the setting, and then SetGlobalProxy must return err and do nothing more.
func (m *Manager) setGlobalProxyPool(raw string) (handled bool, err error) {
	m.proxyPool.mu.Lock()
	managed := len(m.proxyPool.entries) > 0
	if !managed && raw != "" {
		m.proxyPool.entries = []proxyPoolEntry{{ProxyPoolEntry: ProxyPoolEntry{ID: "proxy-legacy", URL: maskSecrets(raw), Enabled: true, Health: "healthy"}, RawURL: raw}}
		m.proxyPool.active = "proxy-legacy"
		m.proxyPoolConfigured.Store(true)
		if err := m.applyActiveProxyLocked("proxy-legacy", "manual"); err != nil {
			m.proxyPool.entries = nil
			m.proxyPool.active = ""
			m.proxyPool.mu.Unlock()
			return true, err
		}
		m.proxyPool.mu.Unlock()
		return true, nil
	}
	m.proxyPool.mu.Unlock()
	// When a pool is there, the legacy field only shows the pool state. The pool API
	// is the only authority for the health, the on/off state and the active entry.
	return managed, nil
}
