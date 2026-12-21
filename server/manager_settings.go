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
	// LLM polling (failover). Off by default -- when on, agents on the "globally active profile"
	// path automatically switch to the next profile when the current one is unavailable
	// (insufficient balance / invalid key / rate limit / service error).
	// settingLLMPoolBindFallback only matters while failover is on: off by default, meaning an
	// agent/task explicitly bound to a profile uses only that one and fails when it fails; when on,
	// a failing bound profile also falls back to the failover chain.
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// Task concurrency limit: switch + limit value. Off by default; when on the default limit is 5 (see defaultConcurrencyLimit).
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// Experimental: noa model-driven context compaction (norma v0.4.0). Off by default -- when on,
	// noa takes over context compaction for the four agent kinds the platform wires up
	// (planner/worker/main agent/chat), replacing the built-in compaction.
	// Read once per run; toggling only affects runs started afterwards.
	settingNoaCompaction = "noa_compaction"
	// defaultWebSearchBackend is used when web search is on but no backend was picked.
	defaultWebSearchBackend = "ddgs"
	// deepSeekWebSearchBackend calls DeepSeek's independent web-search API.
	deepSeekWebSearchBackend = "deepseek"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
	// defaultConcurrencyLimit is the simultaneous-running-task cap when the feature
	// is enabled but no explicit limit was saved.
	defaultConcurrencyLimit = 5
	// Default states for core evidence/intelligence toggles when unset in DB.
	// Browser screenshots stay off until an operator turns them on: enabling them
	// also enables the built-in browser MCP, which runs Chromium without its
	// sandbox against target pages. Upstream v0.3.32 defaults this to on.
	defaultBrowserScreenshot   = false
	defaultScreenshotTimestamp = true
	defaultAgentTrafficBinding = true
)

// WorkerPool binds a number of worker slots to one LLM profile. Profile IDs are
// encoded as JSON strings to match the frontend LLMProfile API.
type WorkerPool struct {
	ProfileID int64 `json:"profile_id,string"`
	Workers   int   `json:"workers"`
}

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

// ValidateWorkerPools validates pool shape without requiring a database. Pool
// entries with duplicate profile IDs are rejected so each profile has one
// unambiguous slot group in the saved order.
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

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency persists the running-task concurrency cap. limit<1 is clamped to 1.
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

// SetWorkerPools validates profile references at save time and atomically
// synchronizes the legacy workers setting with the pool total. An empty slice
// restores legacy mode; an optional legacy count is used when clearing pools.
func (m *Manager) SetWorkerPools(pools []WorkerPool, legacyWorkers ...int) error {
	if pools == nil {
		pools = []WorkerPool{}
	}
	if err := ValidateWorkerPools(pools); err != nil {
		return err
	}
	if len(pools) > 0 {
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
	}
	b, err := json.Marshal(pools)
	if err != nil {
		return err
	}
	workerCount := m.Workers()
	if len(pools) > 0 {
		workerCount = 0
		for _, pool := range pools {
			workerCount += pool.Workers
		}
	} else if len(legacyWorkers) > 0 {
		if legacyWorkers[0] <= 0 || legacyWorkers[0] > pgdb.MaxTaskWorkerCount {
			return fmt.Errorf("workers must be between 1 and %d", pgdb.MaxTaskWorkerCount)
		}
		workerCount = legacyWorkers[0]
	}
	if err := m.pg.SetSettingsAtomic(context.Background(), map[string]string{
		settingWorkerPools: string(b),
		settingWorkers:     strconv.Itoa(workerCount),
	}); err != nil {
		return err
	}
	m.notifyWorkerConfigChanged()
	return nil
}

// SetWorkers persists the concurrent work-agent count and reconciles live tasks.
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

// TrafficEnabled reports whether traffic capture is on (default off). When off,
// no proxy/traffic tools/prompt are injected into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// SetTrafficEnabled persists and applies the traffic-capture toggle. Callers must
// rebuild the agents (applyLLM) afterwards so the new proxy/tools/prompt take hold.
func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficOn = on
	m.mu.Unlock()
	// Inject (on) or strip (off) the recording proxy + CA on the browser MCP so
	// Playwright routes through the MITM. Must run after the flag flip above, since
	// ProxyAddr/ProxyCACert honor it. putSettings rebuilds agents next (applyLLM),
	// which re-spawns the MCP with the new args/env.
	m.syncBrowserMCPProxy()
	return nil
}

// LLMRecordEnabled reports whether LLM request/response recording is on
// (default off; settings.llm_record). The recorder consults this per call, so the
// toggle takes effect immediately without rebuilding agents.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// SetLLMRecordEnabled persists and applies the LLM-record toggle. Effective at
// once — no applyLLM needed, since the recorder reads the flag on every call.
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

// NoaCompactionEnabled reports whether the experimental noa context-compression
// mechanism is on (default off; settings.noa_compaction). Read per agent run via the
// injected resolver, so a toggle takes effect on the next run without rebuild.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// SetNoaCompaction persists the noa toggle. Effective on the next agent run —
// the resolver reads it per run, so no rebuild is needed.
func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

// LLMPoolEnabled reports whether LLM failover ("polling") is on (default off;
// settings.llm_pool_enabled). Read when the provider chain is built (applyLLM),
// so a change requires a rebuild — putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild agents
// (applyLLM) afterwards so it takes effect.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback reports whether an agent/task that is BOUND to a specific
// profile still falls back to the chain when that profile fails (default off: a binding is
// exclusive and fails when it fails). Only meaningful while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// SetLLMPoolBindFallback persists the bound-profile fallback toggle. Callers
// rebuild agents (applyLLM) afterwards.
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

// WebSearch returns the current web-search config: whether it is enabled, the
// backend ("ddgs" | "brave-free" | "tavily"), the Brave API key, the Tavily API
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

// WebSearchOpts returns the config as the agent-package struct the server pushes
// into each agent. Disabled when off, or when a keyed backend is selected without
// its key (so a half-configured backend never silently drops the tool at session build).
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
	key, _, _ := m.pg.GetSetting(settingDeepSeekSearchKey)
	return strings.TrimSpace(key)
}

func (m *Manager) setDeepSeekSearchKey(key string) error {
	return m.pg.SetSetting(settingDeepSeekSearchKey, strings.TrimSpace(key))
}

// SetWebSearch persists and applies the web-search settings. braveKey, tavilyKey, and
// proxy are each left untouched when nil (so toggling the switch doesn't wipe a saved
// key/proxy; pass a pointer to "" to clear). Callers must rebuild agents (applyLLM)
// afterwards so the settings take effect.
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

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. Idempotent, and a no-op if the user deleted/renamed the
// MCP. Must be called WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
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
	// The enabled flag is the operator's: this sync only maintains launch
	// arguments and never switches a disabled browser MCP back on. Turning the
	// screenshot setting on is the explicit action that enables it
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

// ensureBrowserMCPArgs keeps the built-in Playwright MCP runnable in the
// application container. The production image intentionally runs the service
// as root; Chromium refuses to start in that mode unless --no-sandbox is
// passed. When report screenshots are enabled, use Playwright's isolated
// profile mode as well: every MCP stdio client then gets an in-memory browser
// context, so concurrent report writers cannot contend for the same persistent
// profile lock. Keep this migration idempotent so an existing database is
// repaired as soon as the browser MCP is reconciled (including after a restart).
func ensureBrowserMCPArgs(args []string, screenshotEnabled bool) []string {
	out := append([]string(nil), args...)
	has := func(want string) bool {
		for _, arg := range out {
			if arg == want || strings.HasPrefix(arg, want+"=") {
				return true
			}
		}
		return false
	}
	if !has("--browser") {
		// @playwright/mcp defaults to channel="chrome" (/opt/google/chrome/chrome),
		// which is absent in slim/arm64 containers. Explicitly select Playwright's
		// bundled Chromium unless the user configured another browser.
		out = append(out, "--browser", "chromium")
	}
	if !has("--headless") {
		out = append(out, "--headless")
	}
	if !has("--no-sandbox") {
		out = append(out, "--no-sandbox")
	}
	if screenshotEnabled && !has("--ignore-https-errors") {
		out = append(out, "--ignore-https-errors")
	}
	if screenshotEnabled && !has("--isolated") {
		// Playwright rejects --isolated together with --user-data-dir. The
		// screenshot opt-in deliberately favors independent per-run contexts,
		// so discard a stale/custom persistent profile flag before enabling the
		// isolated mode. This also prevents an old database row from reintroducing
		// the shared-profile lock after an upgrade.
		filtered := make([]string, 0, len(out)+1)
		for i := 0; i < len(out); i++ {
			arg := out[i]
			if arg == "--user-data-dir" {
				if i+1 < len(out) {
					i++
				}
				continue
			}
			if strings.HasPrefix(arg, "--user-data-dir=") {
				continue
			}
			filtered = append(filtered, arg)
		}
		out = filtered
		out = append(out, "--isolated")
	}
	return out
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// ProxyAddr returns the egress proxy address agents route target traffic through:
//   - capture ON  → the recording MITM proxy (which itself exits via the global
//     proxy when one is set); agents also get its CA (see ProxyCACert).
//   - capture OFF → the global egress proxy directly (empty CA — real target
//     certs), or "" when no global proxy is set (direct, no recording).
//
// So the global proxy takes effect in both modes: at the MITM's upstream when
// capturing, in the agent's own bash env / WebFetch when not.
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

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. Non-empty ONLY when traffic capture is on (the MITM re-signs
// certs): the global proxy used directly (capture off) is a plain forwarder that
// preserves real target certs, so no custom CA is needed there. Its emptiness is
// also the worker's "recording off" signal (see workerSystem).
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

// SetGlobalProxy validates, persists and applies the global egress proxy
// (http/https/socks5, optional user:pass; empty = direct). It updates the MITM's
// upstream immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return fmt.Errorf("%s", maskSecrets(err.Error()))
		}
	}
	if m.proxyPool != nil {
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
				return err
			}
			m.proxyPool.mu.Unlock()
			return nil
		}
		m.proxyPool.mu.Unlock()
		if managed {
			// The legacy field is a read-only echo once a pool exists. Pool API
			// operations are the sole authority for health, enablement and switching.
			return nil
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
