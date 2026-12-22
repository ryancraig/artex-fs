package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/infrashift/lantern/traffic"
)

const (
	settingProxyPool             = "proxy_pool_entries"
	settingProxyPoolActive       = "proxy_pool_active_id"
	settingProxyRotateTimed      = "proxy_rotate_timed_enabled"
	settingProxyRotateInterval   = "proxy_rotate_interval_seconds"
	settingProxyRotateFailure    = "proxy_rotate_on_failure"
	settingProxyRotateStrategy   = "proxy_rotate_strategy"
	settingProxyHealthThreshold  = "proxy_health_fail_threshold"
	settingProxyHealthCooldown   = "proxy_health_cooldown_seconds"
	settingProxyHealthInterval   = "proxy_health_check_interval_seconds"
	defaultProxyRotateInterval   = 30
	minProxyRotateInterval       = 3
	defaultProxyHealthThreshold  = 3
	defaultProxyHealthCooldown   = 60
	defaultProxyHealthInterval   = 30
	proxyPoolProbeTimeout        = 10 * time.Second
	proxyPoolMaxProbeConcurrency = 4
)

// ProxyPoolEntry is the public shape. URL is always masked in API responses.
type ProxyPoolEntry struct {
	ID                  string    `json:"id"`
	URL                 string    `json:"url"`
	Name                string    `json:"name,omitempty"`
	Remark              string    `json:"remark,omitempty"`
	Enabled             bool      `json:"enabled"`
	EgressIP            string    `json:"egress_ip,omitempty"`
	LatencyMS           int64     `json:"latency_ms,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
	LastCheckedAt       time.Time `json:"last_checked_at,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	Health              string    `json:"health"`
}

type proxyPoolEntry struct {
	ProxyPoolEntry
	RawURL string `json:"raw_url"`
}

// ProxySwitchLog is one change of the active proxy, with its time and reason.
type ProxySwitchLog struct {
	At     time.Time `json:"at"`
	From   string    `json:"from"`
	To     string    `json:"to"`
	Reason string    `json:"reason"`
}

type proxyPoolPersist struct {
	Entries []proxyPoolEntry `json:"entries"`
	Active  string           `json:"active"`
}

// ProxyImportError is a line of a proxy batch import that the server skipped.
type ProxyImportError struct {
	Line  int    `json:"line"`
	Input string `json:"input"`
	Error string `json:"error"`
}

// ParseProxyBatch accepts one proxy URL per line. An optional name and remark
// can follow as URL|name|remark. It reports each duplicate one time and skips it.
func ParseProxyBatch(raw string) ([]ProxyPoolEntry, []ProxyImportError) {
	var out []ProxyPoolEntry
	var errs []ProxyImportError
	seen := map[string]bool{}
	for n, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		rawURL := strings.TrimSpace(parts[0])
		u, err := traffic.ValidateProxyURL(rawURL)
		if err != nil {
			errs = append(errs, ProxyImportError{Line: n + 1, Input: maskSecrets(line), Error: maskSecrets(err.Error())})
			continue
		}
		key := proxyURLKey(u)
		if seen[key] {
			errs = append(errs, ProxyImportError{Line: n + 1, Input: maskSecrets(line), Error: "duplicate proxy, skipped"})
			continue
		}
		seen[key] = true
		name, remark := "", ""
		if len(parts) > 1 {
			name = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			remark = strings.TrimSpace(parts[2])
		}
		// New entries have not failed yet.  Keep them available until a probe
		// establishes a consecutive-failure streak.
		out = append(out, ProxyPoolEntry{ID: fmt.Sprintf("proxy-%d-%d", time.Now().UnixNano(), n+1), URL: rawURL, Name: name, Remark: remark, Enabled: true, Health: "unknown"})
	}
	return out, errs
}

func proxyURLKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	v := *u
	v.Host = strings.ToLower(v.Host)
	v.Scheme = strings.ToLower(v.Scheme)
	return v.String()
}

func proxyURLKeyRaw(raw string) string {
	u, err := traffic.ValidateProxyURL(raw)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return proxyURLKey(u)
}

type proxyPoolState struct {
	mu         sync.Mutex
	entries    []proxyPoolEntry
	active     string
	logs       []ProxySwitchLog
	lastTimed  time.Time
	lastHealth time.Time
}

type proxyPoolTickOutcome struct {
	confirmed bool
	switched  bool
}

func (m *Manager) initProxyPool() {
	m.proxyPool = &proxyPoolState{}
	poolSettingPresent := m.loadPersistedProxyPool()
	if len(m.proxyPool.entries) == 0 && !poolSettingPresent && strings.TrimSpace(m.globalProxy) != "" {
		m.proxyPool.entries = []proxyPoolEntry{{ProxyPoolEntry: ProxyPoolEntry{ID: "proxy-legacy", URL: maskSecrets(m.globalProxy), Enabled: true, Health: "healthy"}, RawURL: m.globalProxy}}
		m.proxyPool.active = "proxy-legacy"
		if err := m.persistProxyPoolLocked(); err != nil {
			log.Printf("[proxy-pool] save the legacy proxy entry: %v", err)
		}
	}
	switch {
	case len(m.proxyPool.entries) == 0 && poolSettingPresent:
		m.globalProxy = ""
		m.proxyPool.active = ""
		m.saveProxySetting(settingGlobalProxy, "")
		m.saveProxySetting(settingProxyPoolActive, "")
	case len(m.proxyPool.entries) > 0:
		for i := range m.proxyPool.entries {
			if strings.TrimSpace(m.proxyPool.entries[i].RawURL) != "" && m.proxyPool.entries[i].Health == "" {
				m.proxyPool.entries[i].Health = "unknown"
			}
		}
		m.applyInitialProxy(m.chooseInitialProxy())
	}
	m.proxyPoolConfigured.Store(len(m.proxyPool.entries) > 0)
}

// loadPersistedProxyPool loads the saved pool and active id. It returns true
// when the pool setting is in the DB.
func (m *Manager) loadPersistedProxyPool() bool {
	persistedPool, poolSettingPresent, err := m.pg.GetSetting(settingProxyPool)
	if err != nil {
		log.Printf("[proxy-pool] read the saved proxy pool: %v", err)
	}
	if poolSettingPresent && strings.TrimSpace(persistedPool) != "" {
		var p proxyPoolPersist
		if json.Unmarshal([]byte(persistedPool), &p) == nil {
			m.proxyPool.entries, m.proxyPool.active = p.Entries, p.Active
		}
	}
	if m.proxyPool.active == "" {
		v, ok, err := m.pg.GetSetting(settingProxyPoolActive)
		if err != nil {
			log.Printf("[proxy-pool] read the saved active proxy: %v", err)
		}
		if ok {
			m.proxyPool.active = strings.TrimSpace(v)
		}
	}
	return poolSettingPresent
}

// chooseInitialProxy returns the id of the proxy to use at start. First it tries
// the saved active entry, if enabled. Then the first enabled entry that is not
// in cooldown, then the first enabled entry. It returns "" when no entry is usable.
func (m *Manager) chooseInitialProxy() string {
	for _, e := range m.proxyPool.entries {
		if e.ID == m.proxyPool.active && e.Enabled {
			return e.ID
		}
	}
	for _, e := range m.proxyPool.entries {
		if e.Enabled && e.RawURL != "" && e.Health != "unhealthy-cooling" {
			return e.ID
		}
	}
	for _, e := range m.proxyPool.entries {
		if e.Enabled && e.RawURL != "" {
			return e.ID
		}
	}
	return ""
}

// applyInitialProxy sets the proxy chosen at start as the global proxy, and
// saves it. With chosen == "", it clears the global proxy.
func (m *Manager) applyInitialProxy(chosen string) {
	if chosen == "" {
		m.globalProxy, m.proxyPool.active = "", ""
		m.saveProxySetting(settingGlobalProxy, "")
		m.saveProxySetting(settingProxyPoolActive, "")
		return
	}
	m.proxyPool.active = chosen
	for _, e := range m.proxyPool.entries {
		if e.ID == chosen {
			m.globalProxy = e.RawURL
			break
		}
	}
	m.saveProxySetting(settingProxyPoolActive, chosen)
	m.saveProxySetting(settingGlobalProxy, m.globalProxy)
}

// saveProxySetting saves one proxy setting and logs a failure.
func (m *Manager) saveProxySetting(key, value string) {
	if err := m.pg.SetSetting(key, value); err != nil {
		log.Printf("[proxy-pool] save setting %s: %v", key, err)
	}
}

func (m *Manager) persistProxyPoolLocked() error {
	if m.pg == nil {
		return nil
	}
	b, err := json.Marshal(proxyPoolPersist{Entries: m.proxyPool.entries, Active: m.proxyPool.active})
	if err != nil {
		return err
	}
	return m.pg.SetSetting(settingProxyPool, string(b))
}

// ProxyPoolSnapshot returns the pool entries with masked URLs, the active id
// and the switch log.
func (m *Manager) ProxyPoolSnapshot() ([]ProxyPoolEntry, string, []ProxySwitchLog) {
	if m.proxyPool == nil {
		return []ProxyPoolEntry{}, "", []ProxySwitchLog{}
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	entries := make([]ProxyPoolEntry, 0, len(m.proxyPool.entries))
	for _, e := range m.proxyPool.entries {
		p := e.ProxyPoolEntry
		p.URL = maskSecrets(e.RawURL)
		p.LastError = maskSecrets(p.LastError)
		if !p.Enabled {
			p.Health = "disabled"
		}
		entries = append(entries, p)
	}
	logs := append([]ProxySwitchLog{}, m.proxyPool.logs...)
	for i := range logs {
		logs[i].From, logs[i].To = maskSecrets(logs[i].From), maskSecrets(logs[i].To)
	}
	return entries, m.proxyPool.active, logs
}

// ActiveProxy returns the URL of the active proxy, or "" for a direct route.
func (m *Manager) ActiveProxy() string { return m.GlobalProxy() }

func (m *Manager) proxyPoolEntries() []proxyPoolEntry {
	if m.proxyPool == nil {
		return nil
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	return append([]proxyPoolEntry(nil), m.proxyPool.entries...)
}

func (m *Manager) setProxyPoolEntries(entries []proxyPoolEntry, active string) error {
	if m.proxyPool == nil {
		m.proxyPool = &proxyPoolState{}
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	m.proxyPool.entries, m.proxyPool.active = entries, active
	m.proxyPoolConfigured.Store(len(entries) > 0)
	if err := m.persistProxyPoolLocked(); err != nil {
		return err
	}
	if active == "" {
		return m.reconnectFirstUsableLocked(entries)
	}
	for _, e := range entries {
		if e.ID == active && e.Enabled && e.Health == "healthy" {
			return m.applyActiveProxyLocked(active, "manual")
		}
	}
	return nil
}

// reconnectFirstUsableLocked routes to the first enabled entry that is not in
// cooldown, else to the first enabled entry. With no enabled entry, it clears
// the global proxy, if there is one.
func (m *Manager) reconnectFirstUsableLocked(entries []proxyPoolEntry) error {
	for _, e := range entries {
		if e.Enabled && e.RawURL != "" && e.Health != "unhealthy-cooling" {
			return m.applyActiveProxyLocked(e.ID, "reconnect")
		}
	}
	for _, e := range entries {
		if e.Enabled && e.RawURL != "" {
			return m.applyActiveProxyLockedWithHealth(e.ID, "reconnect", true)
		}
	}
	if strings.TrimSpace(m.GlobalProxy()) != "" {
		return m.applyActiveProxyLocked("", "reconnect")
	}
	return nil
}

func (m *Manager) applyActiveProxyLocked(id, reason string) error {
	return m.applyActiveProxyLockedWithHealth(id, reason, false)
}

func (m *Manager) applyActiveProxyLockedWithHealth(id, reason string, allowUnhealthy bool) error {
	var next string
	for _, e := range m.proxyPool.entries {
		if e.ID == id && e.Enabled && e.RawURL != "" && (allowUnhealthy || e.Health != "unhealthy-cooling") {
			next = e.RawURL
			break
		}
	}
	if id == "" {
		next = ""
	}
	if id != "" && next == "" {
		return errors.New("proxy is disabled or unhealthy")
	}
	m.mu.RLock()
	from := m.globalProxy
	m.mu.RUnlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(next); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.globalProxy = next
	m.mu.Unlock()
	m.proxyPool.active = id
	if m.pg != nil {
		m.saveProxySetting(settingGlobalProxy, next)
		m.saveProxySetting(settingProxyPoolActive, id)
	}
	if from != next {
		m.proxyPool.logs = append(m.proxyPool.logs, ProxySwitchLog{At: time.Now(), From: maskSecrets(from), To: maskSecrets(next), Reason: reason})
		if len(m.proxyPool.logs) > 20 {
			m.proxyPool.logs = m.proxyPool.logs[len(m.proxyPool.logs)-20:]
		}
	}
	// Browser MCP reads the current capture and upstream route each time it syncs.
	if m.pg != nil {
		m.syncBrowserMCPProxy()
	}
	return m.persistProxyPoolLocked()
}

func (m *Manager) selectHealthyLocked(exclude string) string {
	pool := make([]string, 0)
	for _, e := range m.proxyPool.entries {
		if e.Enabled && e.RawURL != "" && e.Health != "unhealthy-cooling" && e.ID != exclude {
			pool = append(pool, e.ID)
		}
	}
	if len(pool) == 0 && exclude != "" {
		for _, e := range m.proxyPool.entries {
			if e.Enabled && e.RawURL != "" && e.Health != "unhealthy-cooling" {
				pool = append(pool, e.ID)
			}
		}
	}
	if len(pool) == 0 {
		return ""
	}
	if m.pg != nil && proxyRotateStrategySetting(m.pg) == "random" {
		if id, ok := randomProxyID(pool); ok {
			return id
		}
	}
	return m.sequentialNextLocked(exclude, pool[0])
}

// randomProxyID returns a random id of pool. It returns false when the random
// source fails.
func randomProxyID(pool []string) (string, bool) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
	if err != nil {
		log.Printf("[proxy-pool] random proxy choice: %v", err)
		return "", false
	}
	return pool[n.Int64()], true
}

// sequentialNextLocked returns the next usable entry after exclude in pool
// order, or def when there is none.
func (m *Manager) sequentialNextLocked(exclude, def string) string {
	start := 0
	for i, e := range m.proxyPool.entries {
		if e.ID == exclude {
			start = i + 1
			break
		}
	}
	for n := 0; n < len(m.proxyPool.entries); n++ {
		e := m.proxyPool.entries[(start+n)%len(m.proxyPool.entries)]
		if e.Enabled && e.RawURL != "" && e.Health != "unhealthy-cooling" && e.ID != exclude {
			return e.ID
		}
	}
	return def
}

func (m *Manager) rotateProxy(reason string) bool {
	if m.proxyPool == nil {
		return false
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	id := m.selectHealthyLocked(m.proxyPool.active)
	if id == "" || id == m.proxyPool.active {
		return false
	}
	return m.applyActiveProxyLocked(id, reason) == nil
}

func (m *Manager) markProxyProbe(id string, res egressProbeResult) {
	if m.proxyPool == nil {
		return
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	m.markProxyProbeLocked(id, res)
}

func (m *Manager) markProxyProbeLocked(id string, res egressProbeResult) {
	for i := range m.proxyPool.entries {
		e := &m.proxyPool.entries[i]
		if e.ID != id {
			continue
		}
		e.LastCheckedAt, e.LatencyMS, e.EgressIP = time.Now(), res.LatencyMS, res.ExitIP
		if res.OK {
			e.ConsecutiveFailures, e.LastError, e.Health = 0, "", "healthy"
		} else {
			e.ConsecutiveFailures++
			e.LastError = maskSecrets(res.Error)
			threshold := defaultProxyHealthThreshold
			if m.pg != nil {
				threshold = proxyIntSetting(m.pg, settingProxyHealthThreshold, defaultProxyHealthThreshold)
			}
			if e.ConsecutiveFailures >= threshold {
				e.Health = "unhealthy-cooling"
			}
		}
		if err := m.persistProxyPoolLocked(); err != nil {
			log.Printf("[proxy-pool] save probe result of %s: %v", id, err)
		}
		return
	}
}

func proxyIntSetting(pg interface {
	GetSetting(string) (string, bool, error)
}, key string, def int) int {
	if pg == nil {
		return def
	}
	v, ok, err := pg.GetSetting(key)
	if err != nil {
		log.Printf("[proxy-pool] read setting %s: %v", key, err)
	}
	if ok {
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d", &n); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func (m *Manager) proxyHealthConfig() (threshold int, cooldown, interval time.Duration) {
	if m.pg == nil {
		return defaultProxyHealthThreshold, defaultProxyHealthCooldown * time.Second, defaultProxyHealthInterval * time.Second
	}
	return proxyIntSetting(m.pg, settingProxyHealthThreshold, defaultProxyHealthThreshold), time.Duration(proxyIntSetting(m.pg, settingProxyHealthCooldown, defaultProxyHealthCooldown)) * time.Second, time.Duration(proxyIntSetting(m.pg, settingProxyHealthInterval, defaultProxyHealthInterval)) * time.Second
}

// SetProxyPoolSettings checks and saves the rotate and health settings of the
// proxy pool in one transaction.
func (m *Manager) SetProxyPoolSettings(ctx context.Context, timed bool, interval int, onFailure bool, strategy string, threshold, cooldown, healthInterval int) error {
	if interval < minProxyRotateInterval {
		return fmt.Errorf("the scheduled rotation interval must be at least %d seconds", minProxyRotateInterval)
	}
	if strategy != "sequential" && strategy != "random" {
		return errors.New("proxy_rotate_strategy must be sequential or random")
	}
	if threshold < 1 || cooldown < 1 || healthInterval < 1 {
		return errors.New("health check parameters must be greater than 0")
	}
	return m.pg.SetSettingsAtomic(ctx, map[string]string{settingProxyRotateTimed: fmt.Sprint(timed), settingProxyRotateInterval: fmt.Sprint(interval), settingProxyRotateFailure: fmt.Sprint(onFailure), settingProxyRotateStrategy: strategy, settingProxyHealthThreshold: fmt.Sprint(threshold), settingProxyHealthCooldown: fmt.Sprint(cooldown), settingProxyHealthInterval: fmt.Sprint(healthInterval)})
}

// proxyRotateSettings holds the rotate settings of the proxy pool.
type proxyRotateSettings struct {
	timed     bool
	interval  time.Duration
	onFailure bool
	strategy  string
}

func (m *Manager) proxyRotateConfig() proxyRotateSettings {
	if m.pg == nil {
		return proxyRotateSettings{interval: defaultProxyRotateInterval * time.Second, strategy: "sequential"}
	}
	return proxyRotateSettings{
		timed:     m.pg.GetBool(settingProxyRotateTimed, false),
		interval:  time.Duration(proxyIntSetting(m.pg, settingProxyRotateInterval, defaultProxyRotateInterval)) * time.Second,
		onFailure: m.pg.GetBool(settingProxyRotateFailure, false),
		strategy:  proxyRotateStrategySetting(m.pg),
	}
}

// runProxyPoolSupervisor runs a pool tick at each health or rotate interval,
// and when proxyPoolWake fires, until ctx stops.
func (s *Server) runProxyPoolSupervisor(ctx context.Context) {
	for ctx.Err() == nil {
		if !s.waitProxyPoolTick(ctx, s.proxyPoolTickDelay()) {
			return
		}
		s.proxyPoolTickCtx(ctx)
	}
}

// proxyPoolTickDelay returns the time to the next pool tick: the health
// interval, or the rotate interval when timed rotate is on and it is shorter.
func (s *Server) proxyPoolTickDelay() time.Duration {
	rotate := s.m.proxyRotateConfig()
	_, _, healthInterval := s.m.proxyHealthConfig()
	rotateInterval := rotate.interval
	if rotateInterval <= 0 {
		rotateInterval = defaultProxyRotateInterval * time.Second
	}
	if healthInterval <= 0 {
		healthInterval = defaultProxyHealthInterval * time.Second
	}
	d := healthInterval
	if rotate.timed && rotateInterval < d {
		d = rotateInterval
	}
	if d <= 0 {
		d = time.Second
	}
	return d
}

// waitProxyPoolTick waits for d or for proxyPoolWake. It returns false when ctx
// stops first.
func (s *Server) waitProxyPoolTick(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-s.proxyPoolWake:
	}
	return true
}

// proxyPoolTickCtx runs one pool tick. The probes stop when ctx stops.
func (s *Server) proxyPoolTickCtx(ctx context.Context) proxyPoolTickOutcome {
	if s == nil {
		return proxyPoolTickOutcome{}
	}
	s.proxyPoolTickMu.Lock()
	defer s.proxyPoolTickMu.Unlock()
	return s.proxyPoolTickLocked(ctx, false)
}

func (s *Server) proxyPoolTickLocked(ctx context.Context, forceHealth bool) proxyPoolTickOutcome {
	var outcome proxyPoolTickOutcome
	if s.m == nil || s.m.proxyPool == nil {
		return outcome
	}
	now := time.Now()
	threshold, cooldown, healthInterval := s.m.proxyHealthConfig()
	if s.proxyHealthDue(now, healthInterval, cooldown) || forceHealth {
		outcome.confirmed = s.probeProxyPool(ctx, now, threshold, cooldown, forceHealth)
		if s.reconcileProxyPoolAfterProbe(ctx, outcome.confirmed) {
			outcome.switched = true
		}
	}
	// The health check runs before the timed rotate. This is important when an
	// import starts a new probe round: the server does not pause or reroute tasks
	// until it checked the new members. A successful recovery switch already
	// chose the best available member for this round, so do not rotate away
	// from it at once.
	if !outcome.switched && s.proxyTimedRotate(now) {
		outcome.switched = true
		s.proxyReconnectSuccess(ctx)
	}
	return outcome
}

// proxyHealthDue tells if a health round is due at now, and then marks the
// round as started.
func (s *Server) proxyHealthDue(now time.Time, healthInterval, cooldown time.Duration) bool {
	s.m.proxyPool.mu.Lock()
	defer s.m.proxyPool.mu.Unlock()
	healthDue := s.m.proxyPool.lastHealth.IsZero() || now.Sub(s.m.proxyPool.lastHealth) >= healthInterval
	if !healthDue {
		// A member in cooldown can get a probe at the end of its own cooldown. Do
		// not make it wait for the next full health-check interval.
		for _, e := range s.m.proxyPool.entries {
			if e.Enabled && strings.TrimSpace(e.RawURL) != "" && e.Health == "unhealthy-cooling" && (e.LastCheckedAt.IsZero() || now.Sub(e.LastCheckedAt) >= cooldown) {
				healthDue = true
				break
			}
		}
	}
	if healthDue {
		s.m.proxyPool.lastHealth = now
	}
	return healthDue
}

// proxyProbeResults holds the probe results of one round, by entry id.
type proxyProbeResults struct {
	mu sync.Mutex
	ok map[string]bool
}

// probeProxyPool probes the enabled entries, at most proxyPoolMaxProbeConcurrency
// at a time. It returns true when the probe confirmed the active entry.
func (s *Server) probeProxyPool(ctx context.Context, now time.Time, threshold int, cooldown time.Duration, forceHealth bool) bool {
	entries := s.m.proxyPoolEntries()
	sem := s.proxyPoolProbeSem
	if sem == nil {
		sem = make(chan struct{}, proxyPoolMaxProbeConcurrency)
	}
	activeAtProbe := s.m.proxyPoolActiveID()
	results := &proxyProbeResults{ok: make(map[string]bool, len(entries))}
	var wg sync.WaitGroup
	for _, e := range entries {
		if !e.Enabled || strings.TrimSpace(e.RawURL) == "" {
			continue
		}
		if !forceHealth && e.Health == "unhealthy-cooling" && e.ConsecutiveFailures >= threshold && !e.LastCheckedAt.IsZero() && now.Sub(e.LastCheckedAt) < cooldown {
			continue
		}
		wg.Add(1)
		go s.probeProxyEntry(ctx, &wg, sem, e, results)
	}
	wg.Wait()
	results.mu.Lock()
	defer results.mu.Unlock()
	return results.ok[activeAtProbe]
}

// probeProxyEntry probes one entry when a slot of sem is free, and saves the
// result.
func (s *Server) probeProxyEntry(ctx context.Context, wg *sync.WaitGroup, sem chan struct{}, e proxyPoolEntry, results *proxyProbeResults) {
	defer wg.Done()
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-sem }()
	res := s.runProxyProbe(ctx, e.RawURL, "", s.m.egressProbes(), proxyPoolProbeTimeout)
	s.m.markProxyProbe(e.ID, res)
	results.mu.Lock()
	results.ok[e.ID] = res.OK
	results.mu.Unlock()
}

// proxyTimedRotate rotates the proxy when timed rotate is on and due. It
// returns true when the active proxy changed.
func (s *Server) proxyTimedRotate(now time.Time) bool {
	rotate := s.m.proxyRotateConfig()
	if !rotate.timed {
		return false
	}
	s.m.proxyPool.mu.Lock()
	due := s.m.proxyPool.lastTimed.IsZero() || now.Sub(s.m.proxyPool.lastTimed) >= rotate.interval
	if due {
		s.m.proxyPool.lastTimed = now
	}
	s.m.proxyPool.mu.Unlock()
	if !due {
		return false
	}
	before := s.m.proxyPoolActiveID()
	return s.m.rotateProxy("timed") && before != s.m.proxyPoolActiveID()
}

// detachedContext returns a context with the values of ctx that does not stop
// when ctx stops, but stops at server shutdown. A probe round of a request uses
// it: a client that goes away must not mark members as failed. The caller must
// call the returned cancel.
func (s *Server) detachedContext(ctx context.Context) (context.Context, context.CancelFunc) {
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(serverContext(s), cancel)
	return out, func() {
		stop()
		cancel()
	}
}

func serverContext(s *Server) context.Context {
	if s != nil && s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

func (s *Server) reconcileProxyPoolAfterProbe(ctx context.Context, activeConfirmed bool) bool {
	entries := s.m.proxyPoolEntries()
	activeID := s.m.proxyPoolActiveID()
	if proxyEntryAvailable(entries, activeID) {
		if activeConfirmed {
			s.proxyReconnectSuccess(ctx)
		}
		return false
	}
	s.m.proxyPool.mu.Lock()
	id := s.m.selectHealthyLocked(activeID)
	var err error
	if id != "" {
		err = s.m.applyActiveProxyLocked(id, "reconnect")
	}
	s.m.proxyPool.mu.Unlock()
	if err == nil && id != "" {
		s.proxyReconnectSuccess(ctx)
		return true
	}
	enabled, allCooling := proxyCoolingState(entries)
	if id == "" && enabled > 0 && allCooling && (activeID != "" || strings.TrimSpace(s.m.GlobalProxy()) != "") {
		s.pauseAllProxyTasks(ctx, errors.New("the proxy pool has no healthy members"))
	}
	return false
}

// proxyEntryAvailable tells if the entry id is on, has a URL and is not in
// cooldown.
func proxyEntryAvailable(entries []proxyPoolEntry, id string) bool {
	for _, e := range entries {
		if e.ID == id && e.Enabled && e.RawURL != "" && e.Health != "unhealthy-cooling" {
			return true
		}
	}
	return false
}

// proxyCoolingState counts the enabled entries with a URL, up to the first one
// that is not in cooldown. It also returns true when all of them are in cooldown.
func proxyCoolingState(entries []proxyPoolEntry) (enabled int, allCooling bool) {
	for _, e := range entries {
		if !e.Enabled || e.RawURL == "" {
			continue
		}
		enabled++
		if e.Health != "unhealthy-cooling" {
			return enabled, false
		}
		allCooling = true
	}
	return enabled, allCooling
}

func (m *Manager) activateProxyID(id, reason string) error {
	if m.proxyPool == nil {
		return errors.New("proxy pool is not initialized")
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	if err := m.applyActiveProxyLocked(id, reason); err != nil {
		return err
	}
	return nil
}

func (s *Server) handleProxyPoolFailure(ctx context.Context, cause error) bool {
	if s == nil || s.m == nil || s.m.proxyPool == nil || !isGlobalProxyDialFailure(cause) {
		return false
	}
	cur := strings.TrimSpace(s.m.GlobalProxy())
	if cur == "" {
		return false
	}
	res := s.runProxyProbe(ctx, cur, "", s.m.egressProbes(), proxyPoolProbeTimeout)
	if res.OK {
		return false
	}
	onFailure := s.m.proxyRotateConfig().onFailure
	s.proxyPoolTickMu.Lock()
	s.m.proxyPool.mu.Lock()
	active := s.m.proxyPool.active
	currentChanged := s.m.GlobalProxy() != cur
	for _, e := range s.m.proxyPool.entries {
		if e.RawURL == cur {
			s.m.markProxyProbeLocked(e.ID, res)
			break
		}
	}
	if currentChanged {
		s.m.proxyPool.mu.Unlock()
		s.proxyPoolTickMu.Unlock()
		return true
	}
	if onFailure {
		if id := s.m.selectHealthyLocked(active); id != "" && id != active {
			if err := s.m.applyActiveProxyLocked(id, "failure"); err == nil {
				s.m.proxyPool.mu.Unlock()
				s.proxyPoolTickMu.Unlock()
				s.proxyReconnectSuccess(ctx)
				return true
			}
		}
	}
	select {
	case s.proxyPoolWake <- struct{}{}:
	default:
	}
	s.m.proxyPool.mu.Unlock()
	s.proxyPoolTickMu.Unlock()
	return false
}

func (s *Server) pauseAllProxyTasks(ctx context.Context, cause error) { // semscope: allow(NASA-P10-01) the cycle passes through "go s.runProxyReconnect" in ensureProxySupervisor, which starts at most once: no stack grows
	for _, t := range s.m.List() {
		st := t.lifecycleSnapshot()
		if isTerminalStatus(st.Status) || st.Paused || (s.engine != nil && s.engine.IsDeleting(t.ID)) {
			continue
		}
		s.pauseProxyTask(ctx, t.ID, cause)
	}
}

func (s *Server) getProxyPool(w http.ResponseWriter, _ *http.Request) {
	entries, active, logs := s.m.ProxyPoolSnapshot()
	rotate := s.m.proxyRotateConfig()
	threshold, cooldown, healthInterval := s.m.proxyHealthConfig()
	writeJSON(w, 200, map[string]any{"entries": entries, "active_id": active, "active_proxy": maskSecrets(s.m.GlobalProxy()), "switch_log": logs, "timed_enabled": rotate.timed, "interval_seconds": int(rotate.interval / time.Second), "on_failure": rotate.onFailure, "strategy": rotate.strategy, "health_fail_threshold": threshold, "health_cooldown_seconds": int(cooldown / time.Second), "health_check_interval_seconds": int(healthInterval / time.Second)})
}

// importProxyPoolReq is the body of a proxy batch import. A nil setting keeps
// its value.
type importProxyPoolReq struct {
	Text           string  `json:"text"`
	TimedEnabled   *bool   `json:"timed_enabled"`
	Interval       *int    `json:"interval_seconds"`
	OnFailure      *bool   `json:"on_failure"`
	Strategy       *string `json:"strategy"`
	Threshold      *int    `json:"health_fail_threshold"`
	Cooldown       *int    `json:"health_cooldown_seconds"`
	HealthInterval *int    `json:"health_check_interval_seconds"`
}

func (s *Server) importProxyPool(w http.ResponseWriter, r *http.Request) {
	var req importProxyPoolReq
	if err := decodeBody(w, r, maxFileBodyBytes, "#ImportProxyPoolRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	parsed, errs := ParseProxyBatch(req.Text)
	entries, errs := mergeImportedProxies(s.m.proxyPoolEntries(), parsed, errs)
	active := s.m.proxyPoolActiveID()
	if active != "" && !proxyEntryExists(entries, active) {
		active = ""
	}
	if err := s.m.setProxyPoolEntries(entries, active); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.applyImportedProxySettings(r.Context(), &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Probe the imported and unchecked entries before a pause decision for the
	// full pool. The task state does not change until this round is complete.
	ctx, cancel := s.detachedContext(r.Context())
	defer cancel()
	s.proxyPoolTickCtx(ctx)
	entriesOut, activeOut, logs := s.m.ProxyPoolSnapshot()
	writeJSON(w, 200, map[string]any{"entries": entriesOut, "active_id": activeOut, "switch_log": logs, "errors": errs})
}

// mergeImportedProxies adds the parsed entries to entries and skips each
// duplicate with an import error.
func mergeImportedProxies(entries []proxyPoolEntry, parsed []ProxyPoolEntry, errs []ProxyImportError) ([]proxyPoolEntry, []ProxyImportError) {
	seen := map[string]bool{}
	for _, e := range entries {
		seen[proxyURLKeyRaw(e.RawURL)] = true
	}
	for _, p := range parsed {
		key := proxyURLKeyRaw(p.URL)
		if seen[key] {
			errs = append(errs, ProxyImportError{Line: proxyImportLine(p.ID), Input: maskSecrets(p.URL), Error: "duplicate proxy, skipped"})
			continue
		}
		u, err := traffic.ValidateProxyURL(p.URL)
		if err != nil {
			errs = append(errs, ProxyImportError{Line: proxyImportLine(p.ID), Input: maskSecrets(p.URL), Error: maskSecrets(err.Error())})
			continue
		}
		entries = append(entries, proxyPoolEntry{ProxyPoolEntry: p, RawURL: u.String()})
		seen[proxyURLKey(u)] = true
	}
	return entries, errs
}

// proxyImportLine returns the import line number at the end of a parsed entry
// id, or 0 when the id has none.
func proxyImportLine(id string) int {
	i := strings.LastIndex(id, "-")
	if i < 0 {
		return 0
	}
	line, err := strconv.Atoi(id[i+1:])
	if err != nil {
		return 0
	}
	return line
}

// proxyEntryExists tells if entries has the id.
func proxyEntryExists(entries []proxyPoolEntry, id string) bool {
	for _, e := range entries {
		if e.ID == id {
			return true
		}
	}
	return false
}

// applyImportedProxySettings saves the rotate and health settings of an import
// when the body has one of them. A field that is not in the body keeps its value.
func (s *Server) applyImportedProxySettings(ctx context.Context, req *importProxyPoolReq) error {
	if req.Interval == nil && req.TimedEnabled == nil && req.OnFailure == nil && req.Strategy == nil && req.Threshold == nil && req.Cooldown == nil && req.HealthInterval == nil {
		return nil
	}
	rotate := s.m.proxyRotateConfig()
	threshold, cooldown, healthInterval := s.m.proxyHealthConfig()
	timed := derefOr(req.TimedEnabled, rotate.timed)
	interval := secondsOr(req.Interval, rotate.interval)
	onFailure := derefOr(req.OnFailure, rotate.onFailure)
	strategy := derefOr(req.Strategy, rotate.strategy)
	threshold = derefOr(req.Threshold, threshold)
	cooldown = secondsOr(req.Cooldown, cooldown)
	healthInterval = secondsOr(req.HealthInterval, healthInterval)
	return s.m.SetProxyPoolSettings(ctx, timed, int(interval/time.Second), onFailure, strategy, threshold, int(cooldown/time.Second), int(healthInterval/time.Second))
}

func (m *Manager) proxyPoolActiveID() string {
	if m.proxyPool == nil {
		return ""
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	return m.proxyPool.active
}

func mergeMaskedProxyURL(raw, old string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	nu, err := traffic.ValidateProxyURL(raw)
	if err != nil {
		return "", fmt.Errorf("%s", maskSecrets(err.Error()))
	}
	if ou, oldErr := traffic.ValidateProxyURL(old); oldErr == nil && nu.User != nil && ou.User != nil {
		nu.User = mergeMaskedUserinfo(nu.User, ou.User)
	}
	return nu.String(), nil
}

// mergeMaskedUserinfo returns the userinfo of an edited proxy URL. A masked user
// name keeps the old user name and password. A masked password keeps the old
// password with the new user name.
func mergeMaskedUserinfo(nu, ou *url.Userinfo) *url.Userinfo {
	newUser := nu.Username()
	newPW, hasNewPW := nu.Password()
	maskedUser := newUser == "***" || newUser == "******"
	maskedPW := hasNewPW && (strings.Contains(newPW, "***") || strings.Contains(newPW, "******"))
	oldPW, hasOldPW := ou.Password()
	switch {
	case maskedUser && hasOldPW:
		return url.UserPassword(ou.Username(), oldPW)
	case maskedUser:
		return url.User(ou.Username())
	case maskedPW && hasOldPW:
		return url.UserPassword(newUser, oldPW)
	case maskedPW:
		return url.User(newUser)
	default:
		return nu
	}
}

// updateProxyReq is the body of a proxy entry edit. A nil field keeps its value.
type updateProxyReq struct {
	URL     *string `json:"url"`
	Name    *string `json:"name"`
	Remark  *string `json:"remark"`
	Enabled *bool   `json:"enabled"`
}

// proxyRouteChange tells what the server must do after an edit or delete of a
// pool entry changed the route.
type proxyRouteChange struct {
	needPause     bool
	switched      bool
	recoverPaused bool
}

// apply pauses the proxy tasks, or resumes them after a switch or a cleared
// route, as rc tells.
func (s *Server) applyProxyRouteChange(ctx context.Context, rc proxyRouteChange, proxyGuards map[string]proxyReconnectGuard) {
	if rc.needPause {
		s.pauseAllProxyTasks(ctx, errors.New("the proxy pool has no healthy members"))
	}
	if rc.switched {
		s.proxyReconnectSuccess(ctx)
	}
	if rc.recoverPaused {
		s.proxyReconnectSuccessWithGuards(ctx, proxyGuards, nil)
	}
}

func (s *Server) updateProxyPool(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req updateProxyReq
	if err := decodeBody(w, r, 64<<10, "#UpdateProxyRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if s.m.proxyPool == nil {
		writeErr(w, 404, "proxy pool is empty")
		return
	}
	proxyGuards := s.snapshotProxyReconnectGuards(false)
	s.m.proxyPool.mu.Lock()
	out, rc, status, msg := s.updateProxyEntryLocked(id, &req)
	s.m.proxyPool.mu.Unlock()
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	s.applyProxyRouteChange(context.WithoutCancel(r.Context()), rc, proxyGuards)
	writeJSON(w, 200, map[string]any{"entry": out})
}

// updateProxyEntryLocked applies the edit req to the entry id, moves the route
// when the edit changed the active entry, and saves the pool. On a failure it
// returns an HTTP status and a message. The caller holds the pool lock.
func (s *Server) updateProxyEntryLocked(id string, req *updateProxyReq) (out ProxyPoolEntry, rc proxyRouteChange, status int, msg string) {
	idx := -1
	for i := range s.m.proxyPool.entries {
		if s.m.proxyPool.entries[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return out, rc, 404, "proxy not found"
	}
	e := &s.m.proxyPool.entries[idx]
	oldEntry := *e
	if err := s.editProxyEntryLocked(e, req); err != nil {
		return out, rc, 400, err.Error()
	}
	if s.m.proxyPool.active == id && (req.URL != nil || req.Enabled != nil) {
		var err error
		rc, err = s.rerouteEditedActiveLocked(e, oldEntry, req.URL != nil)
		if err != nil {
			return out, rc, 400, maskSecrets(err.Error())
		}
	}
	if err := s.m.persistProxyPoolLocked(); err != nil {
		return out, rc, 500, err.Error()
	}
	out = e.ProxyPoolEntry
	out.URL = maskSecrets(e.RawURL)
	if !out.Enabled {
		out.Health = "disabled"
	}
	return out, rc, 0, ""
}

// editProxyEntryLocked applies the fields of req to e. It returns an error when
// the new URL is not valid, before it changes e.
func (s *Server) editProxyEntryLocked(e *proxyPoolEntry, req *updateProxyReq) error {
	if req.URL != nil {
		raw, err := mergeMaskedProxyURL(*req.URL, e.RawURL)
		if err != nil {
			return err
		}
		e.RawURL, e.URL = raw, maskSecrets(raw)
		if e.ID == s.m.proxyPool.active && e.Enabled && raw != "" {
			// A checked edit replaces the endpoint and starts a new health round,
			// also when the old endpoint was in cooldown.
			e.Health, e.ConsecutiveFailures, e.LastError = "healthy", 0, ""
		}
	}
	if req.Name != nil {
		e.Name = strings.TrimSpace(*req.Name)
	}
	if req.Remark != nil {
		e.Remark = strings.TrimSpace(*req.Remark)
	}
	if req.Enabled != nil {
		e.Enabled = *req.Enabled
		if !e.Enabled {
			e.Health = "disabled"
		} else if e.Health == "disabled" {
			e.Health = "healthy"
		}
	}
	return nil
}

// rerouteEditedActiveLocked moves the route after an edit of the active entry
// e. When e can still route, it applies e again. If not, it changes to a
// healthy member, or to a fallback. On the first failure it puts back oldEntry.
func (s *Server) rerouteEditedActiveLocked(e *proxyPoolEntry, oldEntry proxyPoolEntry, urlChanged bool) (proxyRouteChange, error) {
	if e.Enabled && e.RawURL != "" {
		if err := s.m.applyActiveProxyLockedWithHealth(e.ID, "manual", urlChanged); err != nil {
			*e = oldEntry
			return proxyRouteChange{}, err
		}
		return proxyRouteChange{}, nil
	}
	if next := s.m.selectHealthyLocked(e.ID); next != "" && proxyEntryHasURL(s.m.proxyPool.entries, next) {
		if err := s.m.applyActiveProxyLocked(next, "manual"); err != nil {
			return proxyRouteChange{}, err
		}
		return proxyRouteChange{switched: true}, nil
	}
	// A disabled or cleared active member must never stay the run-time route.
	// Keep traffic on another enabled member, also one in cooldown, until the
	// normal reconnect loop can find a healthy route.
	return s.m.fallbackActiveProxyLocked(e.ID)
}

// proxyEntryHasURL tells if the entry id has a URL.
func proxyEntryHasURL(entries []proxyPoolEntry, id string) bool {
	for _, c := range entries {
		if c.ID == id {
			return c.RawURL != ""
		}
	}
	return true
}

// fallbackActiveProxyLocked routes to the first enabled member with a URL other
// than exclude, also one in cooldown, and then asks for a pause. With no such
// member, it clears the route. Then only an enabled member in cooldown needs
// the pause of the full pool. If not, the paused tasks can recover.
func (m *Manager) fallbackActiveProxyLocked(exclude string) (proxyRouteChange, error) {
	next := ""
	for _, c := range m.proxyPool.entries {
		if c.ID != exclude && c.Enabled && c.RawURL != "" {
			next = c.ID
			break
		}
	}
	if next != "" {
		if err := m.applyActiveProxyLockedWithHealth(next, "manual", true); err != nil {
			return proxyRouteChange{}, err
		}
		return proxyRouteChange{needPause: true}, nil
	}
	if err := m.applyActiveProxyLocked("", "manual"); err != nil {
		return proxyRouteChange{}, err
	}
	for _, c := range m.proxyPool.entries {
		if c.Enabled && c.RawURL != "" && c.Health == "unhealthy-cooling" {
			return proxyRouteChange{needPause: true}, nil
		}
	}
	return proxyRouteChange{recoverPaused: true}, nil
}

func (s *Server) deleteProxyPool(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.m.proxyPool == nil {
		writeErr(w, 404, "proxy not found")
		return
	}
	proxyGuards := s.snapshotProxyReconnectGuards(false)
	s.m.proxyPool.mu.Lock()
	rc, status, msg := s.deleteProxyEntryLocked(id)
	s.m.proxyPool.mu.Unlock()
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	s.applyProxyRouteChange(context.WithoutCancel(r.Context()), rc, proxyGuards)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// deleteProxyEntryLocked removes the entry id, moves the route when id was the
// active entry, and saves the pool. On a failure it returns an HTTP status and
// a message. The caller holds the pool lock.
func (s *Server) deleteProxyEntryLocked(id string) (rc proxyRouteChange, status int, msg string) {
	found := false
	out := s.m.proxyPool.entries[:0]
	for _, e := range s.m.proxyPool.entries {
		if e.ID == id {
			found = true
			continue
		}
		out = append(out, e)
	}
	if !found {
		return rc, 404, "proxy not found"
	}
	s.m.proxyPool.entries = out
	s.m.proxyPoolConfigured.Store(len(out) > 0)
	if s.m.proxyPool.active == id {
		var err error
		if next := s.m.selectHealthyLocked(id); next != "" {
			err = s.m.applyActiveProxyLocked(next, "manual")
			rc.switched = err == nil
		} else {
			// Keep run-time traffic on a pool member that stays, also when all
			// other members are in cooldown. Never keep the deleted URL.
			rc, err = s.m.fallbackActiveProxyLocked(id)
		}
		if err != nil {
			return proxyRouteChange{}, 500, maskSecrets(err.Error())
		}
	}
	if err := s.m.persistProxyPoolLocked(); err != nil {
		return proxyRouteChange{}, 500, err.Error()
	}
	return rc, 0, ""
}

func (s *Server) activateProxyPool(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithoutCancel(r.Context())
	id := r.PathValue("id")
	before := s.m.proxyPoolActiveID()
	if err := s.m.activateProxyID(id, "manual"); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if before != id {
		s.proxyReconnectSuccess(ctx)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "active_id": id, "active_proxy": maskSecrets(s.m.GlobalProxy())})
}

func (s *Server) testProxyPoolEntry(w http.ResponseWriter, r *http.Request) {
	s.proxyPoolTickMu.Lock()
	defer s.proxyPoolTickMu.Unlock()
	id := r.PathValue("id")
	for _, e := range s.m.proxyPoolEntries() {
		if e.ID != id || !e.Enabled || strings.TrimSpace(e.RawURL) == "" {
			continue
		}
		res := s.runProxyProbe(r.Context(), e.RawURL, "", s.m.egressProbes(), proxyPoolProbeTimeout)
		s.m.markProxyProbe(id, res)
		if res.OK {
			s.reconcileProxyPoolAfterProbe(context.WithoutCancel(r.Context()), id == s.m.proxyPoolActiveID())
		}
		writeJSON(w, 200, map[string]any{"ok": res.OK, "result": res})
		return
	}
	writeErr(w, 404, "proxy not found")
}

func (s *Server) testAllProxyPool(w http.ResponseWriter, r *http.Request) {
	s.proxyPoolTickMu.Lock()
	if s.m != nil && s.m.proxyPool != nil {
		s.m.proxyPool.mu.Lock()
		s.m.proxyPool.lastHealth = time.Time{}
		s.m.proxyPool.mu.Unlock()
	}
	ctx, cancel := s.detachedContext(r.Context())
	defer cancel()
	s.proxyPoolTickLocked(ctx, true)
	s.proxyPoolTickMu.Unlock()
	entries, active, logs := s.m.ProxyPoolSnapshot()
	writeJSON(w, 200, map[string]any{"entries": entries, "active_id": active, "switch_log": logs})
}
