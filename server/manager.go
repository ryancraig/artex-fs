package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	pgdb "github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/enrich"
	"github.com/infrashift/lantern/guard"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/oast"
	"github.com/infrashift/lantern/traffic"
)

// Task is one test job: a description, a goal and its own exploration store.
// All tasks share the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration that the task owns.
type Task struct {
	ID                  string `json:"id"`
	ExpID               int64  `json:"exploration_id"`
	Remark              string `json:"remark"`
	Name                string `json:"name"` // optional task name; empty = unnamed
	CategoryID          *int64 `json:"category_id,omitempty"`
	CategoryName        string `json:"category_name,omitempty"`
	PinnedAt            int64  `json:"pinned_at,omitempty"`
	Description         string `json:"description"`
	Goal                string `json:"goal"`
	CreatedAt           int64  `json:"created_at"`
	CompletedAt         int64  `json:"completed_at,omitempty"` // unix seconds when the task got to the terminal state; 0 = not finished
	Paused              bool   `json:"paused"`
	PauseReason         string `json:"pause_reason,omitempty"`
	ReconnectAttempt    int    `json:"-"`
	ReconnectMax        int    `json:"-"`
	ReconnectNextAt     int64  `json:"-"`
	ReconnectExhausted  bool   `json:"-"`
	ReconnectLastError  string `json:"-"`
	ReconnectGeneration uint64 `json:"-"`
	Queued              bool   `json:"queued"` // the concurrency limit holds it back until a slot is free, then it starts automatically; true = not started yet
	// QueuedAt is an internal Unix-nanosecond sort key. It is intentionally
	// finer than CreatedAt, so several tasks that go into the queue in the same second keep
	// their real FIFO order.
	QueuedAt  int64  `json:"queued_at,omitempty"`
	QueueMode string `json:"queue_mode,omitempty"`
	ParentRef string `json:"parent_ref,omitempty"` // parent task id (record of the spawn_task tool)
	// Delegator and Agent are the ACP identity that started the task through
	// /mcp. They do not change after the server makes the task, so a read needs no lock.
	Delegator          string  `json:"-"`
	Agent              string  `json:"-"`
	LLMProfileID       *int64  `json:"llm_profile_id,omitempty"` // LLM profile pinned to run this task's planner/worker; nil = use the globally active profile
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64 `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64 `json:"company_ids,omitempty"`
	Status             string  `json:"status"` // stored lifecycle status (done/failed/timeout are terminal; for empty or other values the runtime state gives the status)
	// No-result options are immutable. Mutable checkpoint fields use lifecycleMu.
	NoResultSeconds      int                    `json:"no_result_seconds"`
	NoResultMinFindings  int                    `json:"no_result_min_findings"`
	NoResultMinSeverity  string                 `json:"no_result_min_severity"`
	NoResultBaseSeconds  int64                  `json:"no_result_base_seconds"`
	NoResultCheckedAt    int64                  `json:"no_result_checked_at,omitempty"`
	StopReason           string                 `json:"stop_reason"`
	TimeoutSeconds       int                    `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                    `json:"plan_heartbeat_seconds"` // planner heartbeat trigger interval (seconds)
	CoverageEnabled      bool                   `json:"coverage_enabled"`       // asset-coverage feature switch (set when the server makes the task, default on)
	ShareGlobalAssets    bool                   `json:"share_global_assets"`
	WorkerCount          int                    `json:"worker_count"` // Worker count for this task; 0 = use the global default
	FirstRunAt           int64                  `json:"first_run_at,omitempty"`
	DeadlineAt           int64                  `json:"deadline_at,omitempty"`
	ActiveRunSeconds     int64                  `json:"active_run_seconds"`
	RunSegmentStartedAt  int64                  `json:"run_segment_started_at,omitempty"`
	Store                *pgdb.ExplorationStore `json:"-"`
	Guard                *guard.Guard           `json:"-"`
	scope                atomic.Pointer[taskScope]
	scopeUsedAt          atomic.Int64 // Unix time of the last tool call
	notify               chan struct{}
	lifecycleMu          sync.RWMutex
	llmMu                sync.RWMutex

	// pendingTriggers collects the concrete changes (worker done / finding) that
	// started planner rounds after the last round used them. The debounce joins
	// a burst into one round, so several can collect before drainTriggers() clears them.
	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent
}

// taskLifecycleState is an internally consistent view of the mutable task
// lifecycle and the inherited scope. After Manager publishes the task, callers must use lifecycleSnapshot and
// updateLifecycle. They must not read or write the related Task fields directly.
type taskLifecycleState struct {
	ShareGlobalAssets   bool
	WorkerCount         int
	Name                string
	Remark              string
	PinnedAt            int64
	Status              string
	Paused              bool
	PauseReason         string
	ReconnectAttempt    int
	ReconnectMax        int
	ReconnectNextAt     int64
	ReconnectExhausted  bool
	ReconnectLastError  string
	ReconnectGeneration uint64
	Queued              bool
	QueuedAt            int64
	QueueMode           string
	CompletedAt         int64
	FirstRunAt          int64
	DeadlineAt          int64
	NoResultBaseSeconds int64
	NoResultCheckedAt   int64
	StopReason          string
	ActiveRunSeconds    int64
	RunSegmentStartedAt int64
	SourceTaskIDs       []int64
	CompanyIDs          []int64
	CategoryID          *int64
	CategoryName        string
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		ShareGlobalAssets: t.ShareGlobalAssets,
		WorkerCount:       t.WorkerCount,
		Name:              t.Name,
		Remark:            t.Remark,
		PinnedAt:          t.PinnedAt,
		Status:            t.Status,
		Paused:            t.Paused,
		PauseReason:       t.PauseReason,
		ReconnectAttempt:  t.ReconnectAttempt, ReconnectMax: t.ReconnectMax, ReconnectNextAt: t.ReconnectNextAt, ReconnectExhausted: t.ReconnectExhausted, ReconnectLastError: t.ReconnectLastError, ReconnectGeneration: t.ReconnectGeneration,
		Queued:              t.Queued,
		QueuedAt:            t.QueuedAt,
		QueueMode:           t.QueueMode,
		CompletedAt:         t.CompletedAt,
		FirstRunAt:          t.FirstRunAt,
		DeadlineAt:          t.DeadlineAt,
		NoResultBaseSeconds: t.NoResultBaseSeconds, NoResultCheckedAt: t.NoResultCheckedAt, StopReason: t.StopReason,
		ActiveRunSeconds:    t.ActiveRunSeconds,
		RunSegmentStartedAt: t.RunSegmentStartedAt,
		SourceTaskIDs:       append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:          append([]int64(nil), t.CompanyIDs...),
		CategoryID:          cloneInt64Ptr(t.CategoryID),
		CategoryName:        t.CategoryName,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) { // semscope: allow(NASA-P10-09) the update must run while this function holds lifecycleMu
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.ShareGlobalAssets = state.ShareGlobalAssets
	t.WorkerCount = state.WorkerCount
	t.Name = state.Name
	t.Remark = state.Remark
	t.PinnedAt = state.PinnedAt
	t.Status = state.Status
	t.Paused = state.Paused
	t.PauseReason = state.PauseReason
	t.ReconnectAttempt = state.ReconnectAttempt
	t.ReconnectMax = state.ReconnectMax
	t.ReconnectNextAt = state.ReconnectNextAt
	t.ReconnectExhausted = state.ReconnectExhausted
	t.ReconnectLastError = state.ReconnectLastError
	t.ReconnectGeneration = state.ReconnectGeneration
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.QueueMode = state.QueueMode
	t.CompletedAt = state.CompletedAt
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.NoResultBaseSeconds = state.NoResultBaseSeconds
	t.NoResultCheckedAt = state.NoResultCheckedAt
	t.StopReason = state.StopReason
	t.ActiveRunSeconds = state.ActiveRunSeconds
	t.RunSegmentStartedAt = state.RunSegmentStartedAt
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic       // process-wide recording proxy (can be nil)
	oast        *oast.OAST             // out-of-band callback listener (nil unless LANTERN_OAST=1)
	enrich      *enrich.Engine         // engine-side asset auto-complete (DNS/HTTP)
	interceptor *intercept.Interceptor // user-configured rules that stop tool calls

	companyMu sync.Mutex // puts the task/company-scope commits and the add of live handles in one order
	// taskStateMu preserves commit order between PostgreSQL lifecycle writes and
	// their in-memory mirrors. lifecycleMu makes snapshots race-free, but without
	// this outer write lock an older request could commit first and publish last.
	taskStateMu         sync.Mutex
	controlMu           *sync.Mutex // the mutex of the Server for admit and task control, when attached.
	mu                  sync.RWMutex
	tasks               map[string]*Task
	workerConfigChanged func() // semscope: allow(NASA-P10-09) the engine installs its reconciler later because NewManager runs before the engine exists
	active              string
	trafficOn           bool // traffic capture switch (default off; settings.traffic_capture)
	llmRecOn            bool // LLM recording switch (default off; settings.llm_record)
	// Web search switch and source (default off; settings.web_search_*). brave-free needs braveKey; tavily needs tavilyKey.
	// webSearchProxy is a separate egress proxy (http/https/socks5), unrelated to the MITM proxy that records traffic.
	webSearchOn      bool
	webSearchBackend string
	braveKey         string
	tavilyKey        string
	webSearchProxy   string
	// globalProxy is the egress proxy all target traffic routes through
	// (http/https/socks5, optional user:pass). Empty = direct. When traffic
	// capture is on, it becomes the upstream of the MITM. When capture is off, the server puts it
	// into the agent bash env / WebFetch directly. See ProxyAddr.
	globalProxy         string
	proxyPool           *proxyPoolState
	forwardProxy        *dynamicForwardProxy
	fileScope           *guard.ScopeEnforcer
	fileScopeErr        error
	proxyPoolConfigured atomic.Bool
}

// SetTaskControlMutex lets the lifecycle operations that start in Manager
// use the critical section of the Server for admit and task control.
func (m *Manager) SetTaskControlMutex(mu *sync.Mutex) { m.controlMu = mu }

// SetWorkerConfigChangedCallback installs the live worker reconciler of the engine.
// A successful write of a worker setting calls it after it releases the Manager locks.
func (m *Manager) SetWorkerConfigChangedCallback(callback func()) { // semscope: allow(NASA-P10-09) the engine installs its reconciler later because NewManager runs before the engine exists
	m.mu.Lock()
	m.workerConfigChanged = callback
	m.mu.Unlock()
}

func (m *Manager) notifyWorkerConfigChanged() {
	m.mu.RLock()
	callback := m.workerConfigChanged
	m.mu.RUnlock()
	if callback != nil {
		callback()
	}
}

// Enrich returns the asset auto-complete engine (can be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL. If proxyAddr is not empty, it also starts the
// proxy that records the traffic. PostgreSQL is necessary (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	dir, err := managerDataDir(dir)
	if err != nil {
		return nil, err
	}
	pg, err := openManagerDB()
	if err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg)}
	m.loadFileScope()
	m.initForwardProxy()
	if proxyAddr != "" {
		if err := m.openTraffic(proxyAddr); err != nil {
			closeManagerDB(pg)
			return nil, err
		}
	}
	m.loadEgressSettings()
	m.initProxyPool()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(m.globalProxy); err != nil {
			log.Printf("[proxy] global proxy %q is invalid, ignored: %v", m.globalProxy, err)
		}
	}
	m.openOAST()
	m.enrich = enrich.New(m.assets, m, 4)
	// Align the seeded browser MCP with the stored capture state. So a restart
	// with capture already on keeps Playwright on the route through the proxy.
	m.syncBrowserMCPProxy()
	return m, nil
}

// managerDataDir makes the data dir an ABSOLUTE path and makes the directory.
// Each data path comes from it. An example is the MITM CA cert: the server puts its path into the worker
// shells (SSL_CERT_FILE/CURL_CA_BUNDLE), and WebFetch reads it. A relative path (the
// default is "./data" under `go run`) is correct only when the current
// directory is the same. Then curl and WebFetch in a different CWD cannot load
// the CA, and TLS to the proxy breaks (curl 000 / EOF). An absolute path works from each CWD.
func managerDataDir(dir string) (string, error) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	return dir, nil
}

// openManagerDB opens PostgreSQL and repairs the state that a process restart leaves.
func openManagerDB() (*pgdb.DB, error) {
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] database config source: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	// A live segment is not correct after a process restart: its end time
	// can include the downtime of a deploy or a crash. Clear it before the server puts back the tasks.
	// So the next engine admit starts a new segment when the work starts.
	if _, err := pg.ClearOpenTaskRunSegments(); err != nil {
		closeManagerDB(pg)
		return nil, fmt.Errorf("clear stale task run segments: %w", err)
	}
	if err := pg.RecoverFindingRetests(); err != nil {
		closeManagerDB(pg)
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	return pg, nil
}

// closeManagerDB closes pg after NewManager fails. NewManager already returns the first error,
// so this function logs a close error.
func closeManagerDB(pg *pgdb.DB) {
	if err := pg.Close(); err != nil {
		log.Printf("[pg] close after a failed start: %v", err)
	}
}

// initForwardProxy starts the local forward proxy. A failure only disables it.
func (m *Manager) initForwardProxy() {
	fp, err := newDynamicForwardProxy(func() string { return m.GlobalProxy() })
	if err != nil {
		log.Printf("[proxy] local forwarder disabled: %v", err)
		return
	}
	m.forwardProxy = fp
	fp.scope = m
	// An empty runtime route means direct egress, also when the stored
	// pool still has disabled or blank entries.
	fp.direct = func() bool { return strings.TrimSpace(m.GlobalProxy()) == "" }
}

// openTraffic opens the proxy that records the traffic on proxyAddr and starts it.
// An open failure only disables the recorder. A failed recovery of the delete stages is an error.
func (m *Manager) openTraffic(proxyAddr string) error {
	tr, err := traffic.Open(filepath.Join(m.dir, "traffic"), proxyAddr)
	if err != nil {
		log.Printf("[traffic] disabled: %v", err)
	} else if err := tr.RecoverHostDeleteStages(context.Background(), pgArchiveCommitChecker{pg: m.pg}); err != nil {
		if closeErr := tr.Close(); closeErr != nil {
			log.Printf("[traffic] close after a failed recovery: %v", closeErr)
		}
		return fmt.Errorf("recover traffic delete staging: %w", err)
	}
	if tr == nil {
		return nil
	}
	m.traffic = tr
	tr.SetTargetChecker(m)
	go func() {
		log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
		if err := tr.Start(); err != nil {
			log.Printf("[traffic] proxy stopped: %v", err)
		}
	}()
	return nil
}

// storedSetting reads one setting. It logs a read error and then acts as if the setting is not there.
func storedSetting(pg *pgdb.DB, key string) (string, bool) {
	v, ok, err := pg.GetSetting(key)
	if err != nil {
		log.Printf("[settings] read of %s failed, the default stays: %v", key, err)
		return "", false
	}
	return v, ok
}

// loadEgressSettings loads the stored capture, record, web search and egress proxy settings.
func (m *Manager) loadEgressSettings() {
	// The asset auto-complete engine (§5) sends its HTTP probes through the recording
	// proxy (through m.ProxyAddr, which obeys the traffic-capture switch).
	m.trafficOn = m.pg.GetBool(settingTrafficCapture, false)
	// LLM record switch (default off). The recorder reads this flag on each call.
	m.llmRecOn = m.pg.GetBool(settingLLMRecord, false)
	// Load the stored web-search config (default: off, ddgs).
	m.webSearchOn = m.pg.GetBool(settingWebSearchOn, false)
	if v, ok := storedSetting(m.pg, settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok := storedSetting(m.pg, settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok := storedSetting(m.pg, settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok := storedSetting(m.pg, settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	// Global egress proxy (default: direct). When capture is on, the MITM uses it as its upstream,
	// so the recorded traffic goes out through it. When capture is off, ProxyAddr gives it
	// to the agents directly (bash env / WebFetch).
	if v, ok := storedSetting(m.pg, settingGlobalProxy); ok {
		m.globalProxy = strings.TrimSpace(v)
	}
}

// openOAST opens the out-of-band callback listener (default off; LANTERN_OAST=1). It binds only to
// loopback; operators make it public through a tunnel. A failure disables the
// feature but does not stop the server, the same as the traffic recorder.
func (m *Manager) openOAST() {
	cfg, on := oast.FromEnv()
	if !on {
		return
	}
	o, err := oast.Open(m.pg, cfg)
	if err != nil {
		log.Printf("[oast] disabled: %v", err)
		return
	}
	m.oast = o
	log.Printf("[oast] HTTP callback listener on %s (public URL: %s)", o.Addr(), o.PublicURL())
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	var tools []actool.CoreTool
	if m.traffic != nil && m.TrafficEnabled() {
		tools = append(tools, m.traffic.Tools()...)
	}
	if m.oast != nil {
		tools = append(tools, m.oast.Tools()...)
	}
	return tools
}

// Assets returns the process-wide asset store.
func (m *Manager) Assets() *pgdb.AssetStore { return m.assets }

// PG returns the PostgreSQL store.
func (m *Manager) PG() *pgdb.DB { return m.pg }

// Traffic returns the traffic recorder (can be nil).
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

// Close stops the forward proxy, the traffic recorder and the OAST listener, and closes PostgreSQL.
// It logs a close error of the listeners and returns the close error of PostgreSQL.
func (m *Manager) Close() error {
	if m.forwardProxy != nil {
		if err := m.forwardProxy.Close(); err != nil {
			log.Printf("[proxy] close of the local forwarder: %v", err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.Close(); err != nil {
			log.Printf("[traffic] close of the recording proxy: %v", err)
		}
	}
	if m.oast != nil {
		if err := m.oast.Close(); err != nil {
			log.Printf("[oast] close of the callback listener: %v", err)
		}
	}
	return m.pg.Close()
}

type pgArchiveCommitChecker struct {
	pg *pgdb.DB
}

func (c pgArchiveCommitChecker) IsCommitted(_, taskID int64) (bool, error) {
	if taskID <= 0 {
		return false, errors.New("archive traffic staging journal is missing the task ID")
	}
	task, taskErr := c.pg.GetTask(taskID)
	if taskErr != nil {
		return false, taskErr
	}
	return task == nil, nil
}
