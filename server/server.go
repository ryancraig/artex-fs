package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
	"github.com/infrashift/lantern/llmpool"
	"github.com/infrashift/lantern/report"
)

// defaultBuildVersion is the version of a local build with no version tag.
const defaultBuildVersion = "dev"

// BuildInfo is what cmd/lantern knows at startup and gives to New.
type BuildInfo struct {
	// Version comes from -ldflags "-X main.version=<tag>". An empty value
	// becomes "dev". GET /api/version, MCP and reports show it.
	Version string
	// BootRestore is the result of the backup restore at boot, or nil.
	BootRestore *BackupRestoreResult
}

// Server exposes the Lantern backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	build BuildInfo
	// backupMu lets only one export or restore upload run at a time. Two
	// restores at the same time can corrupt the pending directory.
	backupMu sync.Mutex
	// backupChunkBytes is the maximum size of each COPY tar entry of an export.
	backupChunkBytes int
	scheduleMu       sync.Mutex
	m                *Manager
	engine           *Engine
	ctx              context.Context
	dataDir          string
	metricsMu        sync.Mutex
	lastCPUUse       uint64
	lastCPUAt        time.Time

	skillDir  string // root directory for skill subdirectories
	keyDir    string // directory with jwt.key and the restore HMAC, outside dataDir
	jwtKey    []byte // HS256 signing key loaded from / generated into keyDir/jwt.key
	basicAuth basicAuthGate

	authLimiter *ipRateLimiter
	// mcpACP checks the Oathkeeper JWT and keto-cue on /mcp when
	// LANTERN_AUTH_MODE=acp. It is nil in standalone mode. /api never uses it.
	mcpACP mcpACPAuth
	// acpAgentLimits are the task limits of each ACP Agent on /mcp.
	acpAgentLimits   taskLimits
	allowUnsafeAdmin bool

	// mcpStoreOverride replaces the PostgreSQL-backed MCP server store in tests.
	mcpStoreOverride mcpStore
	// mcpCreateMu lets one MCP task create run at a time. So the quota check of
	// a token and the create that it guards cannot mix with a different request of the same token.
	mcpCreateMu sync.Mutex

	// concMu lets one decision on the concurrency limit (admit or reconcile) run
	// at a time. A scheduler tick and an HTTP settings change or task create cannot
	// count free slots from the same snapshot. So they cannot start more tasks than the limit.
	concMu sync.Mutex

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the full global provider (recorder and failover chain) that
	// applyLLM sets. Task routers use it after a user clears an explicit chain.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	llmOn     bool
	llmProf   string // active LLM profile name (for the llmrec tags)

	// chatBusy guards the main-agent run of each task. The chat handler starts the
	// agent on the background ctx of the server (not the request ctx) and returns
	// immediately. So a page reload or a proxy timeout cannot stop a live run.
	// This map lets one main-agent run at a time occur for each task. So
	// concurrent messages cannot damage the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// retestSlots limits the batch retests that run at the same time.
	retestSlots chan struct{}
	// chatCancel holds the cancel func of each conversation run in progress (the
	// key is convBusyKey). So a manual stop can stop ONLY the agent run of that
	// session. The code sets and clears it with chatBusy under chatMu. A stop of a
	// run does NOT change the P3 trigger queue: the drain goroutine goes on to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc

	// triggerQ keeps the P3 trigger fires of EACH AGENT. A "pump" for each agent
	// starts runs up to a concurrency limit from the policy of the agent. Serial
	// gives limit 1 (and an optional merge). Parallel gives the limit
	// trigger_max_parallel (0=∞) and no merge. triggerActive counts the runs in
	// progress of each agent (in place of a boolean drain flag). At the end of a
	// run the code decreases it and pumps again to fill the free slot. triggerCfg
	// keeps the last policy that the code read for the agent. So the pump never
	// queries the DB while it holds queueMu. Different agents always run
	// concurrently. The queue is in memory (as chatBusy). A restart drops the
	// queued fires; the scheduler fires again from the watermarks at the next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents keeps a ChatAgent for each profile (chat page). The key is the
	// profile ID. The code makes an entry at the first use. It clears the cache
	// when a user saves, activates or deletes a profile, so the changes apply.
	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile keeps ONE provider for each LLM profile ID. Each agent with a
	// binding or a pin to the same profile shares a single provider, so one rate
	// limiter applies. applyLLM also gets the saved global active profile through
	// this cache. So the global fallback and the task chains do not double the
	// request rate of the settings by accident. A profile edit clears it, and the
	// next apply of the active profile fills it again.
	provCacheMu sync.Mutex
	// routing reads LANTERN_MODEL_ROUTING.
	routing       agent.RoutingSource
	provByProfile map[int64]*provEntry
	provCacheGen  uint64
	// The quota histories stay when the code clears the provider and agent caches.
	// Key 0 is for the global config that is not saved; saved profiles use their DB IDs.
	requestLimiters map[int64]*agent.RequestLimiter

	// llmHealth is the circuit-breaker state of the process for LLM failover.
	// It is OUTSIDE the provider caches on purpose. The code can build the chain
	// again after the save of a different profile, or after a settings change.
	// That must not erase the data about the backends with no credit or a rate limit.
	llmHealth *llmpool.Registry

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake       chan struct{}
	archiveWG         sync.WaitGroup
	credentialWake    chan struct{}
	servicesWG        sync.WaitGroup // the background services of the database; Close waits for them
	proxyReconnect    proxyReconnectSupervisor
	proxyPoolWake     chan struct{}
	proxyPoolWG       sync.WaitGroup
	proxyPoolProbeSem chan struct{}
	proxyPoolTickMu   sync.Mutex
	// proxyProbe lets the reconnect race tests give a fixed probe result. A real
	// server keeps it nil and uses probeEgress directly.
	proxyProbe   func(context.Context, string, string, []string, time.Duration) egressProbeResult // semscope: allow(NASA-P10-09) the reconnect race tests replace the egress probe; the tests in other files give a function
	side         *sideQuestionState
	runtimeHooks agent.RuntimeHooks
	restart      restartSignal
	logs         *logSinkT
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
	// jev stays in the cache entry. Then the code can return a cached chat
	// provider and not read the DB at each lookup on the hot path.
	jev bool
}

// triggeredRun is one queued P3 trigger fire that waits for its turn on an agent.
// With taskID and mergeable, the drainer can merge some event triggers (finding/goal)
// of the SAME task into one conversation before it starts. Interval fires do not merge.
type triggeredRun struct {
	conversationID int64 // pre-created manual finding review; never coalesced

	agentKey  string
	title     string
	message   string // event body (trigger text + tool/arguments/result etc.); excludes the task description/goal header
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // task description (task-level, identical within a task); shown only once in a merge
	taskGoal  string // task goal (task-level, identical within a task); shown only once in a merge
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
}

// buildVersion gives the version of the build, or "dev" when no one set it.
func (s *Server) buildVersion() string {
	assert.That(s != nil, "server must not be nil")
	if s.build.Version == "" {
		return defaultBuildVersion
	}
	return s.build.Version
}

// New makes the Server of m. It loads or makes the JWT key, and checks the CUE
// contracts and the hardening settings. Then it connects the engine, seeds the
// database defaults, and starts the background services under ctx.
func New(ctx context.Context, m *Manager, skillDir, dataDir, keyDir string, build BuildInfo) *Server {
	assert.That(ctx != nil && m != nil, "context and manager must not be nil")
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	s := &Server{build: build, backupChunkBytes: defaultBackupCopyChunkBytes, m: m, engine: NewEngine(m), ctx: ctx, skillDir: skillDir, dataDir: dataDir, keyDir: keyDir, jwtKey: key, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{}, proxyPoolWake: make(chan struct{}, 1), proxyPoolProbeSem: make(chan struct{}, proxyPoolMaxProbeConcurrency),
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, llmHealth: newLLMHealthRegistry(m.pg),
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1), credentialWake: make(chan struct{}, 1),
		retestSlots: make(chan struct{}, maxConcurrentRetests)}
	if _, verr := cueschema.Shared(); verr != nil {
		log.Fatalf("[schema] compile CUE contracts: %v", verr)
	}
	if herr := s.initHardeningFromEnv(); herr != nil {
		log.Fatalf("[auth] hardening config: %v", herr)
	}
	if serr := s.SeedAdminPasswordFromEnv(); serr != nil {
		log.Fatalf("[auth] bootstrap password: %v", serr)
	}
	m.SetTaskControlMutex(&s.concMu)
	// Complete the server context before a goroutine starts to read it.
	logCtx := ctx
	if m.pg != nil {
		domainReg := buildDomainReg(m.Assets())
		s.runtimeHooks = newServerRuntimeHooks(m.pg, s.skillDir, m.dir, s.hostTools, domainReg, s.credentialWake)
		ctx = agent.WithRuntimeHooks(ctx, s.runtimeHooks)
		s.ctx = ctx
	}
	s.initSideQuestions()
	if m.pg != nil {
		if err := s.basicAuth.load(m.pg); err != nil {
			log.Fatalf("[auth] load HTTP Basic Auth: %v", err)
		}
	}
	// The threshold and the cooldown of the circuit breaker are hot parameters
	// on the failure path. Send the global retry policy to the Registry once at
	// startup, and again at each save of the policy (saveLLMRetryPolicy).
	s.applyRetryPolicy()
	s.connectEngine()
	if m.pg != nil {
		s.startDatabaseServices(ctx, logCtx)
	}
	s.applyStartupLLM()
	s.restoreTaskRuntimes(ctx)
	s.ensureProxySupervisor()
	s.proxyPoolWG.Add(1)
	go func() { defer s.proxyPoolWG.Done(); s.runProxyPoolSupervisor(ctx) }()
	go s.reconcileConcurrency(ctx)
	s.startTaskArchiveWorker(ctx)
	if m.pg != nil {
		s.seedCredentialProcessor()
		s.goService(s.runCredentialProcessor)
	}
	s.wireInterceptReviewer() // the model approves a command that agrees with no intercept rule
	return s
}

// connectEngine gives the engine its agent resolvers, its readiness check and its handlers.
func (s *Server) connectEngine() {
	assert.That(s.engine != nil && s.m != nil, "server engine and manager must not be nil")
	// Each task uses a stable task router. For an empty explicit chain the router
	// uses the agent bindings and then the global provider. So a first chain on
	// a running task has an effect at its next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	s.engine.SetWorkerResolver(func(t *Task, slot WorkerSlot) (*agent.Worker, error) {
		return s.workerForTaskSlot(t, slot)
	})
	// Global readiness (Ready()/llm_configured): applyLLM set a global active LLM
	// provider. The run state of a task is separate (ReadyFor uses the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	s.engine.SetProxyFailureHandler(s.handleProxyFailure)
	s.engine.SetBudgetPauseHandler(s.pauseTaskForBudget)
	s.engine.SetTierWorkerResolver(s.workerForTier)
	if s.m.traffic != nil {
		s.m.traffic.SetUpstreamFailureHandler(serverTrafficUpstreamObserver{server: s})
	}
}

// startDatabaseServices seeds the database defaults and starts the services
// that need the database. The prompt templates in the database go to the
// agents (design §3.3 / §5a). Without an override row, an agent keeps its
// built-in default. The log sink uses logCtx, the context of New without the runtime hooks.
func (s *Server) startDatabaseServices(ctx, logCtx context.Context) {
	m := s.m
	assert.That(m != nil && m.pg != nil, "server database must not be nil")
	seedTools(m.pg)               // seed the catalog of the built-in tools table (first insert only)
	seedPrompts(m.pg)             // seed the default prompts of the built-in agents into agent_prompts (only when empty)
	s.seedOrchestrationTools(ctx) // seed the P2 tools that control other tasks into the tools table (bindable for each agent)
	if err := s.seedFindingRetester(ctx); err != nil {
		log.Printf("[retester] seed: %v", err)
	}
	s.localizeSeededDefaults() // one time: change the Chinese prompts, tool text and rule names of an old database to English
	evidence := s.evidenceStore()
	s.goService(func() { evidence.RunGC(ctx) })
	s.seedPythonInterpreter() // custom script tools: find the python interpreter at startup and keep it (only when empty)
	// The calendar scheduler starts after the restore of the saved tasks.
	// The engine that sends finding IM messages runs next to the Scheduler, but
	// apart from it. Messages must go out in 3s, the triggers have their own
	// rate, and a failure in one must not stop the other.
	notifier := newNotifier(s)
	s.goService(func() { notifier.Run(ctx) })
	// Fill the tool cache of each enabled MCP that has no tools yet (for example
	// the seeded browser MCP at the first run). It runs apart, so it never blocks startup.
	s.goService(func() { s.discoverEmptyMCPsOnStartup(ctx) })
	s.logs = activeLogSink()
	s.logs.SetDB(logCtx, m.pg) // restore the last 100 log rows and start the async save
}

// applyStartupLLM applies the saved LLM configuration of the database. Without
// it, it applies the configuration of the environment. The database comes first.
func (s *Server) applyStartupLLM() {
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
		return
	}
	if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
		return
	}
	log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
}

// goService runs fn as a background service of the server. Each service stops
// when the server context ends, and Close waits for each one.
func (s *Server) goService(fn func()) { // semscope: allow(NASA-P10-09) each service is a closure over its own state, and one helper tracks all of them
	assert.That(s != nil && fn != nil, "server and service must not be nil")
	s.servicesWG.Add(1)
	go func() {
		defer s.servicesWG.Done()
		fn()
	}()
}

// Close waits for the proxy pool supervisor and the background services to
// stop before the Manager closes the DB. They stop when the server context
// ends, so the caller cancels that context first.
func (s *Server) Close() {
	if s != nil {
		s.proxyPoolWG.Wait()
		s.servicesWG.Wait()
	}
}

// restoreTaskRuntimes starts the deadline and worker loops of the restored tasks.
// They use the same context as new tasks, with the side-question checkpoint
// publisher that startup added.
func (s *Server) restoreTaskRuntimes(ctx context.Context) {
	m := s.m
	// Load the tasks on disk again, so the task list stays after a restart. Also
	// restore the saved pause state: a task paused before the restart stays paused.
	for _, t := range m.LoadExisting() {
		s.restoreTaskState(t)
	}
	go newScheduler(s).Run(ctx)
	// Restore each task that the scheduler admitted before the shutdown. When only
	// the active UI task started, the other tasks out of the queue used concurrency
	// slots without live loops. That could block the saved FIFO forever. Paused
	// loops stay idle; the scheduler admits queued tasks later, when slots are free.
	for _, t := range m.List() {
		s.pauseTaskWithoutScope(ctx, t)
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			s.engine.Run(s.runParentContext(ctx), t)
		}
	}
}

// restoreTaskState resets the old running intents of t, restores its pause,
// and starts its deadline coordinator.
func (s *Server) restoreTaskState(t *Task) {
	assert.That(t != nil && t.Store != nil, "restored task and its store must not be nil")
	lifecycle := t.lifecycleSnapshot()
	// Clear old 'running' intents of a crash or restart. No live worker owns them.
	// Then a worker claims them again, and the UI does not show them forever.
	n, err := t.Store.ResetRunningIntents()
	if err != nil {
		log.Printf("[engine] task %s reset leftover running intents: %v", t.ID, err)
	}
	if n > 0 {
		log.Printf("[engine] task %s reset %d leftover running intents to open", t.ID, n)
	}
	if lifecycle.Paused {
		s.engine.Pause(t.ID, agent.AbortPausedOnReload)
	}
	// Task timeout: start a deadline coordinator for each task that is not
	// terminal and has a timeout. It runs apart from the planner and worker
	// loops, so an idle task also does its wrap-up at its deadline after a
	// restart. When the deadline is already in the past, the wrap-up starts now.
	if !isTerminalStatus(lifecycle.Status) {
		s.engine.startDeadlineCoordinator(s.ctx, t)
	}
}

// Handler returns the HTTP handler of the server. It has the /api routes behind
// the hardening and auth middleware, and the /mcp endpoint. All other paths get a JSON 404.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerSideRoutes(mux)

	s.registerAuthRoutes(mux)
	s.registerSystemRoutes(mux)
	s.registerTaskRoutes(mux)
	s.registerTaskArchiveRoutes(mux)
	s.registerTaskWorkRoutes(mux)
	s.registerLLMAssetRoutes(mux)
	s.registerExplorationRoutes(mux)
	s.registerRecordRoutes(mux)
	s.registerSettingsRoutes(mux)
	s.registerManagementRoutes(mux)
	s.registerResourceRoutes(mux)
	s.registerInterceptRoutes(mux)

	// /api/* goes through hardened headless middleware and auth; all other non-/mcp paths return JSON 404.
	api := s.hardenAPI(s.requireAuth(mux))
	root := http.NewServeMux()
	root.Handle("/api/", api)
	root.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeErr(w, http.StatusNotFound, "not found")
	})
	// /mcp is outside the Basic Auth gate on purpose. An external MCP client has
	// one Authorization header, and it carries the access token. So it cannot
	// satisfy both. The endpoint checks access tokens only.
	top := http.NewServeMux()
	top.HandleFunc(mcpEndpointPath, s.serveMCP)
	top.Handle("/", s.requireBasicAuth(root))
	return top
}

// registerAuthRoutes registers the auth routes. requireAuth does not ask for a JWT on them.
func (s *Server) registerAuthRoutes(mux *http.ServeMux) {
	// Auth routes — exempt from JWT check (handled in requireAuth)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)
	mux.HandleFunc("GET /api/basic-auth/check", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/settings/basic-auth", s.getBasicAuthSettings)
	mux.HandleFunc("PUT /api/settings/basic-auth", s.saveBasicAuthSettings)
}

// registerSystemRoutes registers the health, version, stats, log and backup routes.
func (s *Server) registerSystemRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/version", s.version)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/system/metrics", s.systemMetrics)
	mux.HandleFunc("GET /api/logs", s.getLogs)
	mux.HandleFunc("GET /api/logs/history", s.getLogsHistory)
	mux.HandleFunc("GET /api/logs/stream", s.streamLogs)

	// One-click backup and restore (to move the data). A restore replaces all data and restarts.
	// So it is also open only to an administrator who logged in.
	mux.HandleFunc("GET /api/system/backup/status", s.backupStatus)
	mux.HandleFunc("GET /api/system/backup/export", s.backupExport)
	mux.HandleFunc("POST /api/system/backup/restore", s.backupRestore)
}

// registerTaskRoutes registers the routes of tasks, schedules, categories and templates.
func (s *Server) registerTaskRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks", s.listTasks)
	mux.HandleFunc("POST /api/tasks", s.createTask)
	mux.HandleFunc("GET /api/schedules", s.listSchedules)
	mux.HandleFunc("POST /api/schedules", s.createSchedule)
	mux.HandleFunc("GET /api/schedules/{id}", s.getSchedule)
	mux.HandleFunc("PATCH /api/schedules/{id}", s.updateSchedule)
	mux.HandleFunc("PATCH /api/schedules/{id}/remark", s.updateScheduleMetadata)
	mux.HandleFunc("PATCH /api/schedules/{id}/metadata", s.updateScheduleMetadata)
	mux.HandleFunc("DELETE /api/schedules/{id}", s.deleteSchedule)
	mux.HandleFunc("POST /api/schedules/{id}/pause", s.pauseSchedule)
	mux.HandleFunc("POST /api/schedules/{id}/resume", s.resumeSchedule)
	mux.HandleFunc("POST /api/schedules/{id}/run-now", s.runScheduleNow)
	mux.HandleFunc("GET /api/task-categories", s.pgListTaskCategories)
	mux.HandleFunc("POST /api/task-categories", s.pgCreateTaskCategory)
	mux.HandleFunc("PATCH /api/task-categories/{id}", s.pgRenameTaskCategory)
	mux.HandleFunc("DELETE /api/task-categories/{id}", s.pgDeleteTaskCategory)
	mux.HandleFunc("POST /api/tasks/category/batch", s.updateTasksCategoryBatch)
	mux.HandleFunc("GET /api/task-templates", s.pgListTaskTemplates)
	mux.HandleFunc("POST /api/task-templates", s.pgCreateTaskTemplate)
	mux.HandleFunc("PATCH /api/task-templates/{id}", s.pgUpdateTaskTemplate)
	mux.HandleFunc("DELETE /api/task-templates/{id}", s.pgDeleteTaskTemplate)
	mux.HandleFunc("GET /api/tasks/{id}", s.getTask)
	mux.HandleFunc("PATCH /api/tasks/{id}", s.updateTaskMetadata)
	mux.HandleFunc("PATCH /api/tasks/{id}/category", s.updateTaskCategory)
	mux.HandleFunc("GET /api/tasks/{id}/scope-policy", s.getTaskScope)
	mux.HandleFunc("PUT /api/tasks/{id}/scope-policy", s.setTaskScope)
}

// registerTaskArchiveRoutes registers the routes of task intercept rules, archives, coverage and assets.
func (s *Server) registerTaskArchiveRoutes(mux *http.ServeMux) {
	// task-level asset intercept/allow rules
	mux.HandleFunc("GET /api/tasks/{id}/intercept-rules", s.taskInterceptListRules)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules", s.taskInterceptCreateRule)
	mux.HandleFunc("PUT /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptDeleteRule)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules/{rid}/toggle", s.taskInterceptToggleRule)
	mux.HandleFunc("POST /api/tasks/control/batch", s.controlTasksBatch)
	mux.HandleFunc("GET /api/task-archives", s.listTaskArchives)
	mux.HandleFunc("GET /api/task-archives/{id}", s.getTaskArchive)
	mux.HandleFunc("POST /api/tasks/{id}/archive", s.queueTaskArchive)
	mux.HandleFunc("POST /api/tasks/{id}/retests", s.startTaskRetests)
	mux.HandleFunc("GET /api/tasks/{id}/retests", s.listTaskRetests)
	mux.HandleFunc("POST /api/tasks/archive/batch", s.queueTaskArchivesBatch)
	mux.HandleFunc("POST /api/task-archives/{id}/restore", s.queueTaskArchiveRestore)
	mux.HandleFunc("POST /api/task-archives/restore/batch", s.restoreTaskArchivesBatch)
	mux.HandleFunc("DELETE /api/task-archives/{id}", s.queueTaskArchiveDelete)
	mux.HandleFunc("POST /api/task-archives/delete/batch", s.deleteTaskArchivesBatch)
	mux.HandleFunc("GET /api/tasks/{id}/coverage", s.taskCoverage)
	mux.HandleFunc("GET /api/tasks/{id}/coverage-graph", s.taskCoverageGraph)
	// The UI reads the asset relations directly from the asset store. This action
	// only runs the topology text and makes the asset and network reports.
	mux.HandleFunc("POST /api/tasks/{id}/topology-mapping", s.taskAssetMapping)
	mux.HandleFunc("GET /api/tasks/{id}/topology-mapping/status", s.taskAssetMappingStatus)
	// Keep the old paths for clients from earlier builds.
	mux.HandleFunc("POST /api/tasks/{id}/asset-mapping", s.taskAssetMapping)
	mux.HandleFunc("GET /api/tasks/{id}/asset-mapping/status", s.taskAssetMappingStatus)
	mux.HandleFunc("GET /api/tasks/{id}/asset-refs", s.taskAssetRefs)
	mux.HandleFunc("POST /api/tasks/{id}/assets", s.attachTaskAssets)
	mux.HandleFunc("DELETE /api/tasks/{id}/assets/{assetID}", s.detachTaskAsset)
	mux.HandleFunc("GET /api/tasks/{id}/intent-assets", s.taskIntentAssets)
}

// registerTaskWorkRoutes registers the routes of task files, the workspace, scope, goals, constraints and intents.
func (s *Server) registerTaskWorkRoutes(mux *http.ServeMux) {
	// workspace file manager (operates on workDir)
	mux.HandleFunc("GET /api/tasks/{id}/files", s.taskFilesList)
	mux.HandleFunc("GET /api/tasks/{id}/files/all", s.taskFilesAll)
	mux.HandleFunc("GET /api/tasks/{id}/files/read", s.taskFilesServe)
	mux.HandleFunc("GET /api/tasks/{id}/files/download", s.taskFilesServe)
	mux.HandleFunc("GET /api/tasks/{id}/files/preview", s.taskFilesServe)
	mux.HandleFunc("GET /api/tasks/{id}/files/archive", s.taskFilesArchive)
	mux.HandleFunc("GET /api/workspace/list", s.wsList)
	mux.HandleFunc("GET /api/workspace/read", s.wsRead)
	mux.HandleFunc("POST /api/workspace/write", s.wsWrite)
	mux.HandleFunc("POST /api/workspace/mkdir", s.wsMkdir)
	mux.HandleFunc("DELETE /api/workspace/delete", s.wsDelete)
	mux.HandleFunc("GET /api/workspace/download", s.wsDownload)
	mux.HandleFunc("GET /api/workspace/preview", s.wsPreview)
	mux.HandleFunc("POST /api/workspace/upload", s.wsUpload)
	mux.HandleFunc("GET /api/tasks/{id}/scope", s.taskScopeList)
	mux.HandleFunc("POST /api/tasks/{id}/scope", s.taskScopeAdd)
	mux.HandleFunc("DELETE /api/tasks/{id}/scope/{sid}", s.taskScopeDelete)
	mux.HandleFunc("GET /api/tasks/{id}/goals", s.listGoals)                       // goals: list all goals of this task
	mux.HandleFunc("POST /api/tasks/{id}/goals", s.addGoal)                        // goals: manually add a goal (starts the task again)
	mux.HandleFunc("PATCH /api/tasks/{id}/goals/{gid}", s.editGoal)                // goals: edit a goal (starts the task again)
	mux.HandleFunc("DELETE /api/tasks/{id}/goals/{gid}", s.deleteGoal)             // goals: hard-delete a goal (does not start the task again)
	mux.HandleFunc("GET /api/tasks/{id}/constraints", s.listConstraints)           // constraints: list the operation constraints of this task
	mux.HandleFunc("POST /api/tasks/{id}/constraints", s.addConstraint)            // constraints: add a constraint (does not wake the planner)
	mux.HandleFunc("PATCH /api/tasks/{id}/constraints/{cid}", s.editConstraint)    // constraints: edit a constraint
	mux.HandleFunc("DELETE /api/tasks/{id}/constraints/{cid}", s.deleteConstraint) // constraints: delete a constraint
	mux.HandleFunc("POST /api/tasks/{id}/control", s.control)
	mux.HandleFunc("POST /api/tasks/{id}/resume", s.resumeTask)
	mux.HandleFunc("PUT /api/tasks/{id}/llm", s.updateTaskLLMProfiles)
	mux.HandleFunc("GET /api/tasks/{id}/llm/resolution", s.taskLLMResolutionHandler)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/control", s.controlIntent)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/messages", s.sendWorkerMessage)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/rerun", s.rerunIntent)    // rerun a single blocked/exhausted/stopped intent
	mux.HandleFunc("POST /api/tasks/{id}/intents/rerun-blocked", s.rerunBlocked) // batch-rerun all blocked intents of this task
	mux.HandleFunc("POST /api/active", s.setActive)
}

// registerLLMAssetRoutes registers the routes of the global LLM, assets and companies.
func (s *Server) registerLLMAssetRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/llm", s.getLLM)
	mux.HandleFunc("POST /api/llm", s.setLLM)
	mux.HandleFunc("POST /api/llm/test", s.testLLM)

	// asset system
	mux.HandleFunc("GET /api/assets", s.listAssets)
	mux.HandleFunc("GET /api/assets/counts", s.assetCounts)
	mux.HandleFunc("POST /api/assets", s.insertAssets)
	mux.HandleFunc("DELETE /api/assets", s.deleteAssets)
	mux.HandleFunc("PUT /api/assets/{id}/auth", s.setAssetAuth)

	// company system
	mux.HandleFunc("GET /api/companies", s.listCompanies)
	mux.HandleFunc("POST /api/companies", s.createCompany)
	mux.HandleFunc("GET /api/companies/{id}", s.getCompany)
	mux.HandleFunc("DELETE /api/companies/{id}", s.deleteCompany)
	mux.HandleFunc("POST /api/companies/{id}/scope", s.addCompanyScope)
	mux.HandleFunc("PUT /api/companies/{id}/auth", s.setCompanyAuth)
	mux.HandleFunc("POST /api/companies/reattribute", s.reattribute)
}

// registerExplorationRoutes registers the routes of the exploration graph, findings, cases and tokens.
func (s *Server) registerExplorationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/exploration/frontier", s.frontier)
	mux.HandleFunc("GET /api/exploration/findings", s.findings)
	mux.HandleFunc("DELETE /api/exploration/findings", s.deleteFindings)
	mux.HandleFunc("GET /api/exploration/findings/groups", s.findingGroups)
	mux.HandleFunc("GET /api/exploration/finding-cases", s.listFindingCases)
	mux.HandleFunc("POST /api/exploration/finding-cases", s.mergeFindingCase)
	mux.HandleFunc("GET /api/exploration/finding-cases/{id}", s.getFindingCase)
	mux.HandleFunc("GET /api/exploration/finding-cases/{id}/members", s.getFindingCaseMembers)
	mux.HandleFunc("DELETE /api/exploration/finding-cases/{id}/members/{fid}", s.removeFindingCaseMember)
	mux.HandleFunc("PUT /api/exploration/finding-cases/{id}/report", s.updateCaseReport)
	mux.HandleFunc("GET /api/exploration/finding-case-suggestions", s.caseSuggestions)
	mux.HandleFunc("POST /api/exploration/finding-case-suggestions/{id}", s.resolveCaseSuggestion)
	mux.HandleFunc("POST /api/exploration/finding-case-review", s.reviewFindingCases)
	mux.HandleFunc("GET /api/exploration/finding-case-review", s.caseReviewRuns)
	mux.HandleFunc("GET /api/exploration/findings/asset-tree", s.findingAssetTree)
	mux.HandleFunc("GET /api/exploration/findings/stats", s.findingStats)
	mux.HandleFunc("GET /api/exploration/findings/export", s.findingsExport)
	s.registerFindingTraffic(mux)
	s.registerRepeater(mux)
	mux.HandleFunc("GET /api/exploration/findings/{id}", s.getFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/lineage", s.findingLineage)
	mux.HandleFunc("POST /api/exploration/findings/{id}/deepen", s.deepenFinding)
	mux.HandleFunc("POST /api/exploration/findings/{id}/generate-report", s.generateFindingReport)
	mux.HandleFunc("GET /api/exploration/findings/{id}/retests", s.listFindingRetests)
	mux.HandleFunc("GET /api/exploration/findings/retests/active", s.listActiveFindingRetests)
	mux.HandleFunc("POST /api/exploration/findings/{id}/retests", s.startFindingRetest)
	mux.HandleFunc("PATCH /api/exploration/findings/{id}", s.patchFinding)
	mux.HandleFunc("DELETE /api/exploration/findings/{id}", s.deleteFinding)
	mux.HandleFunc("GET /api/exploration/intents", s.intents)
	mux.HandleFunc("GET /api/exploration/graph", s.explorationGraph)
	mux.HandleFunc("GET /api/exploration/nodes", s.explorationNodes)
	mux.HandleFunc("GET /api/exploration/activity", s.activity)
	mux.HandleFunc("GET /api/exploration/activity/history", s.activityHistory)
	mux.HandleFunc("GET /api/exploration/main-sessions", s.mainSessions)
	mux.HandleFunc("POST /api/exploration/main-session/new", s.newMainSession)
	mux.HandleFunc("GET /api/exploration/activity/stream", s.streamActivity)
	mux.HandleFunc("GET /api/exploration/activity/{seq}", s.activityDetail)
	mux.HandleFunc("GET /api/exploration/tokens", s.tokenStats)
	mux.HandleFunc("GET /api/tokens/daily", s.tokenDailyStats)
	mux.HandleFunc("GET /api/tokens/conversations", s.conversationTokens)
	mux.HandleFunc("GET /api/tokens/usage", s.pgUsageStats) // global llm_usage totals (new dashboard view)
}

// registerRecordRoutes registers the routes of audit, traffic, commands, LLM records and intelligence.
func (s *Server) registerRecordRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/audit", s.getAudit)
	mux.HandleFunc("POST /api/gc", s.gc)
	mux.HandleFunc("GET /api/traffic", s.getTraffic)
	mux.HandleFunc("GET /api/traffic/hosts", s.getTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic", s.deleteTraffic)
	mux.HandleFunc("DELETE /api/traffic/hosts", s.deleteTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic/all", s.deleteAllTraffic)
	mux.HandleFunc("GET /api/traffic/exchange", s.getTrafficExchange)
	mux.HandleFunc("GET /api/traffic/blob", s.getTrafficBlob)
	mux.HandleFunc("POST /api/traffic/import/har", s.importTrafficHAR)
	mux.HandleFunc("GET /api/traffic/export/har", s.exportTrafficHAR)
	mux.HandleFunc("GET /api/commands", s.pgListCommands)
	mux.HandleFunc("GET /api/commands/stats", s.pgToolStats) // call counts aggregated by tool
	mux.HandleFunc("GET /api/llm/records", s.pgListLLMRecords)
	mux.HandleFunc("DELETE /api/llm/records", s.pgDeleteLLMRecords)
	mux.HandleFunc("GET /api/llm/records/tasks", s.pgLLMTasks)
	mux.HandleFunc("GET /api/llm/records/by-model", s.pgTokenByModel) // this task's token usage aggregated by model
	mux.HandleFunc("GET /api/llm/records/{id}", s.pgGetLLMRecord)
	mux.HandleFunc("GET /api/tasks/{id}/intelligence", s.listIntelligence)
	mux.HandleFunc("GET /api/tasks/{id}/intelligence/{intelID}", s.getIntelligence)
	mux.HandleFunc("PATCH /api/tasks/{id}/intelligence/{intelID}", s.updateIntelligence)
	mux.HandleFunc("POST /api/tasks/{id}/intelligence/{intelID}/credentials/retry", s.retryCredentials)
	mux.HandleFunc("GET /api/tasks/{id}/intelligence/{intelID}/traffic/{trafficID}", s.credentialTrafficDetail)
	mux.HandleFunc("GET /api/assets/{id}/intelligence/{intelID}/traffic/{trafficID}", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("scope", "assets")
		s.credentialTrafficDetail(w, r)
	})
	mux.HandleFunc("GET /api/assets/{id}/intelligence", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("scope", "assets")
		s.listIntelligence(w, r)
	})
	mux.HandleFunc("GET /api/assets/{id}/intelligence/{intelID}", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("scope", "assets")
		s.getIntelligence(w, r)
	})
}

// registerSettingsRoutes registers the routes of settings, IM messages, proxies, the report and chat.
func (s *Server) registerSettingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	// Finding IM messages. A channel is a resource with many instances, each with its
	// own filter rules. So channels get their own group of REST endpoints, not a place
	// in the flat /api/settings key-value store.
	mux.HandleFunc("GET /api/notify/meta", s.notifyMeta)
	mux.HandleFunc("GET /api/notify/channels", s.notifyListChannels)
	mux.HandleFunc("POST /api/notify/channels", s.notifyCreateChannel)
	mux.HandleFunc("PATCH /api/notify/channels/{id}", s.notifyUpdateChannel)
	mux.HandleFunc("DELETE /api/notify/channels/{id}", s.notifyDeleteChannel)
	mux.HandleFunc("POST /api/notify/channels/{id}/test", s.notifyTestChannel)
	mux.HandleFunc("GET /api/notify/deliveries", s.notifyListDeliveries)
	mux.HandleFunc("POST /api/notify/deliveries/{id}/retry", s.notifyRetryDelivery)
	mux.HandleFunc("POST /api/settings/web-search/test", s.testWebSearch)
	// Egress proxy connectivity test: sends a real request to verify that global_proxy works, and echoes the egress IP.
	mux.HandleFunc("POST /api/settings/proxy/test", s.testEgressProxy)
	mux.HandleFunc("GET /api/settings/proxy-pool", s.getProxyPool)
	mux.HandleFunc("POST /api/settings/proxy-pool/import", s.importProxyPool)
	mux.HandleFunc("PUT /api/settings/proxy-pool/{id}", s.updateProxyPool)
	mux.HandleFunc("DELETE /api/settings/proxy-pool/{id}", s.deleteProxyPool)
	mux.HandleFunc("POST /api/settings/proxy-pool/{id}/test", s.testProxyPoolEntry)
	mux.HandleFunc("POST /api/settings/proxy-pool/test-all", s.testAllProxyPool)
	mux.HandleFunc("POST /api/settings/proxy-pool/{id}/activate", s.activateProxyPool)
	mux.HandleFunc("POST /api/tasks/{id}/proxy/test", s.testTaskProxy)
	mux.HandleFunc("GET /api/report", s.getReport)
	mux.HandleFunc("GET /api/chat/mentions", s.searchChatMentions)
	mux.HandleFunc("POST /api/chat", s.chat)
	mux.HandleFunc("POST /api/chat/upload", s.chatUpload) // method-1 file upload: the file goes to uploads/ in the work directory of the session or task
	mux.HandleFunc("GET /api/tasks/{id}/chat/status", s.taskChatStatus)
	mux.HandleFunc("POST /api/tasks/{id}/chat/stop", s.stopChat)
}

// registerManagementRoutes registers the admin routes of conversations, agents and tools (PostgreSQL data source).
func (s *Server) registerManagementRoutes(mux *http.ServeMux) {
	// --- admin backend API (PostgreSQL data source; the new database and admin backend design) ---
	mux.HandleFunc("DELETE /api/tasks/{id}", s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	mux.HandleFunc("GET /api/conversations", s.pgListConversations)
	mux.HandleFunc("POST /api/conversations", s.pgCreateConversation)
	mux.HandleFunc("POST /api/conversations/delete/batch", s.pgDeleteConversationsBatch)
	mux.HandleFunc("PATCH /api/conversations/{id}", s.pgRenameConversation)
	mux.HandleFunc("PATCH /api/conversations/{id}/profile", s.pgUpdateConversation)
	mux.HandleFunc("DELETE /api/conversations/{id}", s.pgDeleteConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages", s.pgConversationMessages)
	mux.HandleFunc("POST /api/conversations/{id}/messages", s.pgSendConversationMessage)
	mux.HandleFunc("POST /api/conversations/{id}/stop", s.pgStopConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages/{seq}", s.pgConversationMsgDetail)

	mux.HandleFunc("GET /api/agents", s.pgListAgents)
	mux.HandleFunc("POST /api/agents", s.pgCreateAgent)
	mux.HandleFunc("GET /api/agents/{key}", s.pgGetAgent)
	mux.HandleFunc("PATCH /api/agents/{key}", s.pgUpdateAgent)
	mux.HandleFunc("DELETE /api/agents/{key}", s.pgDeleteAgent)
	mux.HandleFunc("PUT /api/agents/{key}/config", s.pgSaveAgentConfig)
	mux.HandleFunc("PUT /api/agents/{key}/prompt", s.pgSavePrompt)
	mux.HandleFunc("POST /api/agents/{key}/prompt/reset", s.pgResetPrompt)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup", s.pgSaveWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/reset", s.pgResetWrapup)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup/task-timeout", s.pgSaveTaskTimeoutWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/task-timeout/reset", s.pgResetTaskTimeoutWrapup)
	mux.HandleFunc("GET /api/agents/{key}/triggers", s.pgListTriggers)
	mux.HandleFunc("POST /api/agents/{key}/triggers", s.pgCreateTrigger)
	mux.HandleFunc("PATCH /api/triggers/{id}", s.pgUpdateTrigger)
	mux.HandleFunc("DELETE /api/triggers/{id}", s.pgDeleteTrigger)
	mux.HandleFunc("GET /api/agents/{key}/prompts", s.pgListPromptVersions)
	mux.HandleFunc("GET /api/agents/{key}/variables", s.pgPromptVars)
	mux.HandleFunc("POST /api/agents/{key}/prompt/preview", s.pgPreviewPrompt)
	mux.HandleFunc("GET /api/agents/{key}/visibility", s.pgGetAgentVisibility)
	mux.HandleFunc("PUT /api/agents/{key}/visibility", s.pgSetAgentVisibility)
	// built-in tool catalog (description/parameter defaults editable, bound per agent; key and handler live in code)
	mux.HandleFunc("GET /api/tools", s.pgListTools)
	mux.HandleFunc("PUT /api/tools/{key}", s.pgUpdateTool)
	mux.HandleFunc("POST /api/tools/custom", s.pgCreateCustomTool)
	mux.HandleFunc("POST /api/tools/custom/test", s.pgTestCustomTool)
	mux.HandleFunc("PUT /api/tools/custom/{key}", s.pgUpdateCustomTool)
	mux.HandleFunc("DELETE /api/tools/custom/{key}", s.pgDeleteCustomTool)
	mux.HandleFunc("POST /api/settings/python/detect", s.pgDetectPython)
	mux.HandleFunc("POST /api/tools/{key}/reset", s.pgResetTool)
}

// registerResourceRoutes registers the routes of MCP, the MCP server, sync, skills, visibility and LLM profiles.
func (s *Server) registerResourceRoutes(mux *http.ServeMux) {
	// MCP CRUD
	mux.HandleFunc("GET /api/mcp", s.pgListMCP)
	mux.HandleFunc("POST /api/mcp", s.pgSaveMCP)
	mux.HandleFunc("DELETE /api/mcp/{id}", s.pgDeleteMCP)
	mux.HandleFunc("GET /api/mcp/{id}/tools", s.pgMCPTools)
	// MCP server (the /mcp endpoint Lantern exposes externally): switch, access tokens, call audit
	mux.HandleFunc("GET /api/mcp-server/settings", s.getMCPServerSettings)
	mux.HandleFunc("PUT /api/mcp-server/settings", s.putMCPServerSettings)
	mux.HandleFunc("GET /api/mcp-server/tokens", s.listMCPServerTokens)
	mux.HandleFunc("POST /api/mcp-server/tokens", s.createMCPServerToken)
	mux.HandleFunc("POST /api/mcp-server/tokens/{id}/revoke", s.revokeMCPServerToken)
	mux.HandleFunc("DELETE /api/mcp-server/tokens/{id}", s.deleteMCPServerToken)
	mux.HandleFunc("GET /api/mcp-server/audit", s.listMCPServerAudit)
	mux.HandleFunc("POST /api/mcp/{id}/refresh", s.pgRefreshMCP)
	// asset sync — ScopeSentry data source
	mux.HandleFunc("GET /api/sync/scopesentry/status", s.syncSSStatus)
	mux.HandleFunc("POST /api/sync/scopesentry/datasource", s.syncSSDatasource)
	mux.HandleFunc("GET /api/sync/scopesentry/projects", s.syncSSProjects)
	mux.HandleFunc("GET /api/sync/scopesentry/tasks", s.syncSSTasks)
	mux.HandleFunc("POST /api/sync/scopesentry/sync", s.syncSSRun)
	// Skill CRUD (filesystem)
	mux.HandleFunc("GET /api/skills", s.fsListSkills)
	mux.HandleFunc("POST /api/skills", s.fsCreateSkill)
	mux.HandleFunc("POST /api/skills/upload", s.fsUploadSkill)
	mux.HandleFunc("DELETE /api/skills/{name}", s.fsDeleteSkill)
	mux.HandleFunc("GET /api/skills/missing", s.fsMissingSkills)   // missed skill names (requested but nonexistent)
	mux.HandleFunc("GET /api/skills/{name}/usage", s.fsSkillUsage) // recent invocations of one skill
	mux.HandleFunc("PUT /api/skills/{name}/meta", s.fsUpdateSkillMeta)
	mux.HandleFunc("POST /api/skills/{name}/dirs", s.fsCreateDir)
	mux.HandleFunc("GET /api/skills/{name}/files", s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	mux.HandleFunc("GET /api/skills/{name}/files/{file...}", s.fsReadFile)
	mux.HandleFunc("PUT /api/skills/{name}/files/{file...}", s.fsWriteFile)
	mux.HandleFunc("DELETE /api/skills/{name}/files/{file...}", s.fsDeletePath)
	// MCP resource-side visibility (the more specific skill routes match first)
	mux.HandleFunc("GET /api/visibility/{kind}/{id}", s.pgResourceVisibility)
	mux.HandleFunc("POST /api/visibility/toggle", s.pgToggleVisibility)
	// Skill visibility (by name; more specific, so it comes before the wildcard routes above)
	mux.HandleFunc("GET /api/visibility/skill/{name}", s.pgSkillVisibility)
	mux.HandleFunc("POST /api/visibility/skill/toggle", s.pgToggleSkillVisibility)
	// LLM multi-profile
	mux.HandleFunc("GET /api/llm/profiles", s.pgListProfiles)
	mux.HandleFunc("POST /api/llm/profiles", s.pgSaveProfile)
	mux.HandleFunc("DELETE /api/llm/profiles/{id}", s.pgDeleteProfile)
	mux.HandleFunc("POST /api/llm/profiles/active", s.pgActivateProfile)
	mux.HandleFunc("GET /api/llm/retry-policy", s.pgGetLLMRetryPolicy)
	mux.HandleFunc("POST /api/llm/retry-policy", s.pgSaveLLMRetryPolicy)
	mux.HandleFunc("GET /api/llm/pool", s.pgLLMPoolStatus)
	mux.HandleFunc("POST /api/llm/pool/reset", s.pgLLMPoolReset)
	mux.HandleFunc("POST /api/llm/models", s.pgListModels)
}

// registerInterceptRoutes registers the routes of intercept rules, asset intercept rules and pending intercepts.
func (s *Server) registerInterceptRoutes(mux *http.ServeMux) {
	// intercept rules
	mux.HandleFunc("GET /api/intercept/rules", s.interceptListRules)
	mux.HandleFunc("POST /api/intercept/rules", s.interceptCreateRule)
	mux.HandleFunc("PUT /api/intercept/rules/{id}", s.interceptUpdateRule)
	mux.HandleFunc("DELETE /api/intercept/rules/{id}", s.interceptDeleteRule)
	mux.HandleFunc("POST /api/intercept/rules/{id}/toggle", s.interceptToggleRule)

	// asset intercept rules (global blacklist: domain/IP/URL/CIDR)
	mux.HandleFunc("GET /api/asset-intercept/rules", s.assetInterceptListRules)
	mux.HandleFunc("POST /api/asset-intercept/rules", s.assetInterceptCreateRule)
	mux.HandleFunc("PUT /api/asset-intercept/rules/{id}", s.assetInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/asset-intercept/rules/{id}", s.assetInterceptDeleteRule)
	mux.HandleFunc("POST /api/asset-intercept/rules/{id}/toggle", s.assetInterceptToggleRule)

	mux.HandleFunc("GET /api/intercept/pending", s.interceptListPending)
	mux.HandleFunc("GET /api/intercept/pending/summary", s.interceptPendingSummary)
	mux.HandleFunc("GET /api/intercept/pending/{id}", s.interceptGetOne)
	mux.HandleFunc("POST /api/intercept/pending/{id}/decide", s.interceptDecide)
	mux.HandleFunc("GET /api/intercept/history", s.interceptHistory)
	mux.HandleFunc("GET /api/intercept/history/{id}", s.interceptDetail)
	mux.HandleFunc("GET /api/intercept/history/{id}/execution", s.interceptExecution)
	mux.HandleFunc("GET /api/intercept/task/{taskID}", s.interceptListTaskItems)
	mux.HandleFunc("GET /api/intercept/tool-config", s.interceptGetToolConfig)
	mux.HandleFunc("PUT /api/intercept/tool-config", s.interceptSetToolConfig)
	mux.HandleFunc("GET /api/intercept/judge", s.interceptGetJudgeConfig)
	mux.HandleFunc("PUT /api/intercept/judge", s.interceptSetJudgeConfig)
	mux.HandleFunc("GET /api/intercept/judge/usage", s.interceptJudgeUsage) // cumulative token usage of the fallback approval
}

// --- handlers ---

// health requires the optional Basic Auth gate but no admin JWT, and exposes no application fingerprints.
func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"ok": true})
}

// version is behind the normal JWT middleware and the optional Basic Auth gate.
func (s *Server) version(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"version": s.buildVersion()})
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	// Only findings: facts are a different KindFact and stay out of the report.
	findings, err := t.Store.ListByKind(db.KindFinding, 1000)
	if err != nil {
		// The report shows no findings when the read fails.
		log.Printf("[report] task %s list findings: %v", strconv.Quote(t.ID), err)
	}
	counts, err := s.m.Assets().CountsByType()
	if err != nil {
		// The report shows no asset counts when the read fails.
		log.Printf("[report] asset counts: %v", err)
	}
	if counts == nil {
		counts = map[string]int{}
	}
	md := report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings,
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	if _, err := io.WriteString(w, md); err != nil {
		log.Printf("[report] write the report: %v", err)
	}
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc is a no-op stub (GC not yet implemented in the new asset store).
func (s *Server) gc(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"removed": 0})
}

// --- utils ---

// cors answers with a wildcard origin and never allows credentials. So a page
// of a different origin cannot read API responses with the cookies of the operator.
// For its development setup, upstream v0.3.32 sent back each loopback origin with
// Access-Control-Allow-Credentials. With that, each page from a different local
// port can drive the admin API, so this code does not keep it.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[http] write the JSON response: %v", err)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}

type serverTrafficUpstreamObserver struct {
	server *Server
}

func (o serverTrafficUpstreamObserver) OnUpstreamFailure(err error) {
	if o.server != nil {
		o.server.handleProxyTrafficFailure(err)
	}
}
