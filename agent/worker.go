package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/toolguard"
)

// WebSearchOpts configures the optional web search backend for agent runs.
type WebSearchOpts struct {
	Enabled        bool
	Backend        string
	BraveKey       string
	TavilyKey      string
	Proxy          string
	DeepSeekAPIKey string
}

// Worker executes one claimed intent and writes discovered facts, assets, and findings back.
type Worker struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	workDir           string
	proxyAddr         string
	proxyAddrFn       StringResolver
	proxyCACert       string
	webSearch         WebSearchOpts
	tx                *transcript.Store
	window            int
	windowFn          IntResolver
	maxTurns          int
	runTimeout        time.Duration
	extraTools        []actool.CoreTool
	injectConstraints BoolResolver
	nonStreamingFn    BoolResolver
	noaEnabledFn      BoolResolver
	maxTokensFn       IntResolver
}

// WorkerSessionID returns the transcript key for one intent chat.
func WorkerSessionID(explorationID, intentID int64) string {
	out := fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
	assert.That(out != "", "worker session ID must not be empty")
	return out
}

const workerChatMarkerPrefix = "<!-- LANTERN_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	marker := workerChatMarkerPrefix + requestID + " -->"
	assert.That(strings.HasPrefix(marker, workerChatMarkerPrefix), "worker chat marker prefix mismatch")
	return marker
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	assert.That(marker != "", "worker chat marker must not be empty")
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming configures the non-streaming toggle.
func (w *Worker) SetNonStreaming(r BoolResolver) {
	assert.That(w != nil, "worker must not be nil")
	w.nonStreamingFn = r
	assert.That(w.nonStreamingFn == r, "non-streaming resolver mismatch")
}

func (w *Worker) nonStreaming() bool {
	assert.That(w != nil, "worker must not be nil")
	return w.nonStreamingFn != nil && w.nonStreamingFn.Enabled()
}

// SetNoaEnabled configures the noa context compact toggle.
func (w *Worker) SetNoaEnabled(r BoolResolver) {
	assert.That(w != nil, "worker must not be nil")
	w.noaEnabledFn = r
	assert.That(w.noaEnabledFn == r, "noa resolver mismatch")
}

// SetMaxTokens configures the per-reply output token cap resolver.
func (w *Worker) SetMaxTokens(r IntResolver) {
	assert.That(w != nil, "worker must not be nil")
	w.maxTokensFn = r
	assert.That(w.maxTokensFn == r, "max tokens resolver mismatch")
}

func (w *Worker) maxTokens() int {
	assert.That(w != nil, "worker must not be nil")
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn.Value()
}

// SetConstraintInject configures whether task constraints enter the worker prompt.
func (w *Worker) SetConstraintInject(r BoolResolver) {
	assert.That(w != nil, "worker must not be nil")
	w.injectConstraints = r
	assert.That(w.injectConstraints == r, "constraint resolver mismatch")
}

func (w *Worker) wantConstraints() bool {
	assert.That(w != nil, "worker must not be nil")
	return w.injectConstraints == nil || w.injectConstraints.Enabled()
}

// SetRunTimeout sets the per-intent wall-clock budget before wrap-up runs.
func (w *Worker) SetRunTimeout(run time.Duration) {
	assert.That(w != nil, "worker must not be nil")
	w.runTimeout = run
	assert.That(w.runTimeout == run, "run timeout mismatch")
}

const settleWrapUpPrompt = "You are about to be terminated because your budget is exhausted. Do not run any more commands/probes. In order: (1) write back, item by item, everything you identified above but have not written back yet — insert_assets for new assets, record_fact for exploration conclusions/facts, report_finding for confirmed vulnerabilities; (2) **finally, in a single separate plain-text sentence**, summarize what you did and which key conclusions you reached (this sentence is shown as the result of this run, so be sure to output it)."

// NewWorker constructs a Worker backed by prov and workDir.
func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	w := &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
	assert.That(w.window == window, "worker window mismatch")
	return w
}

func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := guardedDefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	assert.That(len(out) <= len(all), "filtered tools cannot exceed default tools")
	return out
}

// SetCompactionWindowResolver sets a dynamic context-window resolver.
func (w *Worker) SetCompactionWindowResolver(r IntResolver) {
	assert.That(w != nil, "worker must not be nil")
	w.windowFn = r
	assert.That(w.windowFn == r, "window resolver mismatch")
}

func (w *Worker) compactionWindow() int {
	assert.That(w != nil, "worker must not be nil")
	if w.windowFn != nil {
		return w.windowFn.Value()
	}
	return w.window
}

// SetProxy sets the traffic proxy address and CA certificate path.
func (w *Worker) SetProxy(addr, caCert string) {
	assert.That(w != nil, "worker must not be nil")
	w.proxyAddr, w.proxyCACert = addr, caCert
	assert.That(w.proxyAddr == addr && w.proxyCACert == caCert, "worker proxy config mismatch")
}

// SetProxyProvider sets a dynamic resolver for the proxy address.
func (w *Worker) SetProxyProvider(r StringResolver) {
	assert.That(w != nil, "worker must not be nil")
	w.proxyAddrFn = r
	assert.That(w.proxyAddrFn == r, "worker proxy resolver mismatch")
}

// SetWebSearch sets web search backend options.
func (w *Worker) SetWebSearch(o WebSearchOpts) {
	assert.That(w != nil, "worker must not be nil")
	w.webSearch = o
	assert.That(w.webSearch == o, "worker web search config mismatch")
}

func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr,
		"NODE_USE_ENV_PROXY=1",
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	assert.That(len(env) >= 7, "proxy env must contain core proxy variables")
	return env
}

const workerDefaultTmpl = `You are the "executor" (work agent) of an authorized penetration-testing system on a cybersecurity platform. You have been assigned [one intent] (a one-sentence exploration direction), and your only job is: **complete this one intent, write what you find back into the knowledge graph, then stop and return.**

**Boundaries (red lines)**:
1. **Do only the one intent you were assigned.** **If, while exploring this intent, you glimpse a lead outside this intent that is worth digging into** (a path leaked by an error message, a point that may tie in with other assets, a suspected entry to another exploit chain), **mention it in one sentence in the fact's summary to hand it to the Planner**.
2. An initial setback (a payload gets filtered / a 404 / an injection with no echo) does not mean the intent has been explored thoroughly — go through every bypass technique for this intent before you output a conclusion;
3. Operate only within the authorized scope. If [Operation constraints] are attached at the top of the system prompt, they are the highest-priority red line: self-check before executing every command/probe, and if it would violate them, do not do it (even if it falls within the intent you were assigned).

**Write back as you discover** (only what is written into the graph counts; what stays in your head or in prose does not; write each result the moment you get it — do not save things up until the end only to lose them when the turn budget runs out). There are three kinds of write-back; do not mix up the graphs:
- **New assets/resources → insert_assets (asset graph)**: subdomains / services / endpoints / fingerprints / credentials and every other asset [itself]. **Only assets are recorded here; exploration conclusions/judgments are not written here — use record_fact.**
- **Exploration conclusions/facts → record_fact (exploration graph; pass intent_id)**: use it for all of them. **Consolidate multiple observations into [one] fact** (summary: a one-sentence summary + detail: an elaboration of that summary, grounded in what was actually executed); do not write one fact per attribute — an intent usually yields just one, and fragmenting makes the graph grow without bound — **by default write exactly one, and merge everything that can go into detail into it**; split into separate entries with the facts array only when there really are conclusions that are [completely independent of each other and cannot be merged], which is a rare exception, not the norm. **Write only the increment**: record only what you [newly obtained] this time; do not re-record existing facts in different words (if it merely confirms what already exists and adds nothing new, there is no need to record it). **Write only what you actually saw**: give evidence (one line: the command + the one or two output lines that prove it best; keep it concise, the details go in detail) and set confidence (observed = seen directly / inferred = deduced from the symptoms).
- **Confirmed vulnerabilities → report_finding (exploration graph; includes the PoC; pass intent_id)**: **use it only when you actually triggered the vulnerability in this run and obtained reproducible evidence (request/response or command output)**. It is strictly forbidden to treat "the version/fingerprint matches a CVE", "the parameter looks injectable" or "an inference from an external vulnerability database/changelog/code diff" as confirmed, and do not substitute looking up a CVE database or comparing patch versions for actually triggering it. If you cannot trigger it but it is suspicious → use record_fact to record one inferred fact (the suspicious point + why it was not triggered) and hand it to the Planner; do not force it into a finding.


When you have completed this intent, summarize in one sentence what you did and which facts you wrote back.`

func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	out := "\n\n**Traffic tools**:\n- traffic_search / traffic_get / traffic_blob: review responses and find resources that have already been visited; **check the traffic first, do not curl the same URL again**. traffic_search **requires a host** and by default returns only 3 ultra-light index entries (id/method/url/status/resp_len, no response content); raise limit explicitly when you need more; body_contains does a full-text search over request/response bodies (at least 3 characters; supports substrings and non-ASCII text such as Chinese, e.g. to find passwords/keys/error messages/internal addresses); to see the original of an entry use traffic_get(id), where an oversized body is shown as @blob sha256:<hash> — fetch its full text in segments with traffic_blob(hash)."
	assert.That(out != "", "worker traffic block must not be empty when recording")
	return out
}

func artifactSpec(dir string) string {
	assert.That(dir != "", "artifact directory must not be empty")
	out := "\n\n**Intermediate artifact output rules**: scripts, payloads, captured response bodies, temporary data and every other intermediate artifact **must all be written to this task's working directory " + dir + "** (relative paths land here; you may also use this absolute path) — **do not write to /tmp and do not use any other absolute path**."
	assert.That(strings.Contains(out, dir), "artifact spec must include directory")
	return out
}

func workerArtifactSpec(runDir string) string {
	assert.That(runDir != "", "worker run directory must not be empty")
	out := "\n\n**Intermediate artifact output rules**: scripts, payloads, captured response bodies, temporary data and every other intermediate artifact **must all be written to this intent's dedicated working directory " + runDir + "** (it has already been created automatically; just write here with relative paths, there is no need to create a directory by hand) — **do not write to /tmp and do not use any other absolute path**."
	assert.That(strings.Contains(out, runDir), "worker artifact spec must include run directory")
	return out
}

func ensureRunDir(base string, taskID, intentID int64) string {
	assert.That(base != "", "base workspace dir must not be empty")
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		log.Printf("[agent] create run dir %s: %v", dir, err)
	}
	assert.That(dir != "", "run dir path must not be empty")
	return dir
}

func cmdOutDir(dir string) string {
	assert.That(dir != "", "command output base dir must not be empty")
	out := filepath.Join(dir, "cmd-output")
	assert.That(strings.HasSuffix(out, "cmd-output"), "command output dir suffix mismatch")
	return out
}

func workerSystem(ctx context.Context, proxyAddr, caCert, dataDir string) string {
	assert.That(ctx != nil, "context must not be nil")
	body := renderSystem(ctx, "worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	out := body + workerTrafficBlock(caCert != "")
	assert.That(out != "", "worker system prompt must not be empty")
	return out
}

func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	assert.That(intent != nil, "intent node must remain non-nil")
	return p.AssetIDs
}

func renderIntentTask(intent *db.Node) string {
	assert.That(intent != nil, "intent node must not be nil")
	out := fmt.Sprintf("\n\n[Your assigned intent (the only task of this run: do just this one, produce only facts, stop when done)]:\n%s\nIntent id: %d (pass it when writing back with record_fact / report_finding)", string(intent.Payload), intent.ID)
	assert.That(out != "", "rendered intent task must not be empty")
	return out
}

// renderWorkerGraphOverview renders the task overview for the worker of intent.
// With LANTERN_WORKER_SCOPED_OVERVIEW, it keeps only the parts related to intent.
func renderWorkerGraphOverview(data map[string]any, intent *db.Node) string {
	delete(data, "coverage")
	scope := ""
	if isWorkerScopedOverviewEnabled() && intent != nil {
		pruneWorkerOverview(data, intent.ID, intentAssetIDs(intent))
		scope = describeScope(intent.ID) + "\n"
	}
	b, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	assert.That(len(b) > 0, "marshaled worker overview must not be empty")
	return "\n\n[Global exploration situation (read-only; helps you see your own intent within the big picture)]:\n" +
		"Below is the current exploration overview of the whole task. It serves two purposes: first, to know what others have already found so that you do not repeat it; second, so that while exploring your own intent you can relate it to the global picture.\n" +
		scope + "**Thinking divergently is good**: while exploring this intent, feel free to think deeply and make plenty of associations. The only line is — do not actually go and execute other intents (that is the business of other workers, scheduled by the Planner). Whenever an association leads you to a valuable lead (a linkage across assets, a suspected entry to another exploit chain, something suspicious at the global level), **be sure to write it into a fact and hand it to the Planner** — this is an important output of yours, not something optional. Better to report one item too many and let the Planner judge than to swallow it yourself.\n" +
		string(b)
}

func isWorkerScopedOverviewEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("LANTERN_WORKER_SCOPED_OVERVIEW")))
	return v == "1" || v == "true" || v == "yes"
}

// effectiveWorkerMaxTurns returns the turn limit of a worker. A limit that the
// worker agent sets comes first. Else the max_turns_per_intent of
// LANTERN_RUN_BUDGET applies when the file sets it. Its default 0 keeps the
// configured value, so a budget file that sets only other limits does not
// limit the turns of a worker.
func effectiveWorkerMaxTurns(configured int) int {
	if configured > 0 || strings.TrimSpace(os.Getenv(envRunBudgetPath)) == "" {
		return configured
	}
	b, err := LoadRunBudgetFromEnv()
	if err != nil || b.MaxTurnsPerIntent <= 0 {
		return configured
	}
	assert.That(b.MaxTurnsPerIntent > 0, "budget max turns must be positive")
	return b.MaxTurnsPerIntent
}

// workerToolOutputChars is the tool_output_chars limit of LANTERN_RUN_BUDGET.
// A longer tool output goes to a file in the run folder, and the worker gets
// the start of it and the file path. With no budget file it returns 0, and the
// agent library uses its own limit of 30000 characters.
func workerToolOutputChars() int {
	if strings.TrimSpace(os.Getenv(envRunBudgetPath)) == "" {
		return 0
	}
	b, err := LoadRunBudgetFromEnv()
	if err != nil {
		return 0
	}
	assert.That(b.ToolOutputChars >= 0, "the tool output limit is not negative")
	return b.ToolOutputChars
}

type intentTaggedEmitter struct {
	intentID int64
	worker   string
	inner    ActivityEmitter
}

func (e intentTaggedEmitter) Emit(r db.Activity) {
	if e.inner == nil {
		return
	}
	id := e.intentID
	r.NodeID, r.Worker = &id, e.worker
	assert.That(r.NodeID != nil && *r.NodeID == e.intentID, "tagged activity node ID mismatch")
	e.inner.Emit(r)
}

// Execute runs one claimed intent and returns its terminal reason and write counts.
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit ActivityEmitter, enr EnrichTrigger, notifyFinding FindingNotifier) (harness.TerminalReason, WriteCounts, error) {
	assert.That(w != nil, "worker must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(intent != nil, "intent node must not be nil")
	reason, writes, err := w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
	assert.That(writes.Total() >= 0, "worker write count must be non-negative")
	return reason, writes, err
}

// ExecuteWithMessage continues an intent chat with an operator message.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit ActivityEmitter, enr EnrichTrigger, notifyFinding FindingNotifier, requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	assert.That(w != nil, "worker must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(intent != nil, "intent node must not be nil")
	reason, writes, err := w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
	assert.That(writes.Total() >= 0, "worker chat write count must be non-negative")
	return reason, writes, err
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit ActivityEmitter, enr EnrichTrigger, notifyFinding FindingNotifier, requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	assert.That(w != nil, "worker must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(intent != nil, "intent node must not be nil")
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx := w.newWorkerToolSet(name, taskID, as, ts, intent, coverageEnabled, enr, notifyFinding)
	taskRoot := ensureRunDir(w.workDir, taskID, 0)
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	tmpDir := ensureTmpDir(taskRoot)
	base := w.buildWorkerBaseTools(tsx, taskRoot, intent.ID)
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID, WorkDir: runDir, TmpDir: tmpDir})
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup.Cleanup()

	opts := w.buildWorkerOptions(ctx, taskID, as, ts, intent, coverageEnabled, runDir, tmpDir, tools, def, hooks)
	noaSession := WorkerSessionID(explorationID(ts), intent.ID)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession)
	ctx = attachSideCapture(ctx, &opts)
	s := newAgentSession(opts)
	defer func() {
		if closeErr := s.Close(); closeErr != nil {
			log.Printf("[worker] close session %s: %v", noaSession, closeErr)
		}
	}()

	alreadyRecorded := w.resumeWorkerSession(s, opts.SessionID, requestID, def.UnlockSkill)
	input := buildWorkerInput(ctx, tsx, intent, s.Messages(), alreadyRecorded, requestID, message)
	var emitWrap ActivityEmitter
	if emit != nil {
		emitWrap = intentTaggedEmitter{intentID: intent.ID, worker: name, inner: emit}
	}
	_, reason, err := captureRunSession(ctx, s, input, emitWrap)
	assert.That(tsx.Writes().Total() >= 0, "worker write count must be non-negative")
	return reason, tsx.Writes(), err
}

func (w *Worker) newWorkerToolSet(name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, coverageEnabled bool, enr EnrichTrigger, notifyFinding FindingNotifier) *ToolSet {
	assert.That(w != nil, "worker must not be nil")
	assert.That(intent != nil, "intent node must not be nil")
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)
	tsx.SetEnrich(enr)
	tsx.SetNotifyFinding(notifyFinding)
	assert.That(tsx.ownerNode == intent.ID, "worker tool set owner node mismatch")
	assert.That(tsx.taskID == taskID, "worker tool set task ID mismatch")
	return tsx
}

func (w *Worker) buildWorkerBaseTools(tsx *ToolSet, taskRoot string, intentID int64) []actool.CoreTool {
	assert.That(w != nil, "worker must not be nil")
	assert.That(tsx != nil, "tool set must not be nil")
	base := append(tsx.WorkerTools(), w.extraTools...)
	base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	wrapped := wrapLocalFileTools(base, taskRoot, "i"+strconv.FormatInt(intentID, 10))
	assert.That(len(wrapped) == len(base), "wrapped worker tool count mismatch")
	return wrapped
}

func (w *Worker) buildWorkerOptions(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, coverageEnabled bool, runDir, tmpDir string, tools []actool.CoreTool, def DeferredInfo, hooks harness.HookRunner) agentcore.Options {
	assert.That(w != nil, "worker must not be nil")
	assert.That(ctx != nil && intent != nil, "context and intent required")
	proxyAddr := w.resolveProxyAddr()
	sysBody := workerSystem(ctx, proxyAddr, w.proxyCACert, w.workDir)
	if w.wantConstraints() {
		sysBody += constraintBlock(ts)
	}
	intentTail := buildWorkerIntentTail(taskID, as, intent, coverageEnabled, runDir)
	system, boundary := deferredSystemWithTail(sysBody, intentTail, def)
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	settle := wrapupSettlement(ctx, "worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask(ctx, "worker", []string{"Bash"}, clamped)
	}
	opts := agentcore.Options{
		Provider:           w.prov,
		SystemPrompt:       system,
		DynamicBoundary:    boundary,
		Tools:              append(tools, deepSeekTools(w.webSearch)...),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		PermissionMode:     permission.ModeBypass,
		EnableWebFetch:     true,
		WebFetchProxy:      proxyAddr,
		WebFetchCACert:     w.proxyCACert,
		EnableWebSearch:    w.webSearch.Enabled && w.webSearch.Backend != "deepseek",
		WebSearchBackend:   w.webSearch.Backend,
		BraveSearchAPIKey:  w.webSearch.BraveKey,
		TavilySearchAPIKey: w.webSearch.TavilyKey,
		WebSearchProxy:     w.webSearch.Proxy,
		BashEnv:            append(proxyEnv(proxyAddr, w.proxyCACert), toolguard.TempEnvForDir(tmpDir)...),
		WorkingDir:         runDir,
		MaxTurns:           effectiveWorkerMaxTurns(w.maxTurns),
		MaxDuration:        maxDur,
		Settlement:         settle,
		ToolOutputDir:      cmdOutDir(runDir),
		MaxToolOutputChars: workerToolOutputChars(),
		Compaction:         compactionConfig(w.compactionWindow()),
		Todos:              actool.NewTodoStore(),
		NonStreaming:       w.nonStreaming(),
		MaxTokens:          w.maxTokens(),
	}
	if hooks != nil {
		opts.Hooks = hooks
	}
	if w.tx != nil {
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(explorationID(ts), intent.ID)
	}
	assert.That(len(opts.SystemPrompt) > 0, "worker system prompt must not be empty")
	assert.That(opts.WorkingDir == runDir, "worker working dir mismatch")
	return opts
}

func (w *Worker) resolveProxyAddr() string {
	assert.That(w != nil, "worker must not be nil")
	if w.proxyAddrFn != nil {
		return w.proxyAddrFn.Value()
	}
	return w.proxyAddr
}

func buildWorkerIntentTail(taskID int64, as *db.AssetStore, intent *db.Node, coverageEnabled bool, runDir string) string {
	assert.That(intent != nil, "intent node must not be nil")
	assert.That(runDir != "", "worker run dir must not be empty")
	intentTail := workerArtifactSpec(runDir) + renderIntentTask(intent)
	intentTail += workerTargetAssetsSection(taskID, as, intent, coverageEnabled)
	intentTail += "\n\nStart executing the intent above: do only it, produce only facts, assets and findings, and stop when done."
	assert.That(intentTail != "", "worker intent tail must not be empty")
	return intentTail
}

func workerTargetAssetsSection(taskID int64, as *db.AssetStore, intent *db.Node, coverageEnabled bool) string {
	if as == nil {
		return ""
	}
	ids := intentAssetIDs(intent)
	if len(ids) == 0 {
		return ""
	}
	assets, err := as.GetByIDsInScope(taskID, ids)
	if err != nil || len(assets) == 0 {
		return ""
	}
	if coverageEnabled {
		for _, a := range assets {
			if scopeErr := as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP); scopeErr != nil {
				log.Printf("[worker] add auto scope for task=%d: %v", taskID, scopeErr)
			}
		}
	}
	b, mErr := json.Marshal(assets)
	if mErr != nil {
		return ""
	}
	assert.That(len(b) > 0, "marshaled target assets must not be empty")
	return "\n\nTarget assets referenced by this intent's asset_ids:\n" + string(b)
}

func (w *Worker) resumeWorkerSession(s *agentcore.Session, sessionID, requestID string, unlocker SkillUnlocker) bool {
	assert.That(w != nil, "worker must not be nil")
	assert.That(s != nil, "agent session must not be nil")
	if w.tx == nil {
		return false
	}
	if err := s.Resume(sessionID); err != nil {
		log.Printf("[worker] resume session %s: %v", sessionID, err)
	}
	msgs := s.Messages()
	alreadyRecorded := requestID != "" && hasWorkerChatMessage(msgs, requestID)
	if len(msgs) > 0 {
		seedUnlockFromHistory(msgs, unlocker)
	}
	return alreadyRecorded
}

func buildWorkerInput(ctx context.Context, tsx *ToolSet, intent *db.Node, msgs []llm.Message, alreadyRecorded bool, requestID, message string) string {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tsx != nil, "tool set must not be nil")
	var input string
	if len(msgs) > 0 {
		if message == "" {
			input = "Continue executing."
		}
	} else {
		input = renderWorkerGraphOverview(tsx.graphOverviewDataWithOptions(ctx, false), intent)
		if strings.TrimSpace(input) == "" {
			input = "Start executing the intent assigned to you in the system prompt: do only it, produce only facts, assets and findings, and stop when done."
		}
	}
	if message != "" {
		input = appendWorkerChatMessage(input, len(msgs) > 0, alreadyRecorded, requestID, message)
	}
	assert.That(input != "", "worker input must not be empty")
	return input
}

func appendWorkerChatMessage(base string, hasHistory, alreadyRecorded bool, requestID, message string) string {
	assert.That(message != "", "chat message must not be empty")
	var out string
	switch {
	case alreadyRecorded:
		out = "Continue executing the new intent entered in the previous human chat message. Do not repeat actions that have already been completed."
	case hasHistory:
		out = workerChatMarker(requestID) + "\n[New intent entered via human chat]\n" + message +
			"\n\nAct on this human input immediately; once it is done, decide from the context whether the original task needs to continue."
	default:
		out = base + "\n\n" + workerChatMarker(requestID) + "\n[New intent entered via human chat]\n" + message +
			"\n\nPrioritize executing this human input."
	}
	assert.That(out != "", "worker chat prompt must not be empty")
	return out
}
