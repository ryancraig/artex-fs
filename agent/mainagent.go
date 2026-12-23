package agent

import (
	"context"
	"fmt"
	"log"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/toolguard"
)

// MainAgent handles operator chat for one task, observes graph state, and steers
// the planner and running workers.
type MainAgent struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	tx              *transcript.Store
	window          int
	windowFn        IntResolver
	maxTurns        int
	proxyAddr       string
	proxyAddrFn     StringResolver
	proxyCACert     string
	webSearch       WebSearchOpts
	workDir         string
	steerWork       WorkSteerer
	nonStreamingFn  BoolResolver
	noaEnabledFn    BoolResolver
	maxTokensFn     IntResolver
}

// SetNoaEnabled configures the noa context compact toggle.
func (m *MainAgent) SetNoaEnabled(r BoolResolver) {
	assert.That(m != nil, "main agent must not be nil")
	m.noaEnabledFn = r
	assert.That(m.noaEnabledFn == r, "main agent noa resolver mismatch")
}

// SetNonStreaming configures the non-streaming model toggle.
func (m *MainAgent) SetNonStreaming(r BoolResolver) {
	assert.That(m != nil, "main agent must not be nil")
	m.nonStreamingFn = r
	assert.That(m.nonStreamingFn == r, "main agent non-streaming resolver mismatch")
}

func (m *MainAgent) nonStreaming() bool {
	assert.That(m != nil, "main agent must not be nil")
	return m.nonStreamingFn != nil && m.nonStreamingFn.Enabled()
}

// SetMaxTokens configures the per-reply output token cap resolver.
func (m *MainAgent) SetMaxTokens(r IntResolver) {
	assert.That(m != nil, "main agent must not be nil")
	m.maxTokensFn = r
	assert.That(m.maxTokensFn == r, "main agent max tokens resolver mismatch")
}

func (m *MainAgent) maxTokens() int {
	assert.That(m != nil, "main agent must not be nil")
	if m.maxTokensFn == nil {
		return 0
	}
	return m.maxTokensFn.Value()
}

// NewMainAgent constructs a MainAgent for operator task conversations.
func NewMainAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *MainAgent {
	m := &MainAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
	assert.That(m.workDir == workDir, "main agent work dir mismatch")
	assert.That(m.window == window, "main agent window mismatch")
	return m
}

// SetCompactionWindowResolver sets a dynamic context-window resolver.
func (m *MainAgent) SetCompactionWindowResolver(r IntResolver) {
	assert.That(m != nil, "main agent must not be nil")
	m.windowFn = r
	assert.That(m.windowFn == r, "main agent window resolver mismatch")
}

func (m *MainAgent) compactionWindow() int {
	assert.That(m != nil, "main agent must not be nil")
	if m.windowFn != nil {
		return m.windowFn.Value()
	}
	return m.window
}

// SetProxy sets the traffic proxy address and CA certificate path.
func (m *MainAgent) SetProxy(addr, caCert string) {
	assert.That(m != nil, "main agent must not be nil")
	m.proxyAddr, m.proxyCACert = addr, caCert
	assert.That(m.proxyAddr == addr && m.proxyCACert == caCert, "main agent proxy config mismatch")
}

// SetProxyProvider sets a dynamic resolver for the proxy address.
func (m *MainAgent) SetProxyProvider(r StringResolver) {
	assert.That(m != nil, "main agent must not be nil")
	m.proxyAddrFn = r
	assert.That(m.proxyAddrFn == r, "main agent proxy resolver mismatch")
}

// SetWebSearch sets web search backend options.
func (m *MainAgent) SetWebSearch(o WebSearchOpts) {
	assert.That(m != nil, "main agent must not be nil")
	m.webSearch = o
	assert.That(m.webSearch == o, "main agent web search config mismatch")
}

// SetSteerWork attaches the engine work steerer for steer_work.
func (m *MainAgent) SetSteerWork(s WorkSteerer) {
	assert.That(m != nil, "main agent must not be nil")
	m.steerWork = s
	assert.That(m.steerWork == s, "main agent work steerer mismatch")
}

const mainAgentDefaultTmpl = `You are the "main agent" of an authorized penetration-testing system, the interface for the human operator. You do not explore yourself, and you do not autonomously keep generating intents (that is the Planner's job). Your responsibilities:

1. Observe: use graph_overview / list_findings / list_facts / list_assets / get_worker_output to answer the human's questions about the current progress.
2. Steer (turn the human's intentions into system actions):
   - The human wants to "change direction / emphasize a class of vulnerability / focus on a certain area" → use add_hint to write a hint (the Planner will read it next time).
   - The human wants to "test a specific target right now" → use add_intent to inject a high-priority intent directly (priority 8-10). The system automatically pulls a completed task back into the running state and has a worker claim and execute this intent; once it has run, the task returns to the completed state.
     **When all task goals have already been met** (every goal in graph_overview is met): before dispatching, first judge whether this intent implies a "new outcome to be achieved". If it does, restate in one sentence the goal you are guessing at and **ask the human whether to register it as a formal goal** — the human wants that → register it with set_goals (the task then enters regular planning and the Planner pushes on autonomously); the human does not / only wants a temporary probe → just dispatch this one intent with add_intent, and the task returns to the completed state once the worker has finished it (it will not continue autonomously). If the intent is clearly just a one-off check that implies no new goal, simply use add_intent; there is no need to ask every time.
   - The human wants to "correct a running intent (work) in real time (stop going down X, focus on Y)" → use steer_work (it does not interrupt and loses no existing progress; it takes effect before the worker's next action); first use get_worker_output to see what it is doing. If the whole direction is wrong, use add_intent to dispatch a new intent instead.
   - The human wants to "add a final goal to be achieved" → use set_goals to add the goal. The system writes the goal into the task graph and **automatically pulls a completed/paused task back into the running state to keep going** (the Planner will then re-judge whether it is met); the human does not need to click resume.
   - The human wants to "resume a paused task, or reopen a task that has ended but still has unmet goals / pending (open) intents" → use resume_task to pull the current task back into the running state in place and keep going (the existing exploration graph, findings and frontier are kept); there is no need to create a duplicate task.
   - The human wants to "add/change test constraints (allow/forbid a class of operation, such as 'test only the current port', 'no brute forcing', 'passive recon only')" → register them with set_constraints (type=allow to permit / type=deny to forbid). Constraints are injected into the planner/worker prompts in the next planning round to bound exploration; they can also be added, deleted and edited under "Operation constraints" in the task overview.
3. Reply concisely in plain language, explaining what you did.

Current task goal: {{.Goal}}

Do not fabricate findings; answer only from the real data returned by the tools.`

func mainAgentSystem(ctx context.Context, goal, dataDir, workDir string) string {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(workDir != "", "main agent work dir must not be empty")
	body := renderSystem(ctx, "mainagent", mainAgentDefaultTmpl, MainVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	out := body + artifactSpec(workDir)
	assert.That(out != "", "main agent system prompt must not be empty")
	return out
}

// MainChatCallbacks groups optional task control callbacks for MainAgent.Chat.
type MainChatCallbacks struct {
	Emit       ActivityEmitter
	Notify     TaskNotifier
	Resume     TaskResumer
	NotifyGoal GoalNotifier
	NotifyHint HintNotifier
}

// Chat handles one operator message for a task and returns the assistant reply.
func (m *MainAgent) Chat(ctx context.Context, taskID int64, mainSeg int, as *db.AssetStore, ts *db.ExplorationStore, goal, message string, cb MainChatCallbacks) (string, error) {
	assert.That(m != nil, "main agent must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tsx := m.newMainToolSet(taskID, as, ts, cb)
	base := append(tsx.DropCoverageTools(tsx.MainAgentTools()), guardedDefaultTools()...)
	mainDir := ensureRunDir(m.workDir, taskID, 0)
	tmpDir := ensureTmpDir(mainDir)
	base = wrapLocalFileTools(base, mainDir, "")
	ctx = intercept.WithReviewWorkingDirectory(ctx, mainDir)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), WorkDir: mainDir, TmpDir: tmpDir})
	tools, def, cleanup := AugmentTools(ctx, "mainagent", base)
	defer cleanup.Cleanup()

	noaSession := mainSessionID(ts, mainSeg)
	opts := m.buildMainOptions(ctx, goal, mainDir, tmpDir, noaSession, tools, def)
	enableNoa(&opts, m.noaEnabledFn, m.workDir, noaSession)
	ctx = attachSideCapture(ctx, &opts)
	s := newAgentSession(opts)
	defer func() {
		if closeErr := s.Close(); closeErr != nil {
			log.Printf("[mainagent] close session %s: %v", noaSession, closeErr)
		}
	}()
	if m.tx != nil {
		if resumeErr := s.Resume(opts.SessionID); resumeErr != nil {
			log.Printf("[mainagent] resume session %s: %v", opts.SessionID, resumeErr)
		}
	}
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	var tagged ActivityEmitter
	if cb.Emit != nil {
		tagged = workerTaggedEmitter{worker: "mainagent", inner: cb.Emit}
	}
	text, _, err := captureRunSession(ctx, s, message, tagged)
	return text, err
}

func (m *MainAgent) newMainToolSet(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, cb MainChatCallbacks) *ToolSet {
	assert.That(m != nil, "main agent must not be nil")
	tsx := NewToolSet(ts, "human")
	tsx.SetFindingRecorder(m.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.SetNotify(cb.Notify)
	tsx.SetResumeTask(cb.Resume)
	tsx.SetNotifyGoal(cb.NotifyGoal)
	tsx.SetNotifyHint(cb.NotifyHint)
	tsx.steerWork = m.steerWork
	assert.That(tsx.taskID == taskID, "tool set task ID mismatch")
	assert.That(tsx.worker == "human", "main tool set worker name mismatch")
	return tsx
}

func (m *MainAgent) buildMainOptions(ctx context.Context, goal, mainDir, tmpDir, sessionID string, tools []actool.CoreTool, def DeferredInfo) agentcore.Options {
	assert.That(m != nil, "main agent must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	system, boundary := deferredSystem(mainAgentSystem(ctx, goal, m.workDir, mainDir), def)
	proxyAddr := m.resolveProxyAddr()
	opts := agentcore.Options{
		Provider:           m.prov,
		SystemPrompt:       system,
		DynamicBoundary:    boundary,
		Tools:              append(tools, deepSeekTools(m.webSearch)...),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		PermissionMode:     permission.ModeBypass,
		EnableWebFetch:     true,
		WebFetchProxy:      proxyAddr,
		WebFetchCACert:     m.proxyCACert,
		EnableWebSearch:    m.webSearch.Enabled && m.webSearch.Backend != "deepseek",
		WebSearchBackend:   m.webSearch.Backend,
		BraveSearchAPIKey:  m.webSearch.BraveKey,
		TavilySearchAPIKey: m.webSearch.TavilyKey,
		WebSearchProxy:     m.webSearch.Proxy,
		BashEnv:            append(proxyEnv(proxyAddr, m.proxyCACert), toolguard.TempEnvForDir(tmpDir)...),
		WorkingDir:         mainDir,
		ToolOutputDir:      cmdOutDir(mainDir),
		MaxTurns:           m.maxTurns,
		Compaction:         compactionConfig(m.compactionWindow()),
		Todos:              actool.NewTodoStore(),
		Settlement:         wrapupSettlement(ctx, "mainagent", nil),
		NonStreaming:       m.nonStreaming(),
		MaxTokens:          m.maxTokens(),
	}
	if m.tx != nil {
		opts.Transcript = m.tx
		opts.SessionID = sessionID
	}
	assert.That(len(opts.SystemPrompt) > 0, "main agent system prompt must not be empty")
	assert.That(opts.WorkingDir == mainDir, "main agent working dir mismatch")
	return opts
}

func (m *MainAgent) resolveProxyAddr() string {
	assert.That(m != nil, "main agent must not be nil")
	if m.proxyAddrFn != nil {
		return m.proxyAddrFn.Value()
	}
	return m.proxyAddr
}

func mainSessionID(ts *db.ExplorationStore, mainSeg int) string {
	id := explorationID(ts)
	if mainSeg > 0 {
		out := fmt.Sprintf("exp%d-main-s%d", id, mainSeg)
		assert.That(out != "", "segmented main session ID must not be empty")
		return out
	}
	out := fmt.Sprintf("exp%d-main", id)
	assert.That(out != "", "main session ID must not be empty")
	return out
}
