package agent

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/guard"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/toolguard"
)

// ChatAgent runs task-independent conversations for any built-in or custom agent key.
type ChatAgent struct {
	prov           llm.Provider
	model          string
	workDir        string
	tx             *transcript.Store
	window         int
	proxyAddr      string
	proxyAddrFn    StringResolver
	proxyCACert    string
	webSearch      WebSearchOpts
	guard          *guard.Guard
	nonStreamingFn BoolResolver
	noaEnabledFn   BoolResolver
	maxTokensFn    IntResolver
}

// NewChatAgent builds a ChatAgent backed by prov and workDir.
func NewChatAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window int) *ChatAgent {
	c := &ChatAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window}
	assert.That(c != nil, "chat agent must not be nil")
	assert.That(c.window == window, "chat agent window mismatch")
	return c
}

// SetNonStreaming configures the non-streaming toggle for chat runs.
func (c *ChatAgent) SetNonStreaming(r BoolResolver) {
	assert.That(c != nil, "chat agent must not be nil")
	c.nonStreamingFn = r
	assert.That(c.nonStreamingFn == r, "chat non-streaming resolver mismatch")
}

func (c *ChatAgent) nonStreaming() bool {
	assert.That(c != nil, "chat agent must not be nil")
	return c.nonStreamingFn != nil && c.nonStreamingFn.Enabled()
}

// SetNoaEnabled configures the noa context compact toggle for chat runs.
func (c *ChatAgent) SetNoaEnabled(r BoolResolver) {
	assert.That(c != nil, "chat agent must not be nil")
	c.noaEnabledFn = r
	assert.That(c.noaEnabledFn == r, "chat noa resolver mismatch")
}

// SetMaxTokens configures the per-reply output token cap resolver.
func (c *ChatAgent) SetMaxTokens(r IntResolver) {
	assert.That(c != nil, "chat agent must not be nil")
	c.maxTokensFn = r
	assert.That(c.maxTokensFn == r, "chat max tokens resolver mismatch")
}

func (c *ChatAgent) maxTokens() int {
	assert.That(c != nil, "chat agent must not be nil")
	if c.maxTokensFn == nil {
		return 0
	}
	return c.maxTokensFn.Value()
}

// SetProxy sets the traffic proxy address and CA certificate path.
func (c *ChatAgent) SetProxy(addr, caCert string) {
	assert.That(c != nil, "chat agent must not be nil")
	c.proxyAddr, c.proxyCACert = addr, caCert
	assert.That(c.proxyAddr == addr && c.proxyCACert == caCert, "chat proxy config mismatch")
}

// SetProxyProvider sets a dynamic resolver for the proxy address.
func (c *ChatAgent) SetProxyProvider(r StringResolver) {
	assert.That(c != nil, "chat agent must not be nil")
	c.proxyAddrFn = r
	assert.That(c.proxyAddrFn == r, "chat proxy resolver mismatch")
}

// SetWebSearch sets web search backend options for chat runs.
func (c *ChatAgent) SetWebSearch(o WebSearchOpts) {
	assert.That(c != nil, "chat agent must not be nil")
	c.webSearch = o
	assert.That(c.webSearch == o, "chat web search config mismatch")
}

// SetGuard attaches a command guard for chat tool hooks.
func (c *ChatAgent) SetGuard(g *guard.Guard) {
	assert.That(c != nil, "chat agent must not be nil")
	c.guard = g
	assert.That(c.guard == g, "chat guard mismatch")
}

func chatWorkDirSpec(workDir string) string {
	assert.That(workDir != "", "chat working directory must not be empty")
	out := "\n\n**File output rules**: when you need to write files, always write them to the working directory " + workDir + " (this is the default CWD; relative paths land here, and you may also use this absolute path) — do not write to /tmp or any other absolute path."
	assert.That(strings.Contains(out, workDir), "chat work dir spec must reference workDir")
	return out
}

func chatSystem(ctx context.Context, agentKey, dataDir, workDir string) string {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(workDir != "", "chat work dir must not be empty")
	out := renderSystem(ctx, agentKey, DefaultAssistantPrompt, chatVars{DataDir: dataDir, Now: nowStr()}) + chatWorkDirSpec(workDir)
	assert.That(out != "", "rendered chat system prompt must not be empty")
	return out
}

type chatVars struct{ DataDir, Now string }

type workerTaggedEmitter struct {
	worker string
	inner  ActivityEmitter
}

func (e workerTaggedEmitter) Emit(r db.Activity) {
	if e.inner == nil {
		return
	}
	r.Worker = e.worker
	assert.That(r.Worker == e.worker, "tagged activity worker mismatch")
	e.inner.Emit(r)
}

// Chat executes one turn for agentKey and resumes prior history from sessionID.
func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit ActivityEmitter) (string, error) {
	assert.That(c != nil, "chat agent must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	sessionWorkDir := filepath.Join(c.workDir, "sessions", sessionID)
	if err := os.MkdirAll(sessionWorkDir, 0o750); err != nil {
		log.Printf("[chat] create session dir %s: %v", sessionWorkDir, err)
	}
	tmpDir := ensureTmpDir(sessionWorkDir)
	ctx = intercept.WithReviewWorkingDirectory(ctx, sessionWorkDir)
	ctx = WithRunInfo(ctx, RunInfo{SessionID: sessionID, WorkDir: sessionWorkDir, TmpDir: tmpDir})
	base := wrapLocalFileTools(guardedDefaultTools(), sessionWorkDir, "")
	tools, def, cleanup := AugmentTools(ctx, agentKey, base)
	defer cleanup.Cleanup()

	opts := c.buildChatOptions(ctx, agentKey, sessionID, sessionWorkDir, tmpDir, maxTurns, maxDuration, webSearch, tools, def)
	enableNoa(&opts, c.noaEnabledFn, c.workDir, "chat-"+sessionID)
	ctx = attachSideCapture(ctx, &opts)
	s := newAgentSession(opts)
	defer func() {
		if closeErr := s.Close(); closeErr != nil {
			log.Printf("[chat] close session %s: %v", sessionID, closeErr)
		}
	}()
	if c.tx != nil {
		if resumeErr := s.Resume(sessionID); resumeErr != nil {
			log.Printf("[chat] resume session %s: %v", sessionID, resumeErr)
		}
	}
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	var tagged ActivityEmitter
	if emit != nil {
		tagged = workerTaggedEmitter{worker: agentKey, inner: emit}
	}
	text, _, err := captureRunSession(ctx, s, message, tagged)
	return text, err
}

func (c *ChatAgent) buildChatOptions(ctx context.Context, agentKey, sessionID, sessionWorkDir, tmpDir string, maxTurns int, maxDuration time.Duration, webSearch bool, tools []actool.CoreTool, def DeferredInfo) agentcore.Options {
	assert.That(c != nil, "chat agent must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}
	system, boundary := deferredSystem(chatSystem(ctx, agentKey, c.workDir, sessionWorkDir), def)
	proxyAddr := c.resolveProxyAddr()
	opts := agentcore.Options{
		Provider:           c.prov,
		SystemPrompt:       system,
		DynamicBoundary:    boundary,
		Tools:              append(tools, deepSeekTools(ws)...),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		PermissionMode:     permission.ModeBypass,
		EnableWebFetch:     true,
		WebFetchProxy:      proxyAddr,
		WebFetchCACert:     c.proxyCACert,
		EnableWebSearch:    ws.Enabled && ws.Backend != "deepseek",
		WebSearchBackend:   ws.Backend,
		BraveSearchAPIKey:  ws.BraveKey,
		TavilySearchAPIKey: ws.TavilyKey,
		WebSearchProxy:     ws.Proxy,
		BashEnv:            append(proxyEnv(proxyAddr, c.proxyCACert), toolguard.TempEnvForDir(tmpDir)...),
		WorkingDir:         sessionWorkDir,
		MaxTurns:           maxTurns,
		MaxDuration:        maxDuration,
		Compaction:         compactionConfig(c.window),
		Todos:              actool.NewTodoStore(),
		ToolOutputDir:      filepath.Join(sessionWorkDir, "cmd-output"),
		Settlement:         wrapupSettlement(ctx, agentKey, nil),
		NonStreaming:       c.nonStreaming(),
		MaxTokens:          c.maxTokens(),
	}
	if c.guard != nil {
		opts.Hooks = c.guard.Hooks()
	}
	if c.tx != nil {
		opts.Transcript = c.tx
		opts.SessionID = sessionID
	}
	assert.That(len(opts.SystemPrompt) > 0, "chat system prompt must not be empty")
	assert.That(opts.WorkingDir == sessionWorkDir, "chat working dir mismatch")
	return opts
}

func (c *ChatAgent) resolveProxyAddr() string {
	assert.That(c != nil, "chat agent must not be nil")
	if c.proxyAddrFn != nil {
		return c.proxyAddrFn.Value()
	}
	return c.proxyAddr
}
