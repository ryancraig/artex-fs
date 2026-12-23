package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"

	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// serverRuntimeHooks implements agent.RuntimeHooks backed by PG and Server state.
type serverRuntimeHooks struct {
	pg             *db.DB
	skillDir       string
	defaultWorkDir string
	hostTools      func() ([]actool.CoreTool, map[string][]string) // semscope: allow(NASA-P10-09) the server gives this callback because the hooks cannot import the server state
	domainReg      map[string]actool.CoreTool
	credentialWake chan struct{}
}

func newServerRuntimeHooks(pg *db.DB, skillDir, defaultWorkDir string, hostTools func() ([]actool.CoreTool, map[string][]string), domainReg map[string]actool.CoreTool, credWake chan struct{}) *serverRuntimeHooks { // semscope: allow(NASA-P10-09) the server gives this callback because the hooks cannot import the server state
	return &serverRuntimeHooks{
		pg:             pg,
		skillDir:       skillDir,
		defaultWorkDir: defaultWorkDir,
		hostTools:      hostTools,
		domainReg:      domainReg,
		credentialWake: credWake,
	}
}

func (h *serverRuntimeHooks) OpsecEnabled() bool {
	if h == nil || h.pg == nil {
		return false
	}
	return h.pg.GetBool(settingOpsecEnabled, false)
}

func (h *serverRuntimeHooks) PromptOverride(key string) (string, bool) {
	if h == nil || h.pg == nil {
		return "", false
	}
	a, err := h.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return "", false
	}
	t, err := h.pg.CurrentPrompt(a.ID)
	if err != nil || t == "" {
		return "", false
	}
	if key == "reporter" && h.pg.GetBool(settingBrowserScreenshot, defaultBrowserScreenshot) {
		t += `

[Report step screenshots are enabled]
				When writing the report, for every HTTP page that actually appears in a reproduction step and is still reachable, capture page evidence with the browser MCP's browser_navigate and browser_take_screenshot. Navigate only to target URLs that appear in the finding's evidence; do not widen the test scope yourself. Save the screenshots to the findings/screenshots/ directory under the current working directory, with file names of the form finding-<finding_id>-step-<n>.png; after confirming that the file exists, add a Markdown image in the corresponding step, **always using the workspace-relative path**: ![Step <n> screenshot](findings/screenshots/finding-<finding_id>-step-<n>.png). Absolute paths, workspace:// and file:// are forbidden, and relative and absolute paths must not be mixed; every screenshot in the report must use this one format. When a screenshot fails, say so truthfully; do not use a placeholder image or pass off a description of a screenshot as an image.`
	}
	return t, true
}

func (h *serverRuntimeHooks) WrapupOverride(key string) (string, bool) {
	if h == nil || h.pg == nil {
		return "", false
	}
	a, err := h.pg.GetAgentByKey(key)
	if err != nil || a == nil || a.WrapupPrompt == "" {
		return "", false
	}
	return a.WrapupPrompt, true
}

func (h *serverRuntimeHooks) WrapupMaxTurnsOverride(key string) (int, bool) {
	if h == nil || h.pg == nil {
		return 0, false
	}
	a, err := h.pg.GetAgentByKey(key)
	if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
		return 0, false
	}
	return a.WrapupMaxTurns, true
}

func (h *serverRuntimeHooks) WrapupTaskTimeoutOverride(key string) (string, bool) {
	if h == nil || h.pg == nil {
		return "", false
	}
	a, err := h.pg.GetAgentByKey(key)
	if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
		return "", false
	}
	return a.TaskTimeoutWrapupPrompt, true
}

func (h *serverRuntimeHooks) WrapupTaskTimeoutTurnsOverride(key string) (int, bool) {
	if h == nil || h.pg == nil {
		return 0, false
	}
	a, err := h.pg.GetAgentByKey(key)
	if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
		return 0, false
	}
	return a.TaskTimeoutWrapupMaxTurns, true
}

func (h *serverRuntimeHooks) FindingTrafficBindingEnabled() bool {
	if h == nil || h.pg == nil {
		return false
	}
	return h.pg.GetBool(settingAgentTrafficBinding, defaultAgentTrafficBinding)
}

func (h *serverRuntimeHooks) IntelligenceEnabled() bool {
	if h == nil || h.pg == nil {
		return false
	}
	return h.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence)
}

func (h *serverRuntimeHooks) IntelligenceRecord(ctx context.Context, taskID, nodeID int64, worker string, input db.IntelligenceInput) (int64, error) {
	if h == nil || h.pg == nil || !h.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) {
		return 0, fmt.Errorf("automatic task intelligence recording is disabled")
	}
	item, err := h.pg.RecordIntelligence(ctx, taskID, nodeID, worker, input)
	if err != nil {
		return 0, err
	}
	if item.Kind == "credential" {
		h.OnCredentialRecorded()
	}
	return item.ID, nil
}

func (h *serverRuntimeHooks) OnCredentialRecorded() {
	if h == nil || h.credentialWake == nil {
		return
	}
	select {
	case h.credentialWake <- struct{}{}:
	default:
	}
}

func (h *serverRuntimeHooks) AugmentTools(ctx context.Context, agentKey string) ([]actool.CoreTool, agent.DeferredInfo, agent.ToolCleanup) {
	if h == nil || h.pg == nil {
		return nil, agent.DeferredInfo{}, agent.NoopCleanup{}
	}
	return augmentAgentTools(ctx, h.pg, h.skillDir, h.defaultWorkDir, h.hostTools, agentKey)
}

func (h *serverRuntimeHooks) ResolveTools(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	if h == nil || h.pg == nil {
		return tools
	}
	return resolveAgentTools(ctx, h.pg, h.domainReg, agentKey, tools)
}

func (s *Server) withRuntimeHooks(ctx context.Context) context.Context {
	if s == nil || s.runtimeHooks == nil {
		return ctx
	}
	return agent.WithRuntimeHooks(ctx, s.runtimeHooks)
}

// Concrete adapters for agent runtime interfaces.

type managerProxyAddr struct{ m *Manager }

func (a managerProxyAddr) Value() string {
	assert.That(a.m != nil, "proxy address manager must not be nil")
	return a.m.ProxyAddr()
}

type managerNoaEnabled struct{ m *Manager }

func (a managerNoaEnabled) Enabled() bool {
	assert.That(a.m != nil, "compaction manager must not be nil")
	return a.m.NoaCompactionEnabled()
}

type taskRuntimeNonStreaming struct{ r *taskLLMRuntime }

func (a taskRuntimeNonStreaming) Enabled() bool {
	assert.That(a.r != nil, "task LLM runtime must not be nil")
	return a.r.nonStreaming()
}

type taskRuntimeMaxTokens struct{ r *taskLLMRuntime }

func (a taskRuntimeMaxTokens) Value() int {
	assert.That(a.r != nil, "task LLM runtime must not be nil")
	return a.r.maxTokens()
}

type taskRuntimeCompactionWindow struct{ r *taskLLMRuntime }

func (a taskRuntimeCompactionWindow) Value() int {
	assert.That(a.r != nil, "task LLM runtime must not be nil")
	return a.r.CompactionWindow()
}

type constraintInjectResolver struct {
	s      *Server
	worker bool
}

func (r constraintInjectResolver) Enabled() bool {
	assert.That(r.s != nil, "constraint resolver server must not be nil")
	if r.worker {
		return r.s.constraintInjectWorker()
	}
	return r.s.constraintInjectPlanner()
}

type engineWorkController struct{ e *Engine }

func (c engineWorkController) KillWork(intentID int64) error {
	assert.That(c.e != nil, "work controller engine must not be nil")
	return c.e.KillWork(intentID)
}

func (c engineWorkController) SteerWork(intentID int64, msg string) error {
	assert.That(c.e != nil, "work controller engine must not be nil")
	return c.e.SteerWork(intentID, msg)
}

type taskNotifier struct{ t *Task }

func (n taskNotifier) Wake() {
	assert.That(n.t != nil, "notifier task must not be nil")
	n.t.Wake()
}

func (n taskNotifier) NotifyFinding(intentID int64, summary string) {
	assert.That(n.t != nil, "notifier task must not be nil")
	n.t.NotifyFinding(intentID, summary)
}

func (n taskNotifier) NotifyGoals(texts []string) {
	assert.That(n.t != nil, "notifier task must not be nil")
	n.t.NotifyGoal(texts)
}

func (n taskNotifier) NotifyHints(texts []string) {
	assert.That(n.t != nil, "notifier task must not be nil")
	n.t.NotifyHint(texts)
}

type mainTaskResumer struct {
	s *Server
	t *Task
}

func (r mainTaskResumer) ResumeTask() {
	assert.That(r.s != nil && r.t != nil, "resumer server and task must not be nil")
	r.s.reviveTask(serverContext(r.s), r.t)
}

type orchestratorTaskResumer struct {
	s *Server
	t *Task
}

func (r orchestratorTaskResumer) ResumeTask() {
	assert.That(r.s != nil && r.t != nil, "resumer server and task must not be nil")
	if err := r.s.agentResumeBlocked(r.t); err != nil {
		log.Printf("[revive] task %s stays paused: %v", r.t.ID, err)
		return
	}
	r.s.reviveTask(serverContext(r.s), r.t)
}

type engineActivityEmitter struct {
	e *Engine
	t *Task
}

func (em engineActivityEmitter) Emit(r db.Activity) {
	assert.That(em.e != nil && em.t != nil, "emitter engine and task must not be nil")
	em.e.emitActivity(em.t, r)
}

type engineProxyAwareEmitter struct {
	e *Engine
	t *Task
}

func (em engineProxyAwareEmitter) Emit(r db.Activity) {
	assert.That(em.e != nil && em.t != nil, "emitter engine and task must not be nil")
	if r.Kind == "tool_result" && r.IsError && em.e.proxyFailure != nil && isGlobalProxyDialFailure(errors.New(r.Detail+" "+r.Summary)) {
		em.e.proxyFailure(em.t.ID, errors.New(r.Detail+" "+r.Summary))
	}
	em.e.emitActivity(em.t, r)
}

type mainChatEmitter struct {
	e   *Engine
	t   *Task
	seg *int
}

func (em mainChatEmitter) Emit(rec db.Activity) {
	assert.That(em.e != nil && em.t != nil, "emitter engine and task must not be nil")
	rec.MainSeg = em.seg
	em.e.emitActivity(em.t, rec)
}

type convActivityEmitter struct {
	pg     *db.DB
	convID int64
}

func (em convActivityEmitter) Emit(rec db.Activity) {
	assert.That(em.pg != nil, "conversation emitter database must not be nil")
	if _, err := em.pg.AppendConvActivity(em.convID, rec); err != nil {
		log.Printf("[conv %d] append activity failed: %v", em.convID, err)
	}
}

type closerCleanup struct{ closers []io.Closer }

func (c closerCleanup) Cleanup() {
	for _, cl := range c.closers {
		if err := cl.Close(); err != nil {
			log.Printf("[mcp] close client: %v", err)
		}
	}
}

type registrySkillUnlocker struct {
	reg         *skill.Registry
	unlock      *actool.UnlockSet
	serverTools map[string][]string
}

func (u registrySkillUnlocker) UnlockSkill(skillName string) {
	if u.reg == nil {
		return
	}
	assert.That(u.unlock != nil, "skill unlock set must not be nil")
	if s, ok := u.reg.Get(skillName); ok {
		for _, srv := range s.MCPs {
			u.unlock.Add(u.serverTools[srv]...)
		}
	}
}
