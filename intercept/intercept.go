// Package intercept evaluates tool-call approval rules on every PreToolUse event.
// It loads rules from the database, caches them in memory, and checks them by priority.
// Each rule allows the call, denies the call, or pauses for operator approval.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

type ctxKey int

// ConvIDKey stores the active chat ID in a context.Context.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context that stores convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	out := context.WithValue(ctx, ConvIDKey, convID)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// ConvIDFromContext returns the chat ID stored in ctx, or 0 if absent.
func ConvIDFromContext(ctx context.Context) int64 {
	assert.That(ctx != nil, "context must not be nil")
	v, ok := ctx.Value(ConvIDKey).(int64)
	if !ok {
		return 0
	}
	assert.That(ok, "context value type assertion succeeded")
	return v
}

type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// TaskEmitter writes inline approval activities to a task stream.
type TaskEmitter interface {
	EmitActivity(db.Activity)
}

// WithTaskContext attaches task metadata and an optional TaskEmitter to ctx.
func WithTaskContext(ctx context.Context, taskID, agentName string, emitter TaskEmitter) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emitter != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emitter)
	}
	assert.That(ctx != nil, "task context must not be nil")
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	assert.That(ctx != nil, "context must not be nil")
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		assert.That(ok, "task info value assertion succeeded")
		return v.taskID, v.agentName
	}
	return "", ""
}

func taskEmitterFromCtx(ctx context.Context) TaskEmitter {
	assert.That(ctx != nil, "context must not be nil")
	emitter, ok := ctx.Value(taskEmitCtxKey).(TaskEmitter)
	if !ok {
		return nil
	}
	assert.That(ok, "task emitter value assertion succeeded")
	return emitter
}

type compiledRule struct {
	db.InterceptRule
	re *regexp.Regexp
}

type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager {
	pm := &pendingManager{ch: map[int64]chan bool{}}
	assert.That(pm.ch != nil, "pending manager must initialize map")
	assert.That(len(pm.ch) == 0, "new pending manager must start empty")
	return pm
}

func (p *pendingManager) add(id int64) chan bool {
	assert.That(p != nil && id > 0, "pending manager and positive ID required")
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	assert.That(ch != nil, "pending channel must not be nil")
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	assert.That(p != nil && id > 0, "pending manager and positive ID required")
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
	assert.That(p.ch != nil, "pending channel map must stay initialized")
}

func (p *pendingManager) remove(id int64) {
	assert.That(p != nil && id > 0, "pending manager and positive ID required")
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
	assert.That(p.ch != nil, "pending channel map must stay initialized")
}

// Reviewer runs the fallback LLM judge for one tool call.
type Reviewer interface {
	Review(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)
}

// Interceptor loads approval rules from the database and checks tool calls.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule
	enabledTools map[string]bool
	pending      *pendingManager
	reviewer     Reviewer
}

// SetReviewer installs the fallback LLM judge or clears it when r is nil.
func (i *Interceptor) SetReviewer(r Reviewer) {
	assert.That(i != nil, "interceptor must not be nil")
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
	assert.That(i.pending != nil, "interceptor pending manager must exist")
}

func defaultEnabledToolList() []string {
	list := []string{
		"Bash", "WebFetch", "web_search",
		"deepseek_search", "deepseek_fetch",
		"shell_open", "shell_send",
		"Write", "Edit", "MultiEdit",
		"ExecuteExtraTool",
	}
	assert.That(len(list) > 0, "default enabled tools must not be empty")
	assert.That(list[len(list)-1] == "ExecuteExtraTool", "ExecuteExtraTool must stay enabled by default")
	return list
}

func defaultEnabledToolMap() map[string]bool {
	list := defaultEnabledToolList()
	m := make(map[string]bool, len(list))
	for _, n := range list {
		m[n] = true
	}
	assert.That(len(m) == len(list), "default tool map size must match list")
	assert.That(m["ExecuteExtraTool"], "ExecuteExtraTool must be present in default map")
	return m
}

func toolAliasesFor(name string) []string {
	assert.That(name != "", "tool name must not be empty")
	switch name {
	case "web_search":
		out := []string{"deepseek_search"}
		assert.That(len(out) == 1, "web_search alias count must be 1")
		return out
	case "WebFetch":
		out := []string{"deepseek_fetch"}
		assert.That(len(out) == 1, "WebFetch alias count must be 1")
		return out
	default:
		return nil
	}
}

// New creates an Interceptor backed by d and loads rules on first use.
func New(d *db.DB) *Interceptor {
	ic := &Interceptor{db: d, pending: newPendingManager()}
	assert.That(ic.pending != nil, "interceptor must initialize pending manager")
	assert.That(ic.db == d, "interceptor db must match argument")
	return ic
}

// Invalidate clears cached rules and enabled-tool sets so the next call reloads them.
func (i *Interceptor) Invalidate() {
	assert.That(i != nil, "interceptor must not be nil")
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
	assert.That(i.pending != nil, "interceptor pending manager must stay non-nil")
}

func (i *Interceptor) loadLocked() error {
	assert.That(i != nil && i.db != nil, "interceptor and db must not be nil")
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, compileErr := regexp.Compile(r.Pattern)
			if compileErr != nil {
				continue
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	i.cached = out
	i.enabledTools = i.loadEnabledToolsLocked()
	assert.That(i.enabledTools != nil, "enabled tools map must be non-nil after load")
	return nil
}

func (i *Interceptor) loadEnabledToolsLocked() map[string]bool {
	assert.That(i != nil && i.db != nil, "interceptor and db must not be nil")
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil || !ok {
		return defaultEnabledToolMap()
	}
	var names []string
	if json.Unmarshal([]byte(val), &names) != nil {
		// Fail closed on corrupt JSON (CVE-2026-151926).
		return defaultEnabledToolMap()
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
		for _, alias := range toolAliasesFor(n) {
			m[alias] = true
		}
	}
	assert.That(m != nil, "loaded enabled tools map must not be nil")
	return m
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	assert.That(i != nil, "interceptor must not be nil")
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	assert.That(i.enabledTools != nil, "rule load must populate enabled tools")
	return i.cached, nil
}

// IsToolEnabled reports whether the named tool enters the approval rule path.
func (i *Interceptor) IsToolEnabled(name string) bool {
	assert.That(i != nil, "interceptor must not be nil")
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			// Fail closed when the rule store is unreachable (CVE-2026-151926).
			return defaultEnabledToolMap()[name]
		}
	}
	assert.That(i.enabledTools != nil, "enabled tools cache must be initialized")
	return i.enabledTools[name]
}

// GetEnabledTools returns the tool names configured to enter the approval path.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	assert.That(i != nil && i.db != nil, "interceptor and db must not be nil")
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := defaultEnabledToolList()
		assert.That(len(out) > 0, "default enabled tools list must not be empty")
		return out, nil
	}
	if !json.Valid([]byte(val)) {
		return []string{}, nil
	}
	var names []string
	if unmarshalErr := json.Unmarshal([]byte(val), &names); unmarshalErr != nil {
		return nil, unmarshalErr
	}
	assert.That(names != nil || val == "null", "unmarshaled enabled tools must match stored JSON")
	return names, nil
}

// SetEnabledTools saves the enabled tool list and clears the rule cache.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	assert.That(i != nil && i.db != nil, "interceptor and db must not be nil")
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	assert.That(len(b) > 0, "encoded enabled tools must not be empty")
	return nil
}

// Decision holds the outcome of a rule match or judge verdict.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string
}

const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeRetryCount       = "llm_judge_retry_count"
	settingJudgeRetryIntervalMS  = "llm_judge_retry_interval_ms"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
	settingJudgeIncompleteScript = "llm_judge_incomplete_script_action"
	settingJudgeConfidence       = "llm_judge_confidence_threshold"
)

const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeRetryCount       = 3
	defaultJudgeFailAction       = "ask"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
	defaultJudgeConfidence       = 0.55
	// DefaultIncompleteScriptAction sends incomplete script snapshots to the judge.
	DefaultIncompleteScriptAction = "model"
)

// JudgeConfig holds settings for the fallback approval judge.
type JudgeConfig struct {
	Enabled                bool    `json:"enabled"`
	ProfileID              int64   `json:"profile_id"`
	Prompt                 string  `json:"prompt"`
	TimeoutSeconds         int     `json:"timeout_seconds"`
	RetryCount             int     `json:"retry_count"`
	RetryIntervalMS        int     `json:"retry_interval_ms"`
	FailAction             string  `json:"fail_action"`
	AskTimeoutSeconds      int     `json:"ask_timeout_seconds"`
	AskTimeoutAction       string  `json:"ask_timeout_action"`
	IncompleteScriptAction string  `json:"incomplete_script_action"`
	ConfidenceThreshold    float64 `json:"confidence_threshold"`
}

func (i *Interceptor) judgeConfig() JudgeConfig {
	assert.That(i != nil && i.db != nil, "interceptor and db must not be nil")
	c := JudgeConfig{
		Enabled:                i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:              int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:         i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		RetryCount:             min(max(i.getSettingInt(settingJudgeRetryCount, defaultJudgeRetryCount), 0), MaxJudgeRetryCount),
		RetryIntervalMS:        min(max(i.getSettingInt(settingJudgeRetryIntervalMS, defaultJudgeRetryIntervalMS), 0), MaxJudgeRetryIntervalMS),
		FailAction:             i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds:      i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:       i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
		IncompleteScriptAction: i.getSettingChoice(settingJudgeIncompleteScript, DefaultIncompleteScriptAction, "ask", "model"),
		ConfidenceThreshold:    i.getSettingFloat(settingJudgeConfidence, defaultJudgeConfidence),
	}
	c.Prompt = DefaultJudgePrompt
	if v, ok, err := i.db.GetSetting(settingJudgePrompt); err == nil && ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	if c.ConfidenceThreshold < 0 || c.ConfidenceThreshold > 1 {
		c.ConfidenceThreshold = defaultJudgeConfidence
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("LANTERN_JUDGE_FAIL_CLOSED"))); v == "1" || v == "true" {
		c.FailAction = "deny"
		c.AskTimeoutAction = "deny"
	}
	assert.That(c.Prompt != "" && c.TimeoutSeconds > 0, "resolved judge config must set prompt and timeout")
	return c
}

func (i *Interceptor) getSettingFloat(key string, def float64) float64 {
	assert.That(i != nil && key != "", "interceptor and setting key required")
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil {
		return def
	}
	assert.That(err == nil, "parsed float must have nil error")
	return n
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	assert.That(i != nil && key != "", "interceptor and setting key required")
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	assert.That(err == nil, "parsed integer must have nil error")
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	assert.That(i != nil && key != "", "interceptor and setting key required")
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			assert.That(v == a, "matched choice must equal allowed entry")
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration.
func (i *Interceptor) GetJudgeConfig() JudgeConfig {
	assert.That(i != nil, "interceptor must not be nil")
	cfg := i.judgeConfig()
	assert.That(cfg.Prompt != "", "judge config prompt must not be empty")
	return cfg
}

// SetJudgeConfig saves the judge configuration to the settings store.
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	assert.That(i != nil, "interceptor must not be nil")
	if err := c.ValidateRetry(); err != nil {
		return err
	}
	if c.ConfidenceThreshold < 0 || c.ConfidenceThreshold > 1 {
		return fmt.Errorf("confidence_threshold must be between 0 and 1")
	}
	assert.That(i.db != nil, "interceptor db must not be nil")
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	settings := [][2]string{
		{settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)},
		{settingJudgePrompt, promptToStore},
		{settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)},
		{settingJudgeRetryCount, strconv.Itoa(c.RetryCount)},
		{settingJudgeRetryIntervalMS, strconv.Itoa(c.RetryIntervalMS)},
		{settingJudgeFailAction, c.FailAction},
		{settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)},
		{settingJudgeAskTimeoutAction, c.AskTimeoutAction},
		{settingJudgeIncompleteScript, c.IncompleteScriptAction},
		{settingJudgeConfidence, strconv.FormatFloat(c.ConfidenceThreshold, 'f', 4, 64)},
	}
	for _, pair := range settings {
		if err := i.db.SetSetting(pair[0], pair[1]); err != nil {
			return err
		}
	}
	assert.That(len(settings) == 10, "judge config must write all 10 settings")
	return nil
}

// Judge runs the fallback judge for a tool call that matches no rule.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	assert.That(i != nil && ctx != nil, "interceptor and context must not be nil")
	cfg := i.judgeConfig()
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	if !cfg.Enabled || rv == nil {
		return Decision{}, false
	}
	input, contextErr := buildReviewInputWithTimeout(ctx, cfg.TimeoutSeconds, tool, arguments)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	out, modelInput := executeJudgeReview(ctx, cfg, rv, input, contextErr)
	out = finalizeJudgeDecision(out, cfg, input, modelInput)
	assert.That(out.Action == "allow" || out.Action == "ask" || out.Action == "deny", "judge decision action must be valid")
	return out, true
}

func buildReviewInputWithTimeout(ctx context.Context, timeoutSeconds int, tool string, arguments json.RawMessage) (ReviewInput, error) {
	assert.That(ctx != nil, "context must not be nil")
	cctx := ctx
	var cancel context.CancelFunc
	if timeoutSeconds > 0 {
		cctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
		defer cancel()
	}
	in, err := BuildReviewInput(cctx, tool, arguments)
	assert.That(err != nil || in.Tool == tool, "review input tool must match")
	return in, err
}

func executeJudgeReview(ctx context.Context, cfg JudgeConfig, rv Reviewer, input ReviewInput, contextErr error) (out Decision, modelInput []byte) {
	assert.That(ctx != nil && rv != nil, "context and reviewer must not be nil")
	if contextErr != nil {
		return Decision{
			Action:        "ask",
			ModelFallback: true,
			Message:       "review context is incomplete; human confirmation required: " + contextErr.Error(),
		}, nil
	}
	var marshalErr error
	modelInput, marshalErr = json.Marshal(input)
	if marshalErr != nil {
		modelInput = nil
	}
	var err error
	out, err = reviewWithRetry(ctx, cfg, rv, input)
	if err != nil {
		out = Decision{
			ProfileID:     out.ProfileID,
			ModelFallback: true,
			Action:        cfg.FailAction,
			Message:       "model approval failed; handled per the failure policy: " + err.Error(),
		}
	}
	assert.That(out.Action != "" || err == nil, "failed review must assign fallback action")
	return out, modelInput
}

func finalizeJudgeDecision(out Decision, cfg JudgeConfig, input ReviewInput, modelInput []byte) Decision {
	out = applyIncompleteScriptPolicy(input, out, cfg.IncompleteScriptAction)
	switch out.Action {
	case "allow", "ask", "deny":
	default:
		out = Decision{
			ProfileID:     out.ProfileID,
			ModelFallback: true,
			Action:        cfg.FailAction,
			Message:       "model output could not be parsed; handled per the failure policy",
		}
	}
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	if configJSON, err := json.Marshal(cfg); err == nil {
		out.ConfigDigest = digestInput(configJSON)
	}
	out.Message = formatJudgeMessage(out.Action, out.Message)
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	assert.That(out.RuleID == 0, "model verdict must not carry a rule ID")
	assert.That(out.Message != "", "judge decision must carry a message")
	return out
}

func formatJudgeMessage(action, message string) string {
	if message == "" {
		out := "[Model] " + judgeActionLabel(action)
		assert.That(out != "", "default judge message must not be empty")
		return out
	}
	if !strings.HasPrefix(message, "[Model]") && !strings.HasPrefix(message, "[模型]") {
		out := "[Model] " + message
		assert.That(strings.HasPrefix(out, "[Model] "), "prefixed judge message must start with [Model]")
		return out
	}
	assert.That(message != "", "existing judge message must not be empty")
	return message
}

func applyIncompleteScriptPolicy(input ReviewInput, out Decision, policy string) Decision {
	if input.ScriptCaptureStatus == "incomplete" && policy != "model" && out.Action == "allow" {
		out.Action = "ask"
		out.Message = "the script could not be attached in full, so hidden side effects cannot be ruled out; manual confirmation is required"
	}
	assert.That(input.ScriptCaptureStatus != "incomplete" || policy == "model" || out.Action != "allow", "incomplete script policy must escalate allow")
	return out
}

func judgeActionLabel(action string) string {
	assert.That(action != "", "judge action must not be empty")
	var out string
	switch action {
	case "allow":
		out = "allowed"
	case "deny":
		out = "blocked"
	case "ask":
		out = "escalated to human approval"
	default:
		out = action
	}
	assert.That(out != "", "judge action label must not be empty")
	return out
}

// Match checks enabled rules in priority order against one tool call.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	assert.That(i != nil, "interceptor must not be nil")
	rules, err := i.rules()
	if err != nil {
		// Fail closed if the rule store fails (CVE-2026-151926).
		return Decision{
			Action:  "deny",
			Message: "intercept rule store unavailable; call blocked fail-closed",
		}, true
	}
	if len(rules) == 0 {
		return Decision{}, false
	}
	values := inputStrings(input)
	for _, r := range rules {
		if ruleMatches(r, toolName, input, values) {
			return decisionFromRule(r), true
		}
	}
	assert.That(len(rules) > 0, "unmatched rule loop must scan non-empty slice")
	return Decision{}, false
}

func decisionFromRule(r compiledRule) Decision {
	msg := r.Message
	if msg == "" {
		msg = defaultMessage(r.Action, r.Name)
	}
	var digest string
	if configJSON, err := json.Marshal(r.InterceptRule); err == nil {
		digest = digestInput(configJSON)
	}
	dec := Decision{
		RuleName:       r.Name,
		ConfigDigest:   digest,
		Action:         r.Action,
		Message:        msg,
		RuleID:         r.ID,
		TimeoutEnabled: r.TimeoutEnabled,
		TimeoutSeconds: r.TimeoutSeconds,
		TimeoutAction:  r.TimeoutAction,
	}
	assert.That(dec.Action == r.Action && dec.RuleID == r.ID, "decision must copy rule action and ID")
	return dec
}

func ruleMatches(r compiledRule, toolName string, input []byte, values []string) bool {
	assert.That(r.MatchTarget != "", "rule match target must not be empty")
	switch r.MatchTarget {
	case "tool_name":
		return r.matchString(toolName)
	case "tool_input":
		if r.matchString(string(input)) {
			return true
		}
		for _, v := range values {
			if r.matchString(v) {
				return true
			}
			if norm := normalizeShellInput(v); norm != v && r.matchString(norm) {
				return true
			}
		}
	}
	assert.That(r.MatchTarget != "" || toolName != "", "rule check finished")
	return false
}

func normalizeShellInput(s string) string {
	if !strings.ContainsAny(s, `'"\`) {
		assert.That(!strings.ContainsAny(s, `'"\`), "unquoted shell input stays unchanged")
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '$' && i+1 < len(s) && s[i+1] == '\'' {
			i++
			continue
		}
		if ch == '\'' || ch == '"' {
			continue
		}
		if ch == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next != '\n' && next != '\r' {
				i++
				b.WriteByte(next)
				continue
			}
		}
		b.WriteByte(ch)
	}
	out := b.String()
	assert.That(len(out) <= len(s), "normalized shell input cannot grow")
	return out
}

func (r compiledRule) matchString(s string) bool {
	assert.That(r.MatchType == "regex" || r.MatchType == "string" || r.MatchType != "", "rule match type must be set")
	if r.MatchType == "regex" {
		matched := r.re != nil && r.re.MatchString(s)
		assert.That(!matched || r.re != nil, "regex match requires compiled regexp")
		return matched
	}
	matched := strings.Contains(s, r.Pattern)
	assert.That(!matched || strings.Contains(s, r.Pattern), "substring match must agree")
	return matched
}

func inputStrings(input []byte) []string {
	var doc any
	if json.Unmarshal(input, &doc) != nil {
		return nil
	}
	var out []string
	stack := []any{doc}
	for len(stack) > 0 {
		last := len(stack) - 1
		cur := stack[last]
		stack = stack[:last]
		switch v := cur.(type) {
		case string:
			out = append(out, v)
		case []any:
			for idx := len(v) - 1; idx >= 0; idx-- {
				stack = append(stack, v[idx])
			}
		case map[string]any:
			for _, elem := range v {
				stack = append(stack, elem)
			}
		}
	}
	assert.That(len(stack) == 0, "JSON traversal stack must drain")
	return out
}

func defaultMessage(action, name string) string {
	assert.That(action != "", "rule action must not be empty")
	switch action {
	case "deny":
		out := "intercept rule [" + name + "] prohibits executing this tool"
		assert.That(strings.Contains(out, name), "deny message must name rule")
		return out
	case "ask":
		out := "intercept rule [" + name + "] requires user approval; please wait"
		assert.That(strings.Contains(out, name), "ask message must name rule")
		return out
	default:
		return ""
	}
}

// Log records an allow or deny decision in the audit log without blocking.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	assert.That(i != nil && ctx != nil, "interceptor and context must not be nil")
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
	assert.That(audit != nil, "audit record must not be nil")
}

// HandleAsk creates a pending approval row and waits until the operator decides or timeout expires.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	assert.That(i != nil && ctx != nil, "interceptor and context must not be nil")
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(dec.RuleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}
	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	if decided, allowed := i.checkAlreadyDecided(pendingID); decided {
		return allowed
	}
	i.publishAskActivity(ctx, convID, pendingID, toolName, input)
	assert.That(pendingID > 0, "pending approval ID must be positive")
	return i.waitForDecision(ctx, pendingID, dec, audit, ch)
}

func (i *Interceptor) checkAlreadyDecided(pendingID int64) (decided, allowed bool) {
	assert.That(i != nil && pendingID > 0, "interceptor and pending ID required")
	saved, err := i.db.GetInterceptDetail(pendingID)
	if err != nil || saved == nil || saved.Status == "pending" {
		return false, false
	}
	allow := saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	assert.That(saved.Status != "pending", "resolved record must not remain pending")
	return true, allow
}

func (i *Interceptor) publishAskActivity(ctx context.Context, convID, pendingID int64, toolName string, input []byte) {
	assert.That(i != nil && ctx != nil, "interceptor and context must not be nil")
	detail, err := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	if err != nil {
		detail = []byte("{}")
	}
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("Tool %s requests approval (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}
	if convID != 0 {
		if _, appendErr := i.db.AppendConvActivity(convID, activity); appendErr != nil {
			log.Printf("[intercept] append chat activity %d failed: %v", convID, appendErr)
		}
		return
	}
	if emitter := taskEmitterFromCtx(ctx); emitter != nil {
		emitter.EmitActivity(activity)
	}
	assert.That(activity.Kind == "intercept_request", "published activity kind must be intercept_request")
}

func (i *Interceptor) cancelPending(pendingID int64, audit *db.InterceptAudit) {
	assert.That(i != nil && audit != nil, "interceptor and audit must not be nil")
	if _, err := i.db.ResolveIntercept(pendingID, "denied", "deny", "work cancelled"); err != nil {
		log.Printf("[intercept] resolve cancelled pending %d failed: %v", pendingID, err)
	}
	if err := i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "work cancelled before execution", false); err != nil {
		log.Printf("[intercept] complete cancelled pending %d failed: %v", pendingID, err)
	}
	assert.That(pendingID > 0, "cancelled pending ID must be positive")
}

func (i *Interceptor) waitForDecision(ctx context.Context, pendingID int64, dec Decision, audit *db.InterceptAudit, ch <-chan bool) bool {
	assert.That(i != nil && ctx != nil && ch != nil, "interceptor, context, and channel required")
	if !dec.TimeoutEnabled {
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			i.cancelPending(pendingID, audit)
			return false
		}
	}
	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		return i.handleAskTimeout(pendingID, dec)
	case <-ctx.Done():
		i.cancelPending(pendingID, audit)
		return false
	}
}

func (i *Interceptor) handleAskTimeout(pendingID int64, dec Decision) bool {
	assert.That(i != nil && pendingID > 0, "interceptor and positive pending ID required")
	allowed := dec.TimeoutAction == "allow"
	action := "deny"
	if allowed {
		action = "allow"
	}
	resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, "approval timed out; handled per the timeout policy")
	if err != nil {
		return false
	}
	if !resolved {
		detail, detailErr := i.db.GetInterceptDetail(pendingID)
		return detailErr == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
	}
	assert.That(action == "allow" || action == "deny", "timeout action must be allow or deny")
	return allowed
}

// ErrAlreadyDecided reports that a pending approval no longer awaits a decision.
// semscope: allow(NASA-P10-06) exported sentinel error
var ErrAlreadyDecided = errors.New("approval already handled or not found; refresh the records")

// Decide resolves a pending approval request and unblocks the paused tool call.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	assert.That(i != nil && pendingID > 0, "interceptor and positive pending ID required")
	status, action, reason := "denied", "deny", "manually denied"
	if allowed {
		status, action, reason = "allowed", "allow", "manually approved"
	}
	resolved, err := i.db.ResolveIntercept(pendingID, status, action, reason, "manual")
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	assert.That(resolved, "resolved approval must unblock waiter")
	return nil
}
