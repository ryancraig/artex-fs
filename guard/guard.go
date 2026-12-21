// Package guard implements the safety boundary layer: an audit log,
// scope policy checks, user intercept rules, and Observer failure counts.
// Every tool call passes through the PreToolUse hook before it runs.
package guard

import (
	"context"
	"encoding/json"
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/norma/hook"

	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
)

const maxGuardAuditEntries = 2000

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`) // semscope: allow(NASA-P10-06) compiled regexp constant

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// ScopeSource gives the scope that applies to a tool call.
type ScopeSource interface {
	ScopeFor(ctx context.Context) (*ScopeEnforcer, error)
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int
	reg         *hook.Registry
	interceptor *intercept.Interceptor
	scope       *ScopeEnforcer
	scopeErr    error
	source      ScopeSource
}

// New creates a Guard without user intercept rules.
func New() *Guard {
	g := newGuard(nil)
	assert.That(g != nil, "guard must not be nil")
	assert.That(g.reg != nil, "guard registry must not be nil")
	return g
}

// NewWithInterceptor creates a Guard with user intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard {
	g := newGuard(ic)
	assert.That(g != nil, "guard must not be nil")
	assert.That(g.reg != nil, "guard registry must not be nil")
	return g
}

func newGuard(ic *intercept.Interceptor) *Guard {
	scope, scopeErr := LoadScopePolicyFromEnv()
	g := &Guard{attrib: map[string]int{}, interceptor: ic, scope: scope, scopeErr: scopeErr}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	assert.That(g.reg != nil, "guard hook registry must be initialized")
	assert.That(g.attrib != nil, "guard attribution map must be initialized")
	return g
}

// SetScopeEnforcer overrides the scope policy enforcer for this Guard.
func (g *Guard) SetScopeEnforcer(s *ScopeEnforcer) {
	assert.That(g != nil, "guard receiver must not be nil")
	g.mu.Lock()
	defer g.mu.Unlock()
	g.scope = s
	g.scopeErr = nil
	assert.That(g.scopeErr == nil, "scope error must clear after override")
}

// SetScopeSource makes the guard read the scope of each call from source.
func (g *Guard) SetScopeSource(source ScopeSource) {
	assert.That(g != nil, "guard receiver must not be nil")
	assert.That(source != nil, "scope source must not be nil")
	g.mu.Lock()
	defer g.mu.Unlock()
	g.source = source
}

// callScope returns the scope of a tool call. A guard without a source uses the
// policy file only.
func (g *Guard) callScope(ctx context.Context) (*ScopeEnforcer, error) {
	assert.That(g != nil && ctx != nil, "guard and context must not be nil")
	g.mu.Lock()
	source, scope, err := g.source, g.scope, g.scopeErr
	g.mu.Unlock()
	if source != nil {
		return source.ScopeFor(ctx)
	}
	if err != nil {
		return nil, err
	}
	assert.That(scope == nil || err == nil, "a loaded scope must not have an error")
	return CombineScopes(nil, scope), nil
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry {
	assert.That(g != nil, "guard receiver must not be nil")
	assert.That(g.reg != nil, "guard hook registry must be non-nil")
	return g.reg
}

func extractAuditCommand(toolName string, raw []byte) string {
	assert.That(toolName != "", "toolName must not be empty")
	switch toolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return ""
		}
		return in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return ""
		}
		return in.Text
	}
	assert.That(toolName != "Bash", "Bash case must return early")
	return ""
}

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	assert.That(g != nil, "guard receiver must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	cmd := extractAuditCommand(ev.ToolName, ev.Input)
	scope, scopeErr := g.callScope(ctx)
	if scopeErr != nil {
		return g.block(ev.ToolName, systemBlockMessage("scope policy failed to load: "+scopeErr.Error()), cmd)
	}
	if blocked, reason := scope.CheckToolInput(ev.ToolName, ev.Input); blocked {
		return g.block(ev.ToolName, systemBlockMessage(reason), cmd)
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// applyIntercept checks user intercept rules against the tool call.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	assert.That(g != nil, "guard receiver must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if g.interceptor == nil || !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	return g.applyInterceptDecision(ctx, ev, dec)
}

func (g *Guard) applyInterceptDecision(ctx context.Context, ev hook.Event, dec intercept.Decision) hook.Result {
	assert.That(g != nil && g.interceptor != nil, "guard and interceptor must be non-nil")
	assert.That(ctx != nil, "context must not be nil")
	switch dec.Action {
	case "deny":
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("work was cancelled; platform security control blocked execution"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("human approval was not granted (user rejected or approval timed out)"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage formats a platform policy block so the agent knows the
// platform stopped the call rather than the target host.
func systemBlockMessage(reason string) string {
	assert.That(reason != "", "block reason must not be empty")
	msg := "[Lantern platform control - not a target defense] This call was blocked by the platform." +
		" Reason: " + reason + ". This operation is prohibited."
	assert.That(len(msg) > len(reason), "block message must include prefix")
	return msg
}

// postToolUse classifies Bash tool outcomes into blocked, error, or ok.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	assert.That(g != nil, "guard receiver must not be nil")
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	assert.That(class != "", "attribution class must not be empty")
	return hook.Result{}
}

// Attributions returns failure attribution counts for Observer.
func (g *Guard) Attributions() map[string]int {
	assert.That(g != nil, "guard receiver must not be nil")
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	assert.That(len(out) == len(g.attrib), "attribution copy length mismatch")
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	assert.That(g != nil, "guard receiver must not be nil")
	g.record(tool, "block", reason, cmd)
	res := hook.Result{Decision: "block", Message: reason}
	assert.That(res.Decision == "block", "block decision must be block")
	return res
}

func (g *Guard) record(tool, action, reason, cmd string) {
	assert.That(g != nil, "guard receiver must not be nil")
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > maxGuardAuditEntries {
		g.audit = g.audit[len(g.audit)-maxGuardAuditEntries:]
	}
	assert.That(len(g.audit) <= maxGuardAuditEntries, "audit log exceeds cap")
}

// Audit returns a snapshot of recent gated calls.
func (g *Guard) Audit() []AuditEntry {
	assert.That(g != nil, "guard receiver must not be nil")
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	assert.That(len(out) == len(g.audit), "audit snapshot length mismatch")
	return out
}
