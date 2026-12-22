package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/guard"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

// scopeActiveWindow is how long a tool call keeps the scope of a completed task
// active in the proxies.
const scopeActiveWindow = time.Hour

const errNoTaskScope = sentinelError("the task has no scope: name an allowed host or CIDR in the task scope, or set LANTERN_SCOPE_POLICY")

type sentinelError string

// Error returns the text of the sentinel error.
func (e sentinelError) Error() string { return string(e) }

// taskScope is the parsed scope of one task. Raw is empty when the task uses
// only the policy file.
type taskScope struct {
	raw    string
	policy *guard.ScopeEnforcer
}

// parseTaskScope reads a stored or requested scope policy.
func parseTaskScope(raw string) (*taskScope, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return &taskScope{}, nil
	}
	policy, err := guard.ParseScopePolicy([]byte(trimmed))
	if err != nil {
		return nil, fmt.Errorf("invalid task scope: %w", err)
	}
	assert.That(policy != nil, "parsed scope policy must not be nil")
	return &taskScope{raw: trimmed, policy: policy}, nil
}

// loadFileScope reads LANTERN_SCOPE_POLICY once. An error refuses each target.
func (m *Manager) loadFileScope() {
	assert.That(m != nil, "manager must not be nil")
	m.fileScope, m.fileScopeErr = guard.LoadScopePolicyFromEnv()
}

// trustedEndpoints lists the Lantern services that a tool can use in each scope.
func (m *Manager) trustedEndpoints() []string {
	assert.That(m != nil, "manager must not be nil")
	var out []string
	if u, err := url.Parse(m.ProxyAddr()); err == nil && u.Host != "" {
		out = append(out, u.Host)
	}
	if m.oast == nil {
		return out
	}
	out = append(out, m.oast.Addr())
	if u, err := url.Parse(m.oast.PublicURL()); err == nil && u.Hostname() != "" {
		out = append(out, u.Hostname())
	}
	if zone := strings.TrimSpace(os.Getenv("LANTERN_OAST_ZONE")); zone != "" {
		out = append(out, "*."+zone)
	}
	return out
}

// combinedScope joins the policy file with one task scope.
func (m *Manager) combinedScope(scope *taskScope) (*guard.ScopeEnforcer, error) {
	assert.That(m != nil, "manager must not be nil")
	if m.fileScopeErr != nil {
		return nil, m.fileScopeErr
	}
	var policy *guard.ScopeEnforcer
	if scope != nil {
		policy = scope.policy
	}
	return guard.CombineScopes(m.trustedEndpoints(), m.fileScope, policy), nil
}

// scopeForTask returns the scope of a task. A task that does not exist, or that
// has a scope that is not valid, refuses each target.
func (m *Manager) scopeForTask(taskID string) (*guard.ScopeEnforcer, error) {
	assert.That(m != nil, "manager must not be nil")
	task, ok := m.Task(taskID)
	if !ok {
		return nil, fmt.Errorf("task %q not found", taskID)
	}
	scope := task.scope.Load()
	if scope == nil {
		return nil, errors.New("the stored scope of the task is not valid")
	}
	task.scopeUsedAt.Store(time.Now().Unix())
	return m.combinedScope(scope)
}

// ScopeFor implements guard.ScopeSource. A retest uses the scope of the task that
// has the finding, and a chat uses the policy file.
func (m *Manager) ScopeFor(ctx context.Context) (*guard.ScopeEnforcer, error) {
	assert.That(ctx != nil, "context must not be nil")
	if id := agent.RunInfoFrom(ctx).TaskID; id > 0 {
		return m.scopeForTask(strconv.FormatInt(id, 10))
	}
	if conv := intercept.ConvIDFromContext(ctx); conv > 0 && m.pg != nil {
		id, err := m.pg.RetestTaskID(ctx, conv)
		if err != nil {
			return nil, fmt.Errorf("find the task of the retest: %w", err)
		}
		if id > 0 {
			return m.scopeForTask(strconv.FormatInt(id, 10))
		}
	}
	return m.combinedScope(nil)
}

// CheckProxyTarget is the scope check of the proxies and the asset probes. They
// do not know the task, so a target must be in the policy file or in the scope of
// a task that is active.
func (m *Manager) CheckProxyTarget(host string, port int) string {
	assert.That(m != nil, "manager must not be nil")
	now := time.Now()
	return m.checkSharedTarget(host, port, true, now)
}

// scopeActive reports if an agent can use the scope of the task now. A retest or
// a chat can use a completed task, and each tool call keeps its scope active.
func (t *Task) scopeActive(now time.Time) bool {
	assert.That(t != nil, "task must not be nil")
	if !isTerminalStatus(t.lifecycleSnapshot().Status) {
		return true
	}
	return now.Unix()-t.scopeUsedAt.Load() < int64(scopeActiveWindow/time.Second)
}

// checkSharedTarget checks a target against the policy file and the stored task
// scopes. With activeOnly, it uses only the scopes that are active at now.
func (m *Manager) checkSharedTarget(host string, port int, activeOnly bool, now time.Time) string {
	assert.That(m != nil, "manager must not be nil")
	base, err := m.combinedScope(nil)
	if err != nil {
		return "the scope policy file did not load: " + err.Error()
	}
	reason := base.CheckTarget(host, port)
	if reason == "" {
		return ""
	}
	for _, task := range m.List() {
		scope := task.scope.Load()
		if scope == nil || scope.policy == nil || (activeOnly && !task.scopeActive(now)) {
			continue
		}
		combined, cerr := m.combinedScope(scope)
		if cerr != nil {
			return cerr.Error()
		}
		if combined.CheckTarget(host, port) == "" {
			return ""
		}
	}
	return reason
}

// operatorTargets checks a request that the operator sends. The operator can
// replay the traffic of each stored task, also a completed one.
type operatorTargets struct{ m *Manager }

// CheckProxyTarget implements traffic.TargetChecker.
func (o operatorTargets) CheckProxyTarget(host string, port int) string {
	assert.That(o.m != nil, "manager must not be nil")
	return o.m.checkSharedTarget(host, port, false, time.Now())
}

// repeaterCheckScope refuses a Repeater target that is not in a stored scope.
func (s *Server) repeaterCheckScope(target *url.URL) error {
	assert.That(s != nil && target != nil, "server and target must not be nil")
	if s.m == nil {
		return nil
	}
	if reason := traffic.CheckRequestTarget(operatorTargets{s.m}, &http.Request{Method: http.MethodGet, URL: target}); reason != "" {
		return errors.New(reason)
	}
	return nil
}

// toolScope returns the scope for a custom tool call.
func (s *Server) toolScope(ctx context.Context) (*guard.ScopeEnforcer, error) {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	if s.m != nil {
		return s.m.ScopeFor(ctx)
	}
	return guard.LoadScopePolicyFromEnv()
}

// requireTaskScope refuses a task that has no allowed target.
func (s *Server) requireTaskScope(scope *taskScope) error {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	if scope == nil {
		return errors.New("the stored scope of the task is not valid")
	}
	combined, err := s.m.combinedScope(scope)
	if err != nil {
		return fmt.Errorf("the scope policy file did not load: %w", err)
	}
	if !combined.HasTargets() {
		return errNoTaskScope
	}
	return nil
}

// pauseTaskWithoutScope pauses a restored task that has no allowed target. The
// operator can set a scope and then resume the task.
func (s *Server) pauseTaskWithoutScope(ctx context.Context, t *Task) {
	assert.That(s != nil && t != nil, "server and task must not be nil")
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return
	}
	reason := s.requireTaskScope(t.scope.Load())
	if reason == nil {
		return
	}
	log.Printf("[scope] task %s is paused: %v", t.ID, reason)
	s.engine.Pause(t.ID, agent.AbortPausedOnReload)
	if err := s.m.ApplyTaskPauseOriginReason(ctx, t.ID, "paused_by_scope", false); err != nil {
		log.Printf("[scope] store the pause of task %s: %v", t.ID, err)
	}
}

// mcpCheckScopeOwner refuses a scope that names a target of a company that the
// access token does not permit.
func (s *Server) mcpCheckScopeOwner(ctx context.Context, token *db.APIToken, raw json.RawMessage) string {
	assert.That(s != nil && token != nil, "server and token must not be nil")
	if len(token.CompanyIDs) == 0 {
		return ""
	}
	policy, reason := mcpScopePolicy(raw)
	if reason != "" {
		return reason
	}
	cidrs, reason := s.mcpCheckScopeHosts(token, policy)
	if reason != "" {
		return reason
	}
	return s.mcpCheckScopeCIDRs(ctx, token, cidrs)
}

// mcpScopePolicy parses the requested scope. It returns a reason if the scope
// is not valid or names no host and no CIDR.
func mcpScopePolicy(raw json.RawMessage) (policy guard.ScopePolicy, reason string) {
	if _, err := parseTaskScope(string(raw)); err != nil {
		return policy, err.Error()
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &policy); err != nil {
			return policy, "invalid task scope: " + err.Error()
		}
	}
	if len(policy.AllowedHosts) == 0 && len(policy.AllowedCIDRs) == 0 {
		return policy, "this access token is restricted to companies; scope must name an allowed host or CIDR"
	}
	return policy, ""
}

// mcpCheckScopeHosts checks that a permitted company owns each named host. It
// returns the CIDRs of the scope, with one more CIDR for each IP host.
func (s *Server) mcpCheckScopeHosts(token *db.APIToken, policy guard.ScopePolicy) (cidrs []string, reason string) {
	assert.That(s != nil && s.m != nil && token != nil, "server manager and token must not be nil")
	cidrs = append([]string(nil), policy.AllowedCIDRs...)
	for _, host := range policy.AllowedHosts {
		if addr, err := netip.ParseAddr(host); err == nil {
			cidrs = append(cidrs, netip.PrefixFrom(addr, addr.BitLen()).String())
			continue
		}
		root, isApex := db.RootDomain(strings.TrimPrefix(host, "*."))
		assert.That(isApex || root != "", "a host below its root domain must have a root domain")
		owner, err := s.m.pg.Companies().ResolveCompany(root, "")
		if err != nil {
			return nil, "company scope check failed: " + err.Error()
		}
		if owner == nil || !mcpCompanyAllowed(token, *owner) {
			return nil, fmt.Sprintf("scope host %s is outside the companies allowed for this access token", host)
		}
	}
	return cidrs, ""
}

// mcpCheckScopeCIDRs checks that the permitted companies own each CIDR.
func (s *Server) mcpCheckScopeCIDRs(ctx context.Context, token *db.APIToken, cidrs []string) string {
	assert.That(s != nil && s.m != nil && token != nil, "server manager and token must not be nil")
	for _, cidr := range cidrs {
		owned, err := s.m.pg.Companies().OwnsPrefix(ctx, cidr, token.CompanyIDs)
		if err != nil {
			return "company scope check failed: " + err.Error()
		}
		if !owned {
			return fmt.Sprintf("scope range %s is outside the companies allowed for this access token", cidr)
		}
	}
	return ""
}

// inheritedScope returns the scope for a task that an agent creates. An agent
// cannot write a scope. It can only use one that an operator approved.
func (s *Server) inheritedScope(parentRef string, sourceIDs []int64) string {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	candidates := []string{parentRef}
	for _, id := range sourceIDs {
		candidates = append(candidates, strconv.FormatInt(id, 10))
	}
	for _, id := range candidates {
		if task, ok := s.m.Task(id); ok {
			if scope := task.scope.Load(); scope != nil && scope.raw != "" {
				return scope.raw
			}
		}
	}
	return ""
}

// getTaskScope writes the scope of a task.
func (s *Server) getTaskScope(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": task.ID, "scope": taskScopeJSON(task)})
}

// setTaskScope replaces the scope of a task. The next tool call uses it.
func (s *Server) setTaskScope(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	// parseTaskScope adds the defaults of the contract to the raw policy.
	var raw json.RawMessage
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ScopePolicy", &raw); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	scope, err := parseTaskScope(string(raw))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if scopeErr := s.requireTaskScope(scope); scopeErr != nil {
		writeErr(w, http.StatusBadRequest, scopeErr.Error())
		return
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if storeErr := s.m.pg.SetTaskScopePolicy(r.Context(), id, scope.raw); storeErr != nil {
		writeErr(w, http.StatusInternalServerError, storeErr.Error())
		return
	}
	task.scope.Store(scope)
	s.auditLog("task_scope_changed", r, http.StatusOK, task.ID)
	writeJSON(w, http.StatusOK, map[string]any{"task_id": task.ID, "scope": taskScopeJSON(task)})
}

// taskScopeJSON returns the stored scope of the task, or nil if it has none.
func taskScopeJSON(task *Task) json.RawMessage {
	assert.That(task != nil, "task must not be nil")
	if scope := task.scope.Load(); scope != nil && scope.raw != "" {
		return json.RawMessage(scope.raw)
	}
	return nil
}
