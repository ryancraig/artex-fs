package server

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/authz"
	"github.com/infrashift/lantern/report"
)

// This file connects /mcp to ACP (ADR-0013). With LANTERN_AUTH_MODE=acp,
// /mcp accepts only the JWT that Oathkeeper signs. keto-cue then decides each
// tool for the Agent: tools/list shows only the permitted tools, and
// tools/call refuses the others. A fault of ACP or keto-cue refuses the call.
// The access tokens of Lantern do not work in this mode. /api does not change.

// rpcForbidden is the JSON-RPC code for a tool that the Agent may not call.
// It is the same code that the MCP server of ACP uses.
const rpcForbidden = -32001

// mcpACPAuth checks ACP identities. *authz.ACP implements it.
type mcpACPAuth interface {
	Authenticate(ctx context.Context, bearer string, now time.Time) (authz.Principal, error)
	CanInvoke(ctx context.Context, p authz.Principal, tool string) (bool, error)
}

// authenticateMCPACP checks the Oathkeeper JWT. It returns a context with the
// principal and a caller token. A non-empty message means reject.
func (s *Server) authenticateMCPACP(r *http.Request) (context.Context, *db.APIToken, string) {
	assert.That(s != nil && s.mcpACP != nil, "ACP mode needs the ACP checks")
	assert.That(r != nil, "request must not be nil")
	bearer := mcpBearerToken(r)
	if bearer == "" {
		return nil, nil, "missing access token: send Authorization: Bearer <Oathkeeper JWT>"
	}
	if strings.HasPrefix(bearer, db.APITokenPrefix) {
		return nil, nil, "Lantern access tokens do not work in ACP mode: call /mcp through Oathkeeper"
	}
	p, err := s.mcpACP.Authenticate(r.Context(), bearer, time.Now())
	if err != nil {
		log.Printf("[mcp-server] ACP token refused: %v", err)
		return nil, nil, "invalid or expired ACP token"
	}
	return authz.WithPrincipal(r.Context(), p), acpCallerToken(p), ""
}

// acpCallerToken is the caller token of an ACP Agent. It has each scope,
// because keto-cue decides each tool. It has no database row (ID 0), no
// company limit and no quota of its own. ACP sets the limits of the Agent.
func acpCallerToken(p authz.Principal) *db.APIToken {
	assert.That(p.Mode == authz.ModeACP, "only an ACP principal gets an ACP caller token")
	t := &db.APIToken{
		Name:   "acp agent " + p.Actor,
		Scopes: []string{db.APIScopeRead, db.APIScopeTaskCreate, db.APIScopeTaskControl},
	}
	assert.That(t.ID == 0, "an ACP caller token has no database row")
	return t
}

// mcpToolPermitted asks keto-cue whether the Agent in ctx may call tool. In
// standalone mode it always permits, because the token scopes apply.
func (s *Server) mcpToolPermitted(ctx context.Context, tool string) (bool, error) {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	if s.mcpACP == nil {
		return true, nil
	}
	assert.That(tool != "", "a permission check needs a tool name")
	p, ok := authz.PrincipalFromContext(ctx)
	if !ok || p.Mode != authz.ModeACP {
		return false, errNoACPPrincipal
	}
	allowed, err := s.mcpACP.CanInvoke(ctx, p, tool)
	decision := "deny"
	switch {
	case err != nil:
		decision = "error"
	case allowed:
		decision = "allow"
	}
	log.Printf("[mcp-server] acp decision tool=%s decision=%s delegator=%q agent=%q env=%s", tool, decision, p.Delegator, p.Actor, p.Env)
	return allowed && err == nil, err
}

// mcpAttribution returns the Delegator and the Agent in ctx, or empty text.
func mcpAttribution(ctx context.Context) (delegator, agent string) {
	assert.That(ctx != nil, "context must not be nil")
	p, ok := authz.PrincipalFromContext(ctx)
	if !ok || p.Mode != authz.ModeACP {
		return "", ""
	}
	assert.That(p.Actor != "", "an ACP principal names its Agent")
	return p.Delegator, p.Actor
}

// taskAttribution returns the ACP identity that started t, or nil. A report
// names who started the test, not who exports the report.
func taskAttribution(t *Task) *report.ActorAttribution {
	if t == nil || (t.Delegator == "" && t.Agent == "") {
		return nil
	}
	a := &report.ActorAttribution{Delegator: t.Delegator, Actor: t.Agent}
	assert.That(a.Delegator == t.Delegator && a.Actor == t.Agent, "the result must copy the task")
	assert.That(a.Delegator != "" || a.Actor != "", "the result must name somebody")
	return a
}

// exportAttribution returns the ACP identity that started the task with
// taskID. It returns nil for an export of no task or of a task without ACP.
func (s *Server) exportAttribution(taskID string) *report.ActorAttribution {
	assert.That(s != nil && s.m != nil, "server and manager must not be nil")
	if taskID == "" {
		return nil
	}
	t, ok := s.m.Task(taskID)
	if !ok {
		return nil
	}
	assert.That(t != nil, "a task that the manager finds must not be nil")
	return taskAttribution(t)
}

const errNoACPPrincipal authz.SentinelError = "acp: the request has no ACP identity"
