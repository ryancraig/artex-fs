// Package authz defines caller identity and permission ports for ARTEX-FS.
package authz

import (
	"context"

	"github.com/ryancraig/lantern/internal/assert"
)

// Mode selects the active authentication mechanism.
type Mode string

const (
	// ModeStandalone uses local Bearer JWT and scoped API tokens.
	ModeStandalone Mode = "standalone"
	// ModeACP uses Oathkeeper-signed JWTs and keto-cue permission checks.
	ModeACP Mode = "acp"
)

// Action names one ARTEX-FS operation checked by an Authorizer.
type Action string

const (
	// ActionTaskRead reads task status, graph, and activity.
	ActionTaskRead Action = "read_task"
	// ActionTaskCreate starts a new security test task.
	ActionTaskCreate Action = "spawn_task"
	// ActionTaskControl pauses, resumes, or steers a task.
	ActionTaskControl Action = "control_task"
	// ActionFindingsRead lists or inspects findings.
	ActionFindingsRead Action = "read_findings"
	// ActionFindingsExport exports SARIF, PentestReport, Markdown, or CSV.
	ActionFindingsExport Action = "export_sarif"
	// ActionInterceptDecide approves or denies a pending intercept prompt.
	ActionInterceptDecide Action = "approve_intercept"
	// ActionEngagementAuth reads or updates target auth records.
	ActionEngagementAuth Action = "manage_engagement_auth"
	// ActionUnsafeAdmin invokes privileged host or backup operations.
	ActionUnsafeAdmin Action = "unsafe_admin"
)

// Principal identifies the caller and optional delegated AI agent.
type Principal struct {
	Delegator string
	Actor     string
	SessionID string
	Mode      Mode
	Scopes    []string
}

// Authenticator verifies an inbound bearer token and returns a Principal.
type Authenticator interface {
	Authenticate(ctx context.Context, bearer string) (Principal, error)
}

// Authorizer checks whether a Principal may execute an Action on object.
type Authorizer interface {
	Allowed(ctx context.Context, p Principal, action Action, object string) (bool, error)
}

type principalCtxKey struct{}

// WithPrincipal attaches p to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(p.Mode != "", "principal mode must not be empty")
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFromContext returns the Principal attached to ctx, if any.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	assert.That(ctx != nil, "context must not be nil")
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	assert.That(!ok || p.Mode != "", "stored principal must have a mode")
	return p, ok
}
