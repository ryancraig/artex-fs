// Package authz holds the identity of a caller and the ACP checks for /mcp.
package authz

import (
	"context"

	"github.com/infrashift/lantern/internal/assert"
)

// Mode selects how /mcp authenticates a caller. /api always uses the local
// operator login.
type Mode string

const (
	// ModeStandalone uses the access tokens of Lantern on /mcp.
	ModeStandalone Mode = "standalone"
	// ModeACP uses the Oathkeeper JWT and keto-cue checks on /mcp.
	ModeACP Mode = "acp"
)

// Principal identifies the caller. With ACP, the Delegator is the person and
// the Actor is the Agent that acts for that person.
type Principal struct {
	Delegator string
	Actor     string
	Env       string
	Mode      Mode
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
