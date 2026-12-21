package authz

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	defaultACPTimeout = 5 * time.Second
	maxAPILen         = 63
)

// ACPConfig configures the ACP checks of /mcp.
type ACPConfig struct {
	JWKSURL     string
	Issuer      string
	Audience    string
	KetoReadURL string
	// API is the name of Lantern in the ACP catalog. The default is "lantern".
	API        string
	HTTPClient *http.Client
}

// ACP checks the Oathkeeper JWT of a /mcp request and asks keto-cue for each
// tool: acp/mcp_tool:<env>:<api>/<tool>#invoke for the subject set
// acp/agent:<act.sub>. ACP also checks that the Delegator has the capability.
type ACP struct {
	verifier *Verifier
	keto     *Keto
	api      string
}

// NewACP checks the configuration and returns an ACP.
func NewACP(cfg ACPConfig) (*ACP, error) {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaultACPTimeout}
	}
	api := strings.TrimSpace(cfg.API)
	if api == "" {
		api = "lantern"
	}
	if len(api) > maxAPILen || strings.ContainsAny(api, ":#@/ ") {
		return nil, errors.New("acp: the API name must not have ':', '#', '@', '/' or a space")
	}
	verifier, err := NewVerifier(strings.TrimSpace(cfg.JWKSURL), strings.TrimSpace(cfg.Issuer), strings.TrimSpace(cfg.Audience), hc)
	if err != nil {
		return nil, err
	}
	keto, err := NewKeto(cfg.KetoReadURL, hc)
	if err != nil {
		return nil, err
	}
	assert.That(verifier != nil && keto != nil, "verifier and client must be set")
	assert.That(api != "" && len(api) <= maxAPILen, "the API name must be set")
	return &ACP{verifier: verifier, keto: keto, api: api}, nil
}

// Authenticate checks the bearer token and returns the Delegator and the Agent.
func (a *ACP) Authenticate(ctx context.Context, bearer string, now time.Time) (Principal, error) {
	assert.That(a != nil && ctx != nil, "ACP and context must not be nil")
	c, err := a.verifier.Verify(ctx, strings.TrimSpace(bearer), now)
	if err != nil {
		return Principal{}, err
	}
	p := Principal{Delegator: c.Subject, Actor: c.Act.Sub, Env: c.Env, Mode: ModeACP}
	assert.That(p.Delegator != "" && p.Actor != "", "a valid token must name the Delegator and the Agent")
	return p, nil
}

// CanInvoke asks keto-cue whether the Agent of p may call tool. An error means
// that the answer is not known: the caller must refuse the call.
func (a *ACP) CanInvoke(ctx context.Context, p Principal, tool string) (bool, error) {
	assert.That(a != nil && ctx != nil, "ACP and context must not be nil")
	if p.Mode != ModeACP || !ValidAgentID(p.Actor) || p.Env == "" || tool == "" {
		return false, errors.New("acp: the caller has no ACP identity")
	}
	t := Tuple{
		Namespace: "acp/mcp_tool", Object: p.Env + ":" + a.api + "/" + tool, Relation: "invoke",
		SubjectNamespace: "acp/agent", SubjectObject: p.Actor,
	}
	assert.That(strings.HasPrefix(t.Object, p.Env+":"), "the object must start with the environment")
	return a.keto.Check(ctx, t)
}
