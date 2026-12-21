package agent

import (
	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/webfetch"
)

// newAgentSession installs guarded Bash, configurable WebFetch, and untrusted
// output wrappers on all tools before agentcore builds the session.
func newAgentSession(opts agentcore.Options) *agentcore.Session {
	if opts.Tools == nil {
		opts.Tools = guardedDefaultTools()
	} else {
		opts.Tools = append([]actool.CoreTool{}, opts.Tools...)
	}
	if opts.EnableWebFetch {
		opts.EnableWebFetch = false
		opts.Tools = append(opts.Tools, webfetch.New(actool.WebFetchConfig{
			Proxy:       opts.WebFetchProxy,
			CACert:      opts.WebFetchCACert,
			InsecureTLS: opts.WebFetchInsecureTLS,
		}))
	}
	for i, t := range opts.Tools {
		opts.Tools[i] = guardPanic(t)
	}
	sess := agentcore.NewSession(opts)
	assert.That(sess != nil, "created agent session must not be nil")
	assert.That(!opts.EnableWebFetch, "SDK default WebFetch must stay disabled")
	return sess
}
