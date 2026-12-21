package agent

import (
	"bytes"
	"context"
	"text/template"
	"time"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/untrusted"
)

const opsecPromptBlock = `[OPSEC rules (hard constraints, second only to the authorized scope and the task's operation constraints)]

- Reuse existing traffic, browser sessions and verified evidence first; when something can be done through traffic_search/traffic_get or the browser, do not repeat a direct request.
- Every interaction with the target must go through the platform-configured recording proxy or the browser tools, so that requests are traceable.
- Do not access the target directly with the default request headers of tools such as bare curl, urllib or requests. Prefer reusing the request characteristics found in the target's existing traffic, such as User-Agent, Accept, Referer and Cookie; the default UA of the platform HTTP tools and collection templates is supplied by the system's randomization policy, redirects and retries of the same request must stay consistent, and an explicitly configured UA takes precedence.
- Do not bypass certificate verification with -k, --ignore-https-errors, verify=False or similar; when the platform proxy CA is configured, verify normally.
- No bulk concurrency, fast loops, unrestrained retries, port sweeps, directory brute-forcing or large-scale scanning; on rate limiting, a CAPTCHA, a WAF or an abnormal response, stop the current direction immediately, and do not continue it by switching the UA.
- OPSEC does not widen the authorized scope; when a target, host, port, path or account is not within the authorized scope, it must not be accessed.
- Whether requests and responses are recorded is the responsibility of the platform proxy and the browser; do not additionally copy full request headers, cookies or response bodies.`

// PlannerVars holds template variables for the planner system prompt.
type PlannerVars struct{ Goal, Scope, AssetSummary, DataDir, Now string }

// WorkerVars holds template variables for the worker system prompt.
type WorkerVars struct{ ProxyAddr, WorkerName, DataDir, Now string }

// MainVars holds template variables for the main agent system prompt.
type MainVars struct{ Goal, AssetSummary, FindingsSummary, DataDir, Now string }

// GoalsVars holds template variables for the goal decomposer system prompt.
type GoalsVars struct{ EngagementDescription, DataDir, Now string }

// nowStr returns the UTC hour-rounded timestamp for the {{.Now}} prompt variable.
// Hour granularity keeps the prompt prefix stable across turns for cache hits.
func nowStr() string {
	out := time.Now().UTC().Format("2006-01-02 15:00 UTC")
	assert.That(out != "", "formatted UTC timestamp must not be empty")
	assert.That(len(out) == len("2006-01-02 15:00 UTC"), "UTC timestamp length mismatch")
	return out
}

// renderSystem renders the system prompt body for agentKey.
// Stored prompt overrides replace def, and render failures fall back to def.
func renderSystem(ctx context.Context, agentKey, def string, vars any) string {
	assert.That(def != "", "default prompt template must not be empty")
	hooks := RuntimeHooksFrom(ctx)
	tmpl := def
	if t, ok := hooks.PromptOverride(agentKey); ok && t != "" {
		tmpl = t
	}
	tail := "\n\n" + untrusted.SystemPromptBoundary()
	if hooks.OpsecEnabled() {
		tail += "\n\n" + opsecPromptBlock
	}
	if out, err := renderTmpl(tmpl, vars); err == nil {
		assert.That(tail != "", "prompt safety tail must not be empty")
		return out + tail
	}
	// Stored template failed to render; fall back to the built-in default template.
	if out, err := renderTmpl(def, vars); err == nil {
		return out + tail
	}
	return def + tail
}

func renderTmpl(tmpl string, vars any) (string, error) {
	assert.That(tmpl != "", "template text must not be empty")
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	out := b.String()
	assert.That(b.Len() == len(out), "rendered template byte count mismatch")
	return out, nil
}
