package oast

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxToolBody      = 8 << 10
	defaultPollLimit = 20
)

// Tools exposes the OAST fabric to agents. oast_token mints a callback token
// for the current task; oast_poll returns callbacks already received for it.
// Poll calls never change state, so a repeated poll is safe.
func (o *OAST) Tools() []actool.CoreTool {
	assert.That(o != nil, "OAST receiver must not be nil")
	tools := []actool.CoreTool{o.mintTool(), o.pollTool()}
	assert.That(len(tools) == 2, "OAST must expose exactly two tools")
	return tools
}

func allowOASTTool(context.Context, json.RawMessage, permission.Context) permission.Decision {
	assert.That(maxToolBody > 0, "maxToolBody must be positive")
	return permission.Allowed()
}

func oastToolReadOnly(json.RawMessage) bool {
	assert.That(maxToolBody > 0, "maxToolBody must be positive")
	return true
}

func oastToolMutates(json.RawMessage) bool {
	assert.That(maxToolBody > 0, "maxToolBody must be positive")
	return false
}

func oastToolConcurrent(json.RawMessage) bool {
	assert.That(defaultPollLimit > 0, "defaultPollLimit must be positive")
	return true
}

func (o *OAST) mintTool() actool.CoreTool {
	assert.That(o != nil, "OAST receiver must not be nil")
	tool := actool.Build(actool.Spec{
		Name: "oast_token",
		Description: "Mint a unique out-of-band callback token for the current task. Inject the returned " +
			"callback_url (or callback_host when present) into a payload that makes the target issue an " +
			"HTTP request — blind SSRF, XXE, blind SQLi/RCE that supports HTTP exfiltration. Then call " +
			"oast_poll with the token to check for interactions. The token is bound to this task and " +
			"expires; unknown or expired callbacks are not recorded.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"label": map[string]any{"type": "string", "description": "optional note describing where the token will be injected"},
				"ttl_minutes": map[string]any{
					"type":        "integer",
					"description": "token lifetime in minutes, default 60, maximum 1440",
				},
			},
		},
		ReadOnly:    oastToolMutates,
		Concurrent:  oastToolConcurrent,
		Permissions: allowOASTTool,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			assert.That(ctx != nil, "mint tool context must not be nil")
			return o.runMint(ctx, in), nil
		},
	})
	assert.That(tool.Name() == "oast_token", "mint tool name must be oast_token")
	return tool
}

func (o *OAST) runMint(ctx context.Context, in json.RawMessage) actool.Result {
	assert.That(o != nil, "OAST receiver must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	var a struct {
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(fmt.Sprintf("decode arguments: %v", err))
	}
	ttl := time.Duration(a.TTLMinutes) * time.Minute
	if a.TTLMinutes <= 0 {
		ttl = defaultTTL
	}
	taskID := agent.RunInfoFrom(ctx).TaskID
	tok, err := o.Mint(taskID, a.Label, ttl)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	return actool.Text(marshal(tok))
}

func (o *OAST) pollTool() actool.CoreTool {
	assert.That(o != nil, "OAST receiver must not be nil")
	tool := actool.Build(actool.Spec{
		Name: "oast_poll",
		Description: "List out-of-band callbacks already received for a token minted by oast_token. " +
			"Read-only and safe to repeat: pass the previous next_after_id to fetch only new callbacks. " +
			"An interaction proves the target made the request; correlate it with the injected payload " +
			"before recording a fact or finding. Callback bodies are previews, capped at 8 KiB.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"token":    map[string]any{"type": "string", "description": "token returned by oast_token"},
				"after_id": map[string]any{"type": "integer", "description": "return interactions with id greater than this; use next_after_id from the previous poll"},
				"limit":    map[string]any{"type": "integer", "description": "maximum interactions to return, default 20, max 100"},
			},
			"required": []any{"token"},
		},
		ReadOnly:    oastToolReadOnly,
		Concurrent:  oastToolConcurrent,
		Permissions: allowOASTTool,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			assert.That(ctx != nil, "poll tool context must not be nil")
			return o.runPoll(ctx, in), nil
		},
	})
	assert.That(tool.Name() == "oast_poll", "poll tool name must be oast_poll")
	return tool
}

func (o *OAST) runPoll(ctx context.Context, in json.RawMessage) actool.Result {
	assert.That(o != nil, "OAST receiver must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	var a struct {
		Token   string `json:"token"`
		AfterID int64  `json:"after_id"`
		Limit   int    `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(fmt.Sprintf("decode arguments: %v", err))
	}
	if a.Limit <= 0 {
		a.Limit = defaultPollLimit
	}
	taskID := agent.RunInfoFrom(ctx).TaskID
	items, err := o.Poll(taskID, strings.TrimSpace(a.Token), a.AfterID, a.Limit)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	return actool.Text(formatPollResult(a.Token, a.AfterID, items))
}

func formatPollResult(token string, afterID int64, items []db.OASTInteraction) string {
	assert.That(maxToolBody > 0, "maxToolBody must be positive")
	type view struct {
		db.OASTInteraction
		BodyTruncated bool `json:"body_truncated,omitempty"`
	}
	out := make([]view, 0, len(items))
	next := afterID
	for _, item := range items {
		v := view{OASTInteraction: item}
		if len(v.Body) > maxToolBody {
			v.Body = truncateUTF8(v.Body, maxToolBody)
			v.BodyTruncated = true
		}
		out = append(out, v)
		if item.ID > next {
			next = item.ID
		}
	}
	assert.That(len(out) == len(items), "formatted interaction count must match input")
	return marshal(map[string]any{
		"token":         token,
		"interactions":  out,
		"count":         len(out),
		"next_after_id": next,
	})
}

// SeedToolMetas returns OAST tools on a zero receiver to populate the tool catalog.
// Callers must use only the returned metadata and never call them.
func SeedToolMetas() []actool.CoreTool {
	tools := (&OAST{}).Tools()
	assert.That(len(tools) == 2, "SeedToolMetas must return two tools")
	assert.That(tools[0] != nil && tools[1] != nil, "SeedToolMetas entries must not be nil")
	return tools
}

func marshal(v any) string {
	assert.That(v != nil, "marshal value must not be nil")
	b, err := json.Marshal(v)
	if err != nil {
		return `{"error":"encode result"}`
	}
	out := string(b)
	assert.That(out != "", "marshaled JSON must not be empty")
	return out
}
