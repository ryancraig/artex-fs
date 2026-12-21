package agent

import (
	"context"
	"encoding/json"
	"fmt"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

func intelligenceEnabled(ctx context.Context) bool {
	assert.That(ctx != nil, "context must not be nil")
	return RuntimeHooksFrom(ctx).IntelligenceEnabled()
}

func intelligenceSchema() map[string]any {
	out := obj(map[string]any{
		"kind":       map[string]any{"type": "string", "enum": []string{"credential", "lead", "sensitive_data"}},
		"title":      str("Short title; must not contain the raw text of passwords, tokens or sensitive data"),
		"content":    str("The information actually obtained. For credentials, store the account/password/token etc. as a JSON string; for sensitive data give only a few samples, the count and the file location - pasting a whole database is forbidden"),
		"evidence":   str("Real source: the command/request/response/file location and the key observation; fabrication is forbidden"),
		"confidence": map[string]any{"type": "string", "enum": []string{"observed", "inferred"}},
		"status":     str("Credential: unverified/verified/invalid; lead: pending/in_progress/dismissed/converted; sensitive data: suspected/confirmed/dismissed. Defaults conservatively when omitted; verified requires evidence of a real successful authentication"),
		"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
	}, "kind", "title", "content", "evidence", "confidence")
	assert.That(out != nil, "intelligence schema must not be nil")
	assert.That(out["type"] == "object", "intelligence schema must be an object")
	return out
}

func (t *ToolSet) saveIntelligence(ctx context.Context, nodeID int64, in db.IntelligenceInput) (int64, error) {
	assert.That(t != nil && ctx != nil, "tool set and context required")
	hooks := RuntimeHooksFrom(ctx)
	if !hooks.IntelligenceEnabled() {
		return 0, fmt.Errorf("automatic task intelligence recording is disabled")
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID = RunInfoFrom(ctx).TaskID
	}
	if taskID <= 0 {
		return 0, fmt.Errorf("task intelligence requires the current task context")
	}
	if nodeID <= 0 {
		nodeID = t.ownerNode
	}
	if nodeID <= 0 {
		nodeID = RunInfoFrom(ctx).IntentID
	}
	id, err := hooks.IntelligenceRecord(ctx, taskID, nodeID, t.worker, in)
	if err == nil {
		t.writes.Intelligence++
	}
	assert.That(taskID > 0, "intelligence save requires positive task ID")
	return id, err
}

func (t *ToolSet) recordIntelligence() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := writeTool("record_intelligence", "Record credentials, important leads or sensitive data actually obtained in the current task. The task and the execution source are bound by the system; discovering a credential does not mean it has been verified. Duplicate records are deduplicated. insert_assets.auth already registers credentials automatically, so there is no need to call this again for them.", intelligenceSchema(), recordIntelligenceRunner{ts: t})
	assert.That(tool != nil, "record_intelligence tool must not be nil")
	return tool
}

type recordIntelligenceRunner struct{ ts *ToolSet }

func (r recordIntelligenceRunner) Run(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil && ctx != nil, "tool set and context required")
	var in db.IntelligenceInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return toolErr("invalid intelligence arguments")
	}
	id, err := r.ts.saveIntelligence(ctx, 0, in)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(id >= 0, "recorded intelligence ID must be non-negative")
	return actool.Text(fmt.Sprintf("intelligence recorded: %d", id)), nil
}

func intelligenceWorkflow(ctx context.Context, tools []actool.CoreTool) (outTools []actool.CoreTool, guidance string) {
	assert.That(ctx != nil, "context must not be nil")
	enabled := intelligenceEnabled(ctx) && RunInfoFrom(ctx).TaskID > 0
	out := make([]actool.CoreTool, 0, len(tools))
	hasRecord := false
	hasFact := false
	for _, tool := range tools {
		if tool.Name() == "record_intelligence" {
			if !enabled {
				continue
			}
			hasRecord = true
		}
		if tool.Name() == "record_fact" {
			var attached bool
			tool, attached = applyIntelligenceFactSchema(tool, enabled)
			hasFact = hasFact || attached
		}
		out = append(out, tool)
	}
	guide := ""
	if enabled && (hasRecord || hasFact) {
		guide = "\n\n**Task intelligence recording is enabled**: when you discover credentials, leads worth following up or real sensitive data, write them back in structured form immediately, without waiting for the user to ask; check for omissions before finishing. record_fact can carry an intelligence array to write them back together, supported on every fact / every element of a batch facts call; to record on its own use record_intelligence (if available). insert_assets.auth is already registered automatically by the backend, so do not call it again. Record only new, valuable information; ordinary fingerprints/port states remain facts only. title must not contain the raw secret; the body carries the actual content and the source. Credentials are unverified by default and are marked verified only after a real successful authentication; inferences must be inferred; for sensitive data write the type, the count, a few samples and the file location, and do not paste a whole database."
	}
	assert.That(len(out) <= len(tools), "intelligence workflow output cannot exceed input")
	return out, guide
}

func applyIntelligenceFactSchema(tool actool.CoreTool, enabled bool) (actool.CoreTool, bool) {
	assert.That(tool != nil, "record_fact tool must not be nil")
	raw, err := json.Marshal(tool.InputSchema())
	if err != nil {
		return tool, false
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		return tool, false
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok || props == nil {
		return DecorateTool(tool, tool.Description(), schema), false
	}
	delete(props, "intelligence")
	attached := false
	if enabled {
		props["intelligence"] = map[string]any{
			"type":        "array",
			"maxItems":    20,
			"description": "Write intelligence back together with the fact in one call; the fields are the same as record_intelligence; there is no need to call that tool separately",
			"items":       intelligenceSchema(),
		}
		attached = true
	}
	out := DecorateTool(tool, tool.Description(), schema)
	assert.That(out != nil, "decorated record_fact tool must not be nil")
	return out, attached
}
