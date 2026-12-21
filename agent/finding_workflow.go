package agent

import (
	"context"
	"encoding/json"
	"fmt"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const findingIDGuidance = "\n\n**Finding ID conventions**: finding_id is the standalone finding record ID; finding_node_id is the exploration node ID. The id in list_findings / list_task_findings / node_detail / get_task_node_detail remains the exploration node ID; read the standalone number from the finding_id in the same result. get_finding_traffic / bind_finding_traffic use the standalone finding_id. The finding_id parameter of the legacy update_finding_report still takes finding_node_id. Do not use the number on the first line of report_finding for the evidence tools, and do not guess other numbers after hitting an ID error."

func findingTrafficBindingEnabled(ctx context.Context) bool {
	assert.That(ctx != nil, "context must not be nil")
	return RuntimeHooksFrom(ctx).FindingTrafficBindingEnabled()
}

// findingWorkflowTools applies traffic-binding visibility and prompt text after ResolveTools.
func findingWorkflowTools(ctx context.Context, agentKey string, tools []actool.CoreTool) (outTools []actool.CoreTool, guide string) {
	if !findingTrafficBindingEnabled(ctx) {
		return stripFindingTrafficTools(agentKey, tools), ""
	}
	out, has := decorateFindingTrafficTools(tools)
	guidance := buildFindingTrafficGuidance(has)
	assert.That(len(out) == len(tools), "decorated tool count must match input")
	assert.That(has != nil, "tool presence map must not be nil")
	return out, guidance
}

func stripFindingTrafficTools(agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if tool.Name() == "bind_finding_traffic" {
			continue
		}
		if agentKey == "reporter" && isTrafficReadTool(tool.Name()) {
			continue
		}
		switch tool.Name() {
		case "report_finding", "add_hint", "add_task_hint":
			tool = stripToolTrafficSchema(tool)
		}
		out = append(out, tool)
	}
	assert.That(len(out) <= len(tools), "stripped tool list cannot exceed input")
	assert.That(out != nil, "stripped tool slice must not be nil")
	return out
}

func isTrafficReadTool(name string) bool {
	match := name == "traffic_search" || name == "traffic_get" || name == "traffic_blob"
	assert.That(name != "" || !match, "empty tool name cannot match traffic read tool")
	return match
}

func stripToolTrafficSchema(tool actool.CoreTool) actool.CoreTool {
	assert.That(tool != nil, "tool must not be nil")
	raw, err := json.Marshal(tool.InputSchema())
	if err != nil {
		return tool
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		return tool
	}
	stripTrafficParameters(schema)
	out := DecorateTool(tool, tool.Description(), schema)
	assert.That(out != nil, "decorated tool must not be nil")
	return out
}

func decorateFindingTrafficTools(tools []actool.CoreTool) (decorated []actool.CoreTool, names map[string]bool) {
	out := append([]actool.CoreTool(nil), tools...)
	has := make(map[string]bool, len(out))
	for i, tool := range out {
		has[tool.Name()] = true
		note := findingTrafficToolNote(tool.Name())
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	assert.That(len(out) == len(tools), "decorated tool list length mismatch")
	assert.That(len(has) <= len(tools), "tool set size cannot exceed tool list")
	return out, has
}

func findingTrafficToolNote(name string) string {
	switch name {
	case "report_finding":
		return "\nBy default the report Agent checks and binds traffic before writing the report. The reporter keeps the verification commands, the key output, and any real traffic IDs it already has together with their purpose in evidence, so that the report Agent can verify them against the execution record; there is no need to look up extra captures just for binding. Explicit immediate binding remains supported: traffic_refs or evidence_hint_id can submit verified references, the latter reading the structured references of the specified hint of this task; if either is invalid, the whole report call fails. TCP / no-capture cases do not need these optional parameters. The returned finding_id and finding_node_id denote the standalone record and the exploration node respectively."
	case "add_hint", "add_task_hint":
		return "\nWhen handing over a confirmed vulnerability, keep the ID, purpose, note and order of the verified traffic in the traffic_refs of the corresponding hint (at the top level for a single hint, in the matching hints element for a batch), and state in text the specific vulnerability it proves. The caller must not hand over text only and discard existing traffic references. Unverified candidates must not be passed on as evidence."
	case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
		return findingIDGuidance
	default:
		assert.That(name != "report_finding", "report_finding must return a note")
		return ""
	}
}

func buildFindingTrafficGuidance(has map[string]bool) string {
	assert.That(has != nil, "tool presence map must not be nil")
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**Traffic evidence handover (optional)**: by default, automatic binding is done by the report Agent after the finding is stored and before the report is written. The reporter should keep the verification commands, the key output, and any real traffic IDs it already has together with their purpose in evidence, and include intent_id within a task, so that the report Agent can trace it back; there is no need to look up extra captures just for binding. When Auto / the Planner reports on someone's behalf, do not discard the references the executor already has. add_hint / add_task_hint can hand over via traffic_refs; explicit immediate binding remains compatible with report_finding's traffic_refs / evidence_hint_id. For TCP or no-capture cases record the finding normally; do not guess IDs, and do not repeat probes merely to obtain a capture."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\nWhen a platform conversation has no task context, do not call report_finding directly; hand over to the existing corresponding task via add_task_hint, let the task's Agent record it, and check the result with list_task_findings."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\nBefore judging a goal complete, first finish reporting/handing over the evidence already in hand. Do not end the task or cancel the Worker merely because the textual finding has been recorded while the evidence handover is still incomplete; a no-capture case does not require waiting or forcing a capture."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**Automatic traffic association before reporting (enabled)**: you are responsible for checking and binding traffic for the finding that triggered this run, and then writing the report. First obtain the explicit finding_id and finding_node_id from the JSON returned by report_finding or from get_task_node_detail / list_task_findings. Read the finding details, the execution record of the corresponding intent and the existing evidence list, preferring the real IDs handed over by the reporter. If this verification was over HTTP and the traffic tools are available, filter candidates with traffic_search, then verify one by one with traffic_get that the request/response really supports this vulnerability; domain and time are only for filtering and do not prove ownership. Associate the confirmed evidence in reproduction order with bind_finding_traffic(finding_id, traffic_refs), choosing baseline / proof / verification / supporting and stating the purpose. Operate only on this finding; do not create the finding again or re-probe the target. After binding succeeds, call get_finding_traffic again to get the latest version, read the bodies you need, and then pass the version you actually read as evidence_version to update_finding_report (whose finding_id parameter still takes finding_node_id). Existing bindings need not be appended again. For TCP, when nothing was captured, when the tools are unavailable or when there is no exact match, skip automatic binding, write the report normally from the textual/command evidence and explain why; do not guess in order to fill in traffic. Do not claim success when binding fails; keep the existing evidence and explain in the report why nothing was bound."
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += "\n\n**Traffic ID convention**: the traffic ID shown/copied on the traffic page is the id returned by traffic_search, and is also the raw string used by traffic_get(id) and traffic_refs[].traffic_id. It is not a list row number and does not change with pagination, sorting or filtering. When the user hands over a full ID, prefer reading and verifying it directly with traffic_get; do not rewrite, truncate or guess the ID. When a report cites traffic evidence, keep the corresponding full ID so that it can be looked up from the traffic page." + findingIDGuidance
	}
	assert.That(has != nil, "guidance builder preserved tool map")
	return guidance
}

func stripTrafficParameters(root map[string]any) {
	if root == nil {
		return
	}
	const maxSchemaDepth = 16
	stack := []map[string]any{root}
	for steps := 0; len(stack) > 0 && steps < maxSchemaDepth; steps++ {
		schema := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		props, ok := schema["properties"].(map[string]any)
		if ok {
			delete(props, "traffic_refs")
			delete(props, "evidence_hint_id")
		}
		if required, reqOK := schema["required"].([]any); reqOK {
			kept := required[:0]
			for _, key := range required {
				if key != "traffic_refs" && key != "evidence_hint_id" {
					kept = append(kept, key)
				}
			}
			schema["required"] = kept
		}
		if hints, hintsOK := props["hints"].(map[string]any); hintsOK {
			if items, itemsOK := hints["items"].(map[string]any); itemsOK {
				stack = append(stack, items)
			}
		}
	}
	assert.That(root != nil, "schema root remained non-nil")
	assert.That(len(stack) <= maxSchemaDepth, "schema traversal remained bounded")
}

// HintTrafficSchema returns the shared schema for hint traffic references.
func HintTrafficSchema() map[string]any {
	out := map[string]any{
		"type":        "array",
		"description": "Optional: verified traffic references that correspond to the specific vulnerability in this hint, in order; after the handover, report_finding can pass evidence_hint_id to carry these references.",
		"items": obj(map[string]any{
			"traffic_id": str("real traffic ID"),
			"role":       str("baseline / proof / verification / supporting"),
			"note":       str("what conclusion this traffic supports"),
		}, "traffic_id"),
	}
	assert.That(out["type"] == "array", "hint traffic schema must be an array")
	assert.That(out["items"] != nil, "hint traffic schema must define items")
	return out
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	assert.That(t != nil, "tool set must not be nil")
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	// Read only from the local store because inherited hints cannot give evidence.
	n, err := t.ts.GetNode(hintID)
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d must be a hint node of this task (inherited hints cannot be used directly for binding)", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	combined := append(append([]db.TrafficRef{}, explicit...), payload.Refs...)
	assert.That(len(combined) == len(explicit)+len(payload.Refs), "combined traffic refs length mismatch")
	return db.NormalizeTrafficRefs(combined)
}
