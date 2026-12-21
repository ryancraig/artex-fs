package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

// ToolSet gives an agent access to the asset and task graphs.
type ToolSet struct {
	validator        *cueschema.Validator
	findingRecorder  FindingRecorder
	as               *db.AssetStore
	cs               *db.CompanyStore
	ts               *db.ExplorationStore
	worker           string
	taskID           int64
	coverageDisabled bool
	ownerNode        int64
	GoalMet          bool
	Reason           string
	writes           WriteCounts
	killWork         WorkKiller
	steerWork        WorkSteerer
	enrich           EnrichTrigger
	notify           TaskNotifier
	notifyFinding    FindingNotifier
	resumeTask       TaskResumer
	notifyGoal       GoalNotifier
	notifyHint       HintNotifier
}

// EnrichTrigger starts asynchronous domain and site enrich jobs.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts tracks the nodes that one run wrote by kind.
type WriteCounts struct {
	Intelligence int
	Facts        int
	Assets       int
	Findings     int
}

// Total returns the total number of nodes that the run wrote.
func (w WriteCounts) Total() int {
	assert.That(w.Facts >= 0 && w.Assets >= 0, "write counts must be non-negative")
	total := w.Facts + w.Assets + w.Findings + w.Intelligence
	assert.That(total >= 0, "total write count must be non-negative")
	return total
}

// String formats the per-kind write counts for logs.
func (w WriteCounts) String() string {
	assert.That(w.Facts >= 0 && w.Assets >= 0, "write counts must be non-negative")
	summary := fmt.Sprintf("facts %d assets %d findings %d", w.Facts, w.Assets, w.Findings)
	if w.Intelligence > 0 {
		summary += fmt.Sprintf(" intelligence %d", w.Intelligence)
	}
	assert.That(summary != "", "write summary must not be empty")
	return summary
}

// NewToolSet creates a ToolSet for the task store and worker name.
func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	t := &ToolSet{ts: ts, worker: worker}
	assert.That(t.ts == ts, "tool set store mismatch")
	assert.That(t.worker == worker, "tool set worker mismatch")
	return t
}

// SetNotifyGoal sets the goal batch notifier.
func (t *ToolSet) SetNotifyGoal(n GoalNotifier) {
	assert.That(t != nil, "tool set must not be nil")
	t.notifyGoal = n
	assert.That(t.notifyGoal == n, "goal notifier mismatch")
}

// SetNotifyHint sets the hint batch notifier.
func (t *ToolSet) SetNotifyHint(n HintNotifier) {
	assert.That(t != nil, "tool set must not be nil")
	t.notifyHint = n
	assert.That(t.notifyHint == n, "hint notifier mismatch")
}

// SetResumeTask sets the task resumer.
func (t *ToolSet) SetResumeTask(r TaskResumer) {
	assert.That(t != nil, "tool set must not be nil")
	t.resumeTask = r
	assert.That(t.resumeTask == r, "task resumer mismatch")
}

// SetNotify sets the planner wake notifier.
func (t *ToolSet) SetNotify(n TaskNotifier) {
	assert.That(t != nil, "tool set must not be nil")
	t.notify = n
	assert.That(t.notify == n, "task notifier mismatch")
}

// SetNotifyFinding sets the finding notifier.
func (t *ToolSet) SetNotifyFinding(n FindingNotifier) {
	assert.That(t != nil, "tool set must not be nil")
	t.notifyFinding = n
	assert.That(t.notifyFinding == n, "finding notifier mismatch")
}

// SetTaskID sets the task ID for standalone finding records.
func (t *ToolSet) SetTaskID(id int64) {
	assert.That(t != nil, "tool set must not be nil")
	t.taskID = id
	assert.That(t.taskID == id, "task ID mismatch")
}

// SetCoverageEnabled enables or disables asset coverage output.
func (t *ToolSet) SetCoverageEnabled(enabled bool) {
	assert.That(t != nil, "tool set must not be nil")
	t.coverageDisabled = !enabled
	assert.That(t.coverageDisabled != enabled, "coverage flag mismatch")
}

// CoverageDisabled reports whether asset coverage is off.
func (t *ToolSet) CoverageDisabled() bool {
	assert.That(t != nil, "tool set must not be nil")
	disabled := t.coverageDisabled
	assert.That(disabled == t.coverageDisabled, "coverage disabled state mismatch")
	return disabled
}

// SetEnrich sets the enrich trigger.
func (t *ToolSet) SetEnrich(e EnrichTrigger) {
	assert.That(t != nil, "tool set must not be nil")
	t.enrich = e
	assert.That(t.enrich == e, "enrich trigger mismatch")
}

// SetOwnerNode sets the graph node that owns asset anchors.
func (t *ToolSet) SetOwnerNode(id int64) {
	assert.That(t != nil, "tool set must not be nil")
	t.ownerNode = id
	assert.That(t.ownerNode == id, "owner node mismatch")
}

// Writes returns the write counts for this run.
func (t *ToolSet) Writes() WriteCounts {
	assert.That(t != nil, "tool set must not be nil")
	w := t.writes
	assert.That(w.Total() >= 0, "write counts total must be non-negative")
	return w
}

func isCoverageOnlyTool(name string) bool {
	assert.That(name != "", "tool name must not be empty")
	res := name == "list_untested_assets"
	assert.That(!res || name == "list_untested_assets", "coverage tool check invariant")
	return res
}

// DropCoverageTools removes coverage-only tools when coverage is off.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	if !t.coverageDisabled {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if isCoverageOnlyTool(tool.Name()) {
			continue
		}
		out = append(out, tool)
	}
	assert.That(len(out) <= len(tools), "filtered tool list cannot grow")
	return out
}

// GraphOverviewTool returns the graph overview tool for cross-task calls.
func (t *ToolSet) GraphOverviewTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.graphOverview()
	assert.That(tool != nil, "graph overview tool must not be nil")
	return tool
}

// ListFindingsTool returns the findings list tool for cross-task calls.
func (t *ToolSet) ListFindingsTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.listFindings()
	assert.That(tool != nil, "list findings tool must not be nil")
	return tool
}

// GetWorkerTraceTool returns the worker trace tool for cross-task calls.
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.getWorkerTrace()
	assert.That(tool != nil, "worker trace tool must not be nil")
	return tool
}

// ListWorkerTracesTool returns the worker traces index tool.
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.listWorkerTraces()
	assert.That(tool != nil, "list worker traces tool must not be nil")
	return tool
}

// SearchWorkerTracesTool returns the trace search tool.
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.searchAllWorkerTraces()
	assert.That(tool != nil, "search worker traces tool must not be nil")
	return tool
}

// NodeDetailTool returns the graph node detail tool.
func (t *ToolSet) NodeDetailTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.nodeDetail()
	assert.That(tool != nil, "node detail tool must not be nil")
	return tool
}

// AddHintTool returns the add hint tool.
func (t *ToolSet) AddHintTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.addHint()
	assert.That(tool != nil, "add hint tool must not be nil")
	return tool
}

// AddIntentTool returns the add intent tool.
func (t *ToolSet) AddIntentTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.addIntent()
	assert.That(tool != nil, "add intent tool must not be nil")
	return tool
}

// SetGoalsTool returns the set goals tool.
func (t *ToolSet) SetGoalsTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.setGoals()
	assert.That(tool != nil, "set goals tool must not be nil")
	return tool
}

// PlannerTools returns the full planner tool list.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tools := []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(), t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(),
		t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(), t.addFinding(),
		t.listCompanies(), t.listAssets(), t.listCredentials(),
		t.addCompanyScope(), t.addTaskScope(), t.listUntestedAssets(),
	}
	assert.That(len(tools) > 0, "planner tools must not be empty")
	return tools
}

func (t *ToolSet) anchorOwner(assetID int64) {
	assert.That(t != nil, "tool set must not be nil")
	if t.ts == nil || t.ownerNode <= 0 || assetID <= 0 {
		return
	}
	if err := t.ts.Anchor(t.ownerNode, assetID); err != nil {
		log.Printf("[tools] anchor owner node=%d asset=%d: %v", t.ownerNode, assetID, err)
	}
}

func (t *ToolSet) verifyToolInput(def string, in json.RawMessage, out any) error {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(def != "", "schema definition must not be empty")
	if t.validator == nil {
		v, err := cueschema.Shared()
		if err != nil {
			return err
		}
		t.validator = v
	}
	assert.That(t.validator != nil, "schema validator must be initialized")
	return t.validator.Verify(def, in, out)
}

func stripFindingTrafficFields(in json.RawMessage) json.RawMessage {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(in, &m); err != nil {
		return in
	}
	delete(m, "traffic_refs")
	delete(m, "evidence_hint_id")
	assert.That(m["traffic_refs"] == nil && m["evidence_hint_id"] == nil, "traffic fields must be removed")
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	assert.That(len(b) > 0, "marshaled stripped payload must not be empty")
	return b
}

func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return 0
		}
		return v
	}
	return 0
}

func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	assert.That(len(out) <= len(raw), "parsed ID list cannot exceed input")
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	assert.That(m["type"] == "object", "object schema type must be object")
	assert.That(len(required) == 0 || m["required"] != nil, "required fields must be recorded")
	return m
}

func str(desc string) map[string]any {
	m := map[string]any{"type": "string", "description": desc}
	assert.That(m["type"] == "string", "string schema type must be string")
	return m
}

func intp(desc string) map[string]any {
	m := map[string]any{"type": "integer", "description": desc}
	assert.That(m["type"] == "integer", "integer schema type must be integer")
	return m
}

func idp(desc string) map[string]any {
	m := map[string]any{"type": "integer", "description": desc}
	assert.That(m["type"] == "integer", "ID schema type must be integer")
	return m
}

type toolRunner interface {
	Run(ctx context.Context, in json.RawMessage) (actool.Result, error)
}

type expGuardRunner struct {
	ts   *ToolSet
	name string
	next toolRunner
}

func (g expGuardRunner) Run(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(g.ts != nil, "guard tool set must not be nil")
	assert.That(g.next != nil, "guarded next runner must not be nil")
	assert.That(g.name != "", "guarded tool name must not be empty")
	if g.ts.ts == nil {
		return actool.Errorf(g.name + " requires a task context (exploration graph): the current agent is not running inside a task and cannot reach a task's exploration graph, so this tool is unavailable. Use it inside a task, or use the cross-task read tools that take a task_id instead (get_task_node_detail / list_task_findings / get_task_graph, etc.)."), nil
	}
	return g.next.Run(ctx, in)
}

func alwaysTrue(json.RawMessage) bool { return true }

func allowToolPermission(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
	return acperm.Allowed()
}

func readTool(name, desc string, schema map[string]any, runner toolRunner) actool.CoreTool {
	assert.That(name != "", "read tool name must not be empty")
	assert.That(runner != nil, "read tool runner must not be nil")
	tool := actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    alwaysTrue,
		Concurrent:  alwaysTrue,
		Permissions: allowToolPermission,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			args, err := cueschema.VerifyTool("", name, in)
			if err != nil {
				return toolErr("invalid arguments: " + err.Error())
			}
			return runner.Run(ctx, args)
		},
	})
	assert.That(tool != nil, "built read tool must not be nil")
	return tool
}

func writeTool(name, desc string, schema map[string]any, runner toolRunner) actool.CoreTool {
	assert.That(name != "", "write tool name must not be empty")
	assert.That(runner != nil, "write tool runner must not be nil")
	tool := actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: allowToolPermission,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			args, err := cueschema.VerifyTool("", name, in)
			if err != nil {
				return toolErr("invalid arguments: " + err.Error())
			}
			return runner.Run(ctx, args)
		},
	})
	assert.That(tool != nil, "built write tool must not be nil")
	return tool
}

func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, runner toolRunner) actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(runner != nil, "read tool runner must not be nil")
	tool := readTool(name, desc, schema, expGuardRunner{ts: t, name: name, next: runner})
	assert.That(tool != nil, "guarded read tool must not be nil")
	return tool
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, runner toolRunner) actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(runner != nil, "write tool runner must not be nil")
	tool := writeTool(name, desc, schema, expGuardRunner{ts: t, name: name, next: runner})
	assert.That(tool != nil, "guarded write tool must not be nil")
	return tool
}

func toolErr(msg string) (actool.Result, error) {
	assert.That(msg != "", "tool error message must not be empty")
	res := actool.Errorf(msg)
	assert.That(res.IsError, "tool error result must be marked as error")
	return res, nil
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return toolErr(err.Error())
	}
	assert.That(len(b) > 0, "marshaled JSON result must not be empty")
	return actool.Text(string(b)), nil
}

func unmarshalPayloadMap(raw []byte) map[string]any {
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil
	}
	return p
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	assert.That(m != nil, "target map must not be nil")
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	assert.That(m["inherited"] == true, "inherited flag must be set")
	return m
}

func extractIntentAssetIDs(p map[string]any) (any, bool) {
	if tg, ok := p["asset_ids"]; ok && tg != nil {
		return tg, true
	}
	if tg, ok := p["target_ids"]; ok && tg != nil {
		return tg, true
	}
	if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
		return []any{tg}, true
	}
	return nil, false
}

func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	assert.That(parentsOf != nil, "parents lineage map must not be nil")
	assert.That(yieldsOf != nil, "yields lineage map must not be nil")
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		p := unmarshalPayloadMap(n.Payload)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		if tg, ok := extractIntentAssetIDs(p); ok {
			m["asset_ids"] = tg
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys
		}
		out = append(out, m)
	}
	assert.That(len(out) == len(ns), "compact intents count must match input")
	return out
}

func compactNode(n *db.Node) map[string]any {
	assert.That(n != nil, "node must not be nil")
	p := unmarshalPayloadMap(n.Payload)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	assert.That(m["id"] == n.ID, "compact node ID must match")
	return m
}

func compactFinding(n *db.Node) map[string]any {
	assert.That(n != nil, "finding node must not be nil")
	p := unmarshalPayloadMap(n.Payload)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	assert.That(m["id"] == n.ID, "compact finding ID must match")
	return m
}

const factSummaryMax = 160

func compactFact(n *db.Node) map[string]any {
	assert.That(n != nil, "fact node must not be nil")
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	assert.That(m["id"] == n.ID, "compact fact ID must match")
	return m
}
