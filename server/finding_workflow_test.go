package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

// workflowCall calls tool with input and checks the error state of the result.
// Other test files call it with t first, so the order of the parameters stays.
//
//nolint:revive // Other test files call it with t first; a change of order breaks them.
func workflowCall(t *testing.T, ctx context.Context, tool actool.CoreTool, input any, wantError bool) string {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	r, err := tool.Call(ctx, raw, nil)
	if err != nil || r.IsError != wantError {
		t.Fatalf("%s: error=%v result=%s", tool.Name(), err, r.Flatten())
	}
	return r.Flatten()
}

type findingNoticeCounter struct{ n int }

func (c *findingNoticeCounter) NotifyFinding(int64, string) { c.n++ }

func workflowTool(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("missing tool: %s", name)
	return nil
}

func TestFindingWorkflowAutoHintToPlannerAndSetting(t *testing.T) {
	s, initial, request := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := context.Background()
	bind, input := checkFindingWorkflowBindingSwitch(t, s, initial, request)
	f, err := pg.GetFinding(initial.FindingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %+v %v", f, err)
	}
	task := s.m.ResolveTask(fmt.Sprint(*f.TaskID))
	refs := []db.TrafficRef{{TrafficID: "handoff-baseline", Role: "baseline", Note: "normal response"}, {TrafficID: "handoff-proof", Role: "proof", Note: "proves the finding"}, {TrafficID: "handoff-verification", Role: "verification", Note: "binary verification"}}
	hintID := addFindingWorkflowHint(ctx, t, s, task, refs)
	ts := agent.NewToolSet(task.Store, "planner")
	ts.SetTaskID(*f.TaskID)
	ts.SetFindingRecorder(s.evidenceStore())
	notices := &findingNoticeCounter{}
	ts.SetNotifyFinding(notices)
	ctx = s.withRuntimeHooks(ctx)
	tools, def, cleanup := agent.AugmentTools(ctx, "planner", ts.PlannerTools())
	defer cleanup.Cleanup()
	if !strings.Contains(def.FindingGuidance, "evidence_hint_id") || !strings.Contains(def.FindingGuidance, "cancel the Worker") {
		t.Fatal("Planner missed runtime guidance")
	}
	report := workflowTool(t, tools, "report_finding")
	recorded := reportFindingWorkflowHandoff(ctx, t, report, hintID, refs, notices)
	checkFindingWorkflowList(ctx, t, s, task, recorded)
	workflowCall(t, ctx, s.toolGetFindingTraffic(), map[string]any{"finding_id": recorded.FindingID}, false)
	wrong := workflowCall(t, ctx, s.toolGetFindingTraffic(), map[string]any{"finding_id": int64(900000000000000000)}, true)
	if !strings.Contains(wrong, "standalone finding record ID") {
		t.Fatal("ambiguous ID error", wrong)
	}
	input["finding_id"] = recorded.FindingID
	// Duplicate append preserves metadata and version.
	workflowCall(t, ctx, bind, input, false)
	after, err := pg.GetFindingTraffic(ctx, recorded.FindingID)
	if err != nil || len(after.Bindings) != 3 || after.Version != recorded.Traffic.Version || after.Bindings[0].Note != refs[0].Note {
		t.Fatal("duplicate changed evidence", after, err)
	}
	checkFindingWorkflowBadHint(ctx, t, s, task, report, notices)
	checkFindingWorkflowChildTask(ctx, t, s, *f.TaskID, bind, input, recorded.FindingID)
	// Tools that the server already assembled must obey a later switch-off.
	if r := request("PUT", "/api/settings", `{"agent_traffic_binding":false}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	workflowCall(t, ctx, bind, input, true)
	checkFindingWorkflowReportsWhenOff(ctx, t, report, hintID, notices)
	workflowCall(t, ctx, s.toolGetFindingTraffic(), map[string]any{"finding_id": recorded.FindingID}, false)
	checkFindingWorkflowToolsWhenOff(ctx, t, ts)
}

// checkFindingWorkflowBindingSwitch checks the Agent binding switch of the
// settings. It returns the bind tool and an input that the switch refuses.
func checkFindingWorkflowBindingSwitch(t *testing.T, s *Server, initial *db.RecordedFinding, request func(string, string, string) *httptest.ResponseRecorder) (bind actool.CoreTool, input map[string]any) {
	t.Helper()
	pg := s.m.pg
	if _, err := pg.ExecContext(t.Context(), `DELETE FROM settings WHERE key=$1`, settingAgentTrafficBinding); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g3Exec(t, pg, `DELETE FROM settings WHERE key=$1`, settingAgentTrafficBinding) })
	if s.settingsPayload()[settingAgentTrafficBinding] != true {
		t.Fatal("missing setting must default on")
	}
	seedServerEvidenceFlow(t, s, "handoff-proof", []byte("verified local proof"))
	seedServerEvidenceFlow(t, s, "handoff-baseline", []byte("local baseline"))
	seedServerEvidenceFlow(t, s, "handoff-verification", []byte{0, 1, 255})
	// Manual binding is independent of the Agent switch.
	if r := request("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", initial.FindingID), `{"traffic_refs":[{"traffic_id":"handoff-proof"}]}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if r := request("PUT", "/api/settings", `{"agent_traffic_binding":false}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if pg.GetBool(settingAgentTrafficBinding, defaultAgentTrafficBinding) {
		t.Fatal("disable switch was not persisted")
	}
	bind = s.toolBindFindingTraffic()
	input = map[string]any{"finding_id": initial.FindingID, "traffic_refs": []db.TrafficRef{{TrafficID: "handoff-baseline"}}}
	workflowCall(t, context.Background(), bind, input, true)
	if r := request("PUT", "/api/settings", `{"agent_traffic_binding":true}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if !pg.GetBool(settingAgentTrafficBinding, defaultAgentTrafficBinding) {
		t.Fatal("switch was not persisted")
	}
	return bind, input
}

// addFindingWorkflowHint adds a hint with refs through the real cross-task
// Auto hint handler. It checks the persisted graph and returns the hint id.
func addFindingWorkflowHint(ctx context.Context, t *testing.T, s *Server, task *Task, refs []db.TrafficRef) int64 {
	t.Helper()
	// Real cross-task Auto hint handler -> persisted graph -> Planner tool.
	hintResult := workflowCall(t, ctx, s.toolAddHint(), map[string]any{"task_id": task.ID, "hints": []any{map[string]any{"text": "Report the confirmed local finding with its verified evidence", "traffic_refs": refs}}}, false)
	var hints struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal([]byte(hintResult), &hints); err != nil || len(hints.IDs) != 1 || hints.IDs[0] == 0 {
		t.Fatal(hintResult, err)
	}
	graph := workflowCall(t, ctx, s.toolGetTaskGraph(), map[string]any{"task_id": task.ID}, false)
	for _, ref := range refs {
		if !strings.Contains(graph, ref.TrafficID) {
			t.Fatal("handoff lost reference", ref.TrafficID)
		}
	}
	for range 6 {
		if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "ID separation"}, 0, "confirmed", "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	return hints.IDs[0]
}

// reportFindingWorkflowHandoff reports a finding with the hint hintID and
// checks that the finding holds the traffic of refs.
func reportFindingWorkflowHandoff(ctx context.Context, t *testing.T, report actool.CoreTool, hintID int64, refs []db.TrafficRef, notices *findingNoticeCounter) db.RecordedFinding {
	t.Helper()
	result := workflowCall(t, ctx, report, map[string]any{"vulnclass": "TEST", "severity": "low", "summary": "Planner handoff fixture", "location": map[string]any{"weakness": "CWE-200", "target": "fixture.invalid"}, "evidence_hint_id": hintID}, false)
	var recorded db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(result, "\n", 2)[1]), &recorded); err != nil {
		t.Fatal(err)
	}
	if recorded.FindingID == recorded.NodeID || len(recorded.Traffic.Bindings) != 3 || notices.n != 1 {
		t.Fatal("bad finding/traffic result", result)
	}
	for i, b := range recorded.Traffic.Bindings {
		if b.Snapshot.SourceTrafficID != refs[i].TrafficID || b.Role != refs[i].Role || b.Note != refs[i].Note {
			t.Fatalf("handoff mismatch: %+v", b)
		}
	}
	return recorded
}

// checkFindingWorkflowList checks that the finding list of task shows the
// canonical IDs and the traffic count of recorded.
func checkFindingWorkflowList(ctx context.Context, t *testing.T, s *Server, task *Task, recorded db.RecordedFinding) {
	t.Helper()
	list := workflowCall(t, ctx, s.toolListTaskFindings(), map[string]any{"task_id": task.ID}, false)
	var nodes []struct {
		ID            int64 `json:"id"`
		FindingID     int64 `json:"finding_id"`
		FindingNodeID int64 `json:"finding_node_id"`
		Count         int   `json:"traffic_count"`
	}
	if err := json.Unmarshal([]byte(list), &nodes); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range nodes {
		if n.ID == recorded.NodeID {
			found = n.FindingID == recorded.FindingID && n.FindingNodeID == recorded.NodeID && n.Count == 3
		}
	}
	if !found {
		t.Fatal("canonical IDs/count missing", list)
	}
}

// checkFindingWorkflowBadHint checks that a malformed handoff does not create
// a partial finding and does not tell the Planner.
func checkFindingWorkflowBadHint(ctx context.Context, t *testing.T, s *Server, task *Task, report actool.CoreTool, notices *findingNoticeCounter) {
	t.Helper()
	badHint := workflowCall(t, ctx, s.toolAddHint(), map[string]any{"task_id": task.ID, "text": "missing packet", "traffic_refs": []db.TrafficRef{{TrafficID: "missing"}}}, false)
	var badID int64
	if _, err := fmt.Sscanf(badHint, "hint added: %d", &badID); err != nil {
		// The report call below must fail also with the id 0.
		t.Logf("no id in the bad hint result %q: %v", badHint, err)
	}
	workflowCall(t, ctx, report, map[string]any{"vulnclass": "TEST", "severity": "low", "summary": "must fail", "location": map[string]any{"weakness": "CWE-200", "target": "fixture.invalid"}, "evidence_hint_id": badID}, true)
	if notices.n != 1 {
		t.Fatal("failed handoff notified before commit")
	}
}

// checkFindingWorkflowChildTask checks the bind tool and the traffic read in a
// child task of the task sourceID.
func checkFindingWorkflowChildTask(ctx context.Context, t *testing.T, s *Server, sourceID int64, bind actool.CoreTool, input map[string]any, findingID int64) {
	t.Helper()
	pg := s.m.pg
	child, err := s.m.CreateTaskWithOptions("inherited handoff", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{sourceID}})
	if err != nil {
		t.Fatal(err)
	}
	childID := mustParseID(t, child.ID)
	childRow, err := pg.GetTask(childID)
	if err != nil || childRow == nil {
		t.Fatalf("GetTask %d: %+v %v", childID, childRow, err)
	}
	t.Cleanup(func() { checkCleanup(t, "delete child task", pg.DeleteTask(childRow.ID)) })
	childCtx := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: childRow.ID})
	workflowCall(t, childCtx, bind, input, true)
	workflowCall(t, childCtx, s.toolGetFindingTraffic(), map[string]any{"finding_id": findingID}, false)
}

// checkFindingWorkflowReportsWhenOff checks that an assembled report tool
// still saves a finding when the binding is off.
func checkFindingWorkflowReportsWhenOff(ctx context.Context, t *testing.T, report actool.CoreTool, hintID int64, notices *findingNoticeCounter) {
	t.Helper()
	// If the operator turns binding off, a tool that the server already assembled must still save
	// a confirmed finding. This is also true if the model sends the old optional evidence fields.
	offResult := workflowCall(t, ctx, report, map[string]any{"vulnclass": "TEST", "severity": "low", "summary": "off", "location": map[string]any{"weakness": "CWE-200", "target": "fixture.invalid"}, "evidence_hint_id": hintID}, false)
	var offRecord struct {
		db.RecordedFinding
		EvidenceStatus string `json:"evidence_status"`
		EvidenceNote   string `json:"evidence_note"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(offResult, "\n", 2)[1]), &offRecord); err != nil {
		t.Fatal(err)
	}
	if offRecord.FindingID <= 0 || len(offRecord.Traffic.Bindings) != 0 || offRecord.EvidenceStatus != "not_bound" || !strings.Contains(offRecord.EvidenceNote, "turned off") {
		t.Fatal("disabled binding discarded finding or bound evidence", offResult)
	}
	workflowCall(t, ctx, report, map[string]any{"vulnclass": "TCP", "severity": "low", "summary": "no packet needed", "location": map[string]any{"weakness": "CWE-200", "target": "fixture.invalid"}}, false)
	if notices.n != 3 {
		t.Fatal("optional no-packet report failed")
	}
}

// checkFindingWorkflowToolsWhenOff checks that new Planner tools have no
// binding text and no bind tool when the binding is off.
func checkFindingWorkflowToolsWhenOff(ctx context.Context, t *testing.T, ts *agent.ToolSet) {
	t.Helper()
	tools, def, closeTools := agent.AugmentTools(ctx, "planner", ts.PlannerTools())
	defer closeTools.Cleanup()
	if def.FindingGuidance != "" {
		t.Fatal("disabled feature still injects guidance")
	}
	for _, tool := range tools {
		if tool.Name() == "bind_finding_traffic" {
			t.Fatal("disabled binding tool exposed")
		}
	}
}

func TestFindingWorkflowMigrationPreservesUserConfiguration(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	preserveFindingWorkflowTools(t, pg, "report_finding", "add_hint", "add_task_hint", "traffic_search", "traffic_get", "traffic_blob", "bind_finding_traffic", "get_finding_traffic")
	custom := json.RawMessage(`{"type":"object","properties":{"text":{"type":"string","description":"USER TEXT"},"hints":{"type":"array","items":{"type":"object","properties":{"text":{"type":"string","description":"USER ITEM"}}}}},"required":["text"]}`)
	for _, key := range []string{"report_finding", "add_hint", "add_task_hint"} {
		if err := pg.UpdateTool(key, "USER DESCRIPTION", custom, json.RawMessage(`["custom-agent"]`), false); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"traffic_search", "traffic_get"} {
		row := findingWorkflowStoredTool(t, pg, key)
		bindings := json.RawMessage(`["custom-agent"]`)
		if key == "traffic_search" {
			bindings = json.RawMessage(`["worker"]`)
		}
		if err := pg.UpdateTool(key, row.Description, row.Schema, bindings, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, flag := range []string{"finding_workflow_tools_v2_reporter", "finding_workflow_tools_v4_location"} {
		if err := pg.SetSetting(flag, "false"); err != nil {
			t.Fatal(err)
		}
	}
	s.seedFindingWorkflowTools(context.Background())
	for _, key := range []string{"report_finding", "add_hint", "add_task_hint"} {
		checkFindingWorkflowUserTool(t, pg, key)
	}
	search := findingWorkflowStoredTool(t, pg, "traffic_search")
	get := findingWorkflowStoredTool(t, pg, "traffic_get")
	if !strings.Contains(search.Description, "accepts a bare host, host:port, or a full URL") {
		t.Fatal("traffic_search description migration missing host/port guidance")
	}
	if search.Enabled || !contains(search.Agents, "reporter") || get.Enabled || len(get.Agents) != 1 || get.Agents[0] != "custom-agent" {
		t.Fatal("default/custom reader binding migration incorrect")
	}
	if err := pg.RemoveAgentFromTool("reporter", "traffic_search"); err != nil {
		t.Fatal(err)
	}
	s.seedFindingWorkflowTools(context.Background())
	search = findingWorkflowStoredTool(t, pg, "traffic_search")
	if contains(search.Agents, "reporter") {
		t.Fatal("one-time migration undid later unbinding")
	}
}

// preserveFindingWorkflowTools saves the catalog rows of keys and puts them
// back in t.Cleanup.
func preserveFindingWorkflowTools(t *testing.T, pg *db.DB, keys ...string) {
	t.Helper()
	for _, key := range keys {
		old, err := pg.GetTool(key)
		if err != nil || old == nil {
			t.Fatal("missing tool", key, err)
		}
		t.Cleanup(func() {
			bindings := mustMarshal(t, old.Agents)
			checkCleanup(t, "restore tool "+key, pg.UpdateTool(key, old.Description, old.Schema, bindings, old.Enabled))
		})
	}
}

// findingWorkflowStoredTool returns the catalog row of the tool key, or stops the test.
func findingWorkflowStoredTool(t *testing.T, pg *db.DB, key string) *db.Tool {
	t.Helper()
	row, err := pg.GetTool(key)
	if err != nil || row == nil {
		t.Fatalf("GetTool %s: %+v %v", key, row, err)
	}
	return row
}

// checkFindingWorkflowUserTool checks that the seed kept the user
// configuration of the tool key and added the optional fields.
func checkFindingWorkflowUserTool(t *testing.T, pg *db.DB, key string) {
	t.Helper()
	row := findingWorkflowStoredTool(t, pg, key)
	if row.Enabled || row.Description != "USER DESCRIPTION" || len(row.Agents) != 1 || row.Agents[0] != "custom-agent" {
		t.Fatal("changed user tool configuration", key)
	}
	if !strings.Contains(string(row.Schema), "USER TEXT") || !strings.Contains(string(row.Schema), "USER ITEM") {
		t.Fatal("changed user schema", key)
	}
	field := "traffic_refs"
	if key == "report_finding" {
		field = "evidence_hint_id"
		if !strings.Contains(string(row.Schema), "CWE identifier") {
			t.Fatal("missing location field")
		}
	}
	if !strings.Contains(string(row.Schema), field) {
		t.Fatal("missing optional field", key)
	}
}

func TestFindingWorkflowReporterBindsBeforeWritingReport(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := s.withRuntimeHooks(context.Background())
	if err := pg.SetBool(settingAgentTrafficBinding, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		checkCleanup(t, "turn off agent traffic binding", pg.SetBool(settingAgentTrafficBinding, false))
		checkCleanup(t, "turn off traffic", s.m.SetTrafficEnabled(false))
	})
	if err := s.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	seedServerEvidenceFlow(t, s, "reporter-proof", []byte("local proof payload"))
	seedServerEvidenceFlow(t, s, "reporter-baseline", []byte("local normal response"))
	tools, def, cleanup := agent.AugmentTools(ctx, "reporter", nil)
	defer cleanup.Cleanup()
	if !strings.Contains(def.FindingGuidance, "Automatic traffic association before reporting") || !strings.Contains(def.FindingGuidance, "After binding succeeds, call get_finding_traffic again") {
		t.Fatal("reporter did not receive binding workflow")
	}
	for _, name := range []string{"traffic_search", "traffic_get", "get_task_worker_trace", "get_task_node_detail", "bind_finding_traffic", "get_finding_traffic", "update_finding_report"} {
		workflowTool(t, tools, name)
	}
	finding, err := pg.GetFinding(f.FindingID)
	if err != nil || finding == nil {
		t.Fatalf("GetFinding: %+v %v", finding, err)
	}
	detail := workflowCall(t, ctx, workflowTool(t, tools, "get_task_node_detail"), map[string]any{"task_id": fmt.Sprint(*finding.TaskID), "id": f.NodeID}, false)
	if !strings.Contains(detail, `"finding_id"`) || !strings.Contains(detail, `"finding_node_id"`) {
		t.Fatal("reporter lacks explicit ID mapping")
	}
	workflowCall(t, ctx, workflowTool(t, tools, "traffic_search"), map[string]any{"host": "evidence.local"}, false)
	for _, id := range []string{"reporter-baseline", "reporter-proof"} {
		packet := workflowCall(t, ctx, workflowTool(t, tools, "traffic_get"), map[string]any{"id": id}, false)
		if !strings.Contains(packet, "local") {
			t.Fatal("reporter cannot inspect packet", packet)
		}
	}
	refs := []db.TrafficRef{{TrafficID: "reporter-baseline", Role: "baseline"}, {TrafficID: "reporter-proof", Role: "proof", Note: "confirmed from recorded response"}}
	workflowCall(t, ctx, workflowTool(t, tools, "bind_finding_traffic"), map[string]any{"finding_id": f.FindingID, "traffic_refs": refs}, false)
	list := workflowCall(t, ctx, workflowTool(t, tools, "get_finding_traffic"), map[string]any{"finding_id": f.FindingID}, false)
	var summary struct {
		Version int64 `json:"version"`
	}
	if decodeErr := json.Unmarshal([]byte(list), &summary); decodeErr != nil || summary.Version != 1 {
		t.Fatal(list, decodeErr)
	}
	workflowCall(t, ctx, workflowTool(t, tools, "update_finding_report"), map[string]any{"finding_id": f.NodeID, "evidence_version": summary.Version, "report": "## Local report\n\nVerified baseline and proof using saved evidence."}, false)
	updated, err := pg.GetFinding(f.FindingID)
	if err != nil || updated.ReportEvidenceVersion != summary.Version || updated.EvidenceVersion != summary.Version {
		t.Fatal("report did not cover post-binding version", updated, err)
	}
	// If the operator disables automatic binding, Reporter can still read snapshots that the operator bound manually.
	if r := request("PUT", "/api/settings", `{"agent_traffic_binding":false}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	checkFindingWorkflowReporterWhenOff(ctx, t, f.FindingID)
}

// checkFindingWorkflowReporterWhenOff checks the Reporter tools when the
// automatic binding is off. Reporter can still read bound snapshots.
func checkFindingWorkflowReporterWhenOff(ctx context.Context, t *testing.T, findingID int64) {
	t.Helper()
	off, offDef, closeOff := agent.AugmentTools(ctx, "reporter", nil)
	defer closeOff.Cleanup()
	if offDef.FindingGuidance != "" {
		t.Fatal("off reporter still receives auto-binding guidance")
	}
	for _, tool := range off {
		if tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob" || tool.Name() == "bind_finding_traffic" {
			t.Fatal("auto-binding tool exposed while off", tool.Name())
		}
	}
	workflowCall(t, ctx, workflowTool(t, off, "get_finding_traffic"), map[string]any{"finding_id": findingID}, false)
	workflowTool(t, off, "update_finding_report")
}
