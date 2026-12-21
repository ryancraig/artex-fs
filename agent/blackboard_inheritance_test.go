package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
)

func callReadJSON(t *testing.T, tool actool.CoreTool, input string) any {
	t.Helper()
	result, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	var out any
	if err := json.Unmarshal([]byte(result.Flatten()), &out); err != nil {
		t.Fatalf("decode tool result: %v; raw=%s", err, result.Flatten())
	}
	return out
}

func mustAsFloat64(t *testing.T, v any) float64 {
	t.Helper()
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("expected float64, got %T (%v)", v, v)
	}
	return f
}

func TestAssociatedCompanyScopeAvailableThroughCompanyTool(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	companies := d.Companies()
	companyID, _, err := companies.UpsertCompany(fmt.Sprintf("overview-scope-%d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteCompany(t, companies, companyID)

	domain := fmt.Sprintf("overview-scope-%d.invalid", companyID)
	inputs := []db.ScopeInput{
		{Kind: "domain", Value: domain},
		{Kind: "ip", Value: fmt.Sprintf("2001:db8:%x::42", companyID%0xffff)},
		{Kind: "cidr", Value: fmt.Sprintf("2001:db8:%x:1::/64", companyID%0xffff)},
		{Kind: "icp", Value: fmt.Sprintf("京 ICP 备 %d 号", companyID)},
		{Kind: "keyword", Value: fmt.Sprintf("Scope Company %d", companyID)},
	}
	added, skipped, invalid, scopeErrors := companies.AddScopeInputs(companyID, inputs, "task context test")
	if added != len(inputs) || skipped != 0 || invalid != 0 || len(scopeErrors) != 0 {
		t.Fatalf("add company scope: added=%d skipped=%d invalid=%d errors=%v", added, skipped, invalid, scopeErrors)
	}
	assets := d.Assets()
	assetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteAssets(t, assets, assetID)

	task, err := d.CreateTaskWithOptions("company context", "read configured scope", db.TaskCreateOptions{
		CompanyIDs: []int64{companyID},
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(assets, companies)
	verifyCompanyScopeEnabledTask(t, task, tools, assets, companies, companyID, assetID, domain, inputs)
	verifyCompanyScopeDisabledTask(t, d, assets, companies, companyID, assetID)
}

func verifyCompanyScopeEnabledTask(
	t *testing.T,
	task *db.Task,
	tools *ToolSet,
	assets *db.AssetStore,
	companies *db.CompanyStore,
	companyID, assetID int64,
	domain string,
	inputs []db.ScopeInput,
) {
	t.Helper()
	linkedAssets, err := assets.QueryByTask(task.ID, "root_domain", 10, 0)
	if err != nil || len(linkedAssets) != 1 || linkedAssets[0].ID != assetID {
		t.Fatalf("company asset was not linked to task: assets=%+v err=%v", linkedAssets, err)
	}
	if linkedAssets[0].TaskSource != "company" || !strings.Contains(linkedAssets[0].TaskSourceSummary, companiesName(t, companies, companyID)) {
		t.Fatalf("company asset provenance missing: %+v", linkedAssets[0])
	}
	overview := tools.graphOverviewData(context.Background())
	coverage := mustAsMap(t, overview["coverage"])
	// graph_overview keeps coverage compact, and list_companies returns full scope rules.
	companyResult := mustAsMap(t, callReadJSON(t, tools.listCompanies(), fmt.Sprintf(
		`{"search":%q}`, companiesName(t, companies, companyID),
	)))
	companyRows := mustAsSlice(t, companyResult["companies"])
	if len(companyRows) != 1 {
		t.Fatalf("associated company missing from tool: %#v", companyResult)
	}
	company := mustAsMap(t, companyRows[0])
	if company["id"] != float64(companyID) {
		t.Fatalf("wrong associated company: %#v", company)
	}
	companyScope := mustAsSlice(t, company["scope"])
	if len(companyScope) != len(inputs) {
		t.Fatalf("company scope incomplete: %#v", companyScope)
	}
	rawRules := make(map[string]bool, len(companyScope))
	for _, rule := range companyScope {
		rawRules[mustAsString(t, rule)] = true
	}
	for _, input := range inputs {
		if !rawRules[input.Value] {
			t.Errorf("scope %s=%q missing from agent tool: %#v", input.Kind, input.Value, companyScope)
		}
	}
	if mustAsInt(t, coverage["host_count"]) < 1 {
		t.Fatalf("company asset host not counted in agent context: %#v", coverage["host_count"])
	}
	untested := callReadJSON(t, tools.listUntestedAssets(), `{"type":"root_domain","page":1,"page_size":10}`)
	if !strings.Contains(fmt.Sprint(untested), domain) {
		t.Fatalf("company asset missing from untested backlog: %#v", untested)
	}
	byTask := callReadJSON(t, tools.listAssets(), fmt.Sprintf(`{"dsl":"task_id==%d","type":"root_domain","limit":10}`, task.ID))
	if !strings.Contains(fmt.Sprint(byTask), domain) {
		t.Fatalf("company asset missing from task-scoped agent query: %#v", byTask)
	}
	byCompany := callReadJSON(t, tools.listAssets(), fmt.Sprintf(`{"dsl":"company_id==%d","type":"root_domain","limit":10}`, companyID))
	if !strings.Contains(fmt.Sprint(byCompany), domain) {
		t.Fatalf("company asset missing from company-scoped agent query: %#v", byCompany)
	}
	assetJSON := mustMarshalJSON(t, assetID)
	intentID, err := tools.addOneIntent(intentItem{
		Summary:  "test associated company asset",
		AssetIDs: []json.RawMessage{assetJSON},
	})
	if err != nil {
		t.Fatal(err)
	}
	workerAssets, err := assets.IntentAssets(task.ID)
	if err != nil || len(workerAssets) != 1 || workerAssets[0].IntentID != intentID || workerAssets[0].AssetID != assetID {
		t.Fatalf("worker target did not retain company asset: assets=%+v err=%v", workerAssets, err)
	}
}

func verifyCompanyScopeDisabledTask(
	t *testing.T,
	d *db.DB,
	assets *db.AssetStore,
	companies *db.CompanyStore,
	companyID, assetID int64,
) {
	t.Helper()
	coverageDisabled := false
	disabledTask, err := d.CreateTaskWithOptions("company context without coverage", "still expose company assets", db.TaskCreateOptions{
		CompanyIDs: []int64{companyID}, CoverageEnabled: &coverageDisabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, disabledTask.ID)
	disabledTools := NewToolSet(d.Exploration(disabledTask.ExplorationID), "planner")
	disabledTools.SetTaskID(disabledTask.ID)
	disabledTools.SetCoverageEnabled(false)
	disabledTools.SetAssetStore(assets, companies)
	disabledOverview := disabledTools.graphOverviewData(context.Background())
	disabledCoverage := mustAsMap(t, disabledOverview["coverage"])
	if mustAsInt(t, disabledCoverage["host_count"]) < 1 {
		t.Fatalf("coverage-disabled task lost company asset host count: %#v", disabledCoverage["host_count"])
	}
	if _, exists := disabledCoverage["denominator"]; exists {
		t.Fatalf("coverage-disabled task unexpectedly exposed metrics: %#v", disabledCoverage)
	}
	if linked, qErr := assets.QueryByTask(disabledTask.ID, "root_domain", 10, 0); qErr != nil || len(linked) != 1 || linked[0].ID != assetID {
		t.Fatalf("coverage-disabled task asset link=%+v err=%v", linked, qErr)
	}
	assetJSON := mustMarshalJSON(t, assetID)
	disabledIntentID, err := disabledTools.addOneIntent(intentItem{
		Summary:  "test associated company asset without coverage metrics",
		AssetIDs: []json.RawMessage{assetJSON},
	})
	if err != nil {
		t.Fatal(err)
	}
	disabledWorkerAssets, err := assets.IntentAssets(disabledTask.ID)
	if err != nil || len(disabledWorkerAssets) != 1 || disabledWorkerAssets[0].IntentID != disabledIntentID || disabledWorkerAssets[0].AssetID != assetID {
		t.Fatalf("coverage-disabled worker target=%+v err=%v", disabledWorkerAssets, err)
	}
}

func companiesName(t *testing.T, companies *db.CompanyStore, companyID int64) string {
	t.Helper()
	company, err := companies.GetCompany(companyID)
	if err != nil || company == nil {
		t.Fatalf("company %d: company=%+v err=%v", companyID, company, err)
	}
	return company.Name
}

type blackboardFixture struct {
	grandFact     int64
	sourceFact    int64
	sourceIntent  int64
	sourceFinding int64
	stepID        int64
	source        *db.Task
	current       *db.Task
	currentStore  *db.ExplorationStore
	tools         *ToolSet
}

func setupBlackboardFixture(t *testing.T, d *db.DB) blackboardFixture {
	t.Helper()
	grand, err := d.CreateTask("grand", "grand goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	source, err := d.CreateTaskWithOptions("source", "source goal", db.TaskCreateOptions{SourceTaskIDs: []int64{grand.ID}})
	if err != nil {
		t.Fatal(err)
	}
	current, err := d.CreateTaskWithOptions("current", "current goal", db.TaskCreateOptions{SourceTaskIDs: []int64{source.ID}})
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, current.ID)
	cleanupDeleteTask(t, d, source.ID)
	cleanupDeleteTask(t, d, grand.ID)

	grandStore := d.Exploration(grand.ExplorationID)
	sourceStore := d.Exploration(source.ExplorationID)
	currentStore := d.Exploration(current.ExplorationID)
	grandFact, err := grandStore.AddNode(db.KindFact, map[string]any{"summary": "indirect-only"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	sourceFact, err := sourceStore.AddNode(db.KindFact, map[string]any{"summary": "shared fact", "confidence": "verified"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	sourceIntent, err := sourceStore.AddIntent(map[string]any{"summary": "shared work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if setErr := sourceStore.SetIntentState(sourceIntent, "done"); setErr != nil {
		t.Fatal(setErr)
	}
	sourceFinding, err := sourceStore.AddNode(db.KindFinding, map[string]any{
		"summary": "shared finding", "vulnclass": "idor", "severity": "high",
	}, 9, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if linkErr := sourceStore.Link(sourceIntent, db.RelYields, sourceFinding); linkErr != nil {
		t.Fatal(linkErr)
	}
	stepID, err := sourceStore.AppendActivity(db.Activity{
		NodeID: &sourceIntent, Worker: "source-worker", Kind: "result", Tool: "HTTP",
		Summary: "shared trace marker", Detail: "shared trace full detail",
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 301 {
		if _, addErr := sourceStore.AddIntent(map[string]any{"summary": fmt.Sprintf("newer live source work %d", i)}, 1, nil, "planner"); addErr != nil {
			t.Fatal(addErr)
		}
	}
	assets := d.Assets()
	host := fmt.Sprintf("overview-host-%d.invalid", source.ID)
	assetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: source.ID})
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteAssets(t, assets, assetID)
	if _, err := sourceStore.AddNode(db.KindFact, map[string]any{"summary": "source host anchor"}, 0, "confirmed", "worker", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(currentStore, "worker")
	tools.SetTaskID(current.ID)
	tools.SetAssetStore(assets, assets.Companies())
	return blackboardFixture{
		grandFact: grandFact, sourceFact: sourceFact, sourceIntent: sourceIntent,
		sourceFinding: sourceFinding, stepID: stepID,
		source: source, current: current, currentStore: currentStore, tools: tools,
	}
}

func TestBlackboardToolsReadDirectSources(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	fx := setupBlackboardFixture(t, d)

	parentID := mustMarshalJSON(t, fx.sourceFact)
	derivedID, err := fx.tools.addOneIntent(intentItem{
		Summary: "derive locally from shared fact", ParentIDs: []json.RawMessage{parentID},
	})
	if err != nil {
		t.Fatalf("derive from inherited fact: %v", err)
	}
	if derived, gErr := fx.currentStore.GetNode(derivedID); gErr != nil || derived == nil {
		t.Fatalf("derived intent must be local: node=%+v err=%v", derived, gErr)
	}
	beforeFacts, err := fx.currentStore.ListByKind(db.KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	sourceIntentID := mustMarshalJSON(t, fx.sourceIntent)
	if _, recErr := fx.tools.recordOneFact(factItem{Summary: "must not attach to inherited intent", IntentID: json.RawMessage(sourceIntentID)}, fx.sourceIntent); recErr == nil {
		t.Fatal("record_fact must reject inherited intent")
	}
	afterFacts, err := fx.currentStore.ListByKind(db.KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterFacts) != len(beforeFacts) {
		t.Fatalf("rejected inherited write persisted a fact: before=%d after=%d", len(beforeFacts), len(afterFacts))
	}
	verifyBlackboardOverview(t, fx)
	verifyBlackboardReadTools(t, fx)
}

func verifyBlackboardOverview(t *testing.T, fx blackboardFixture) {
	t.Helper()
	overview := fx.tools.graphOverviewData(context.Background())
	related, ok := overview["related_tasks"].([]map[string]any)
	if !ok || len(related) != 1 {
		t.Fatalf("related_tasks: %#v", overview["related_tasks"])
	}
	if related[0]["source_task_id"] != fx.source.ID || related[0]["inherited"] != true {
		t.Fatalf("related source provenance: %#v", related[0])
	}
	recentFacts, ok := related[0]["recent_facts"].([]map[string]any)
	foundSourceFact := false
	for _, fact := range recentFacts {
		if fact["id"] == fx.sourceFact {
			foundSourceFact = true
			break
		}
	}
	if !ok || !foundSourceFact {
		t.Fatalf("related fact summary: %#v", related[0]["recent_facts"])
	}
	if findings, fOK := related[0]["recent_findings"].([]map[string]any); !fOK || len(findings) == 0 || findings[0]["id"] != fx.sourceFinding {
		t.Fatalf("related finding summary: %#v", related[0]["recent_findings"])
	}
	results, ok := related[0]["recent_intent_results"].([]map[string]any)
	if !ok || len(results) == 0 || results[0]["id"] != fx.sourceIntent {
		t.Fatalf("terminal source intent was starved by newer live work: %#v", related[0]["recent_intent_results"])
	}
	if results[0]["result_summary"] != "shared trace marker" {
		t.Fatalf("terminal source intent result was not distilled: %#v", results[0])
	}
	coverage := mustAsMap(t, overview["coverage"])
	if coverage["host_count"] != 1 {
		t.Fatalf("inherited host context missing (want host_count=1): %#v", coverage)
	}
}

func verifyBlackboardReadTools(t *testing.T, fx blackboardFixture) {
	t.Helper()
	factsResp := mustAsMap(t, callReadJSON(t, fx.tools.listFacts(), `{}`))
	facts := mustAsSlice(t, factsResp["facts"])
	seenSource, seenGrand := false, false
	for _, raw := range facts {
		item := mustAsMap(t, raw)
		id := int64(mustAsFloat64(t, item["id"]))
		if id == fx.sourceFact {
			seenSource = item["inherited"] == true && int64(mustAsFloat64(t, item["source_task_id"])) == fx.source.ID
		}
		seenGrand = seenGrand || id == fx.grandFact
	}
	if !seenSource || seenGrand {
		t.Fatalf("list_facts direct-only: source=%v grand=%v payload=%#v", seenSource, seenGrand, facts)
	}

	findings := mustAsSlice(t, callReadJSON(t, fx.tools.listFindings(), `{}`))
	if len(findings) != 1 {
		t.Fatalf("list_findings: %#v", findings)
	}
	finding := mustAsMap(t, findings[0])
	if finding["inherited"] != true || int64(mustAsFloat64(t, finding["task_id"])) != fx.source.ID || int64(mustAsFloat64(t, finding["intent_id"])) != fx.sourceIntent {
		t.Fatalf("inherited finding provenance: %#v", finding)
	}

	detailInput := mustMarshalJSON(t, map[string]any{"id": fx.sourceFact})
	detail := mustAsMap(t, callReadJSON(t, fx.tools.nodeDetail(), string(detailInput)))
	if detail["inherited"] != true || int64(mustAsFloat64(t, detail["source_task_id"])) != fx.source.ID {
		t.Fatalf("inherited node detail: %#v", detail)
	}

	traceInput := mustMarshalJSON(t, map[string]any{"intent_id": fx.sourceIntent})
	trace := mustAsMap(t, callReadJSON(t, fx.tools.getWorkerTrace(), string(traceInput)))
	if trace["inherited"] != true || int64(mustAsFloat64(t, trace["source_task_id"])) != fx.source.ID {
		t.Fatalf("inherited trace: %#v", trace)
	}
	steps := mustAsSlice(t, trace["steps"])
	if len(steps) != 1 || int64(mustAsFloat64(t, mustAsMap(t, steps[0])["step_id"])) != fx.stepID {
		t.Fatalf("inherited trace steps: %#v", steps)
	}
	output := mustAsMap(t, callReadJSON(t, fx.tools.getWorkerOutput(), string(traceInput)))
	if output["inherited"] != true || output["final_text"] != "shared trace full detail" {
		t.Fatalf("inherited worker output: %#v", output)
	}

	search := mustAsMap(t, callReadJSON(t, fx.tools.searchAllWorkerTraces(), `{"q":"shared trace marker"}`))
	hits := mustAsSlice(t, search["hits"])
	if len(hits) != 1 || mustAsMap(t, hits[0])["inherited"] != true {
		t.Fatalf("inherited trace search: %#v", hits)
	}
}

// TestGetWorkerTraceStepIDsDegradeGracefully checks the five-step cap.
// get_worker_trace removes duplicate and invalid IDs, returns five steps, and lists omitted IDs.
func TestGetWorkerTraceStepIDsDegradeGracefully(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)

	task, err := d.CreateTask("trace-cap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "cap work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	var stepIDs []int64
	for i := range 6 {
		sid, appendErr := store.AppendActivity(db.Activity{
			NodeID: &intent, Worker: "w", Kind: "result", Tool: "HTTP",
			Summary: fmt.Sprintf("step %d", i), Detail: fmt.Sprintf("detail %d", i),
		})
		if appendErr != nil {
			t.Fatal(appendErr)
		}
		stepIDs = append(stepIDs, sid)
	}

	tools := NewToolSet(store, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())

	requested := []int64{stepIDs[0], stepIDs[0], 0, stepIDs[1], stepIDs[2], stepIDs[3], stepIDs[4], stepIDs[5]}
	input := mustMarshalJSON(t, map[string]any{"intent_id": intent, "step_ids": requested})
	res := mustAsMap(t, callReadJSON(t, tools.getWorkerTrace(), string(input)))

	returned := mustAsSlice(t, res["returned_step_ids"])
	if len(returned) != 5 {
		t.Fatalf("returned_step_ids=%v, want the first 5", res["returned_step_ids"])
	}
	wantReturned := []int64{stepIDs[0], stepIDs[1], stepIDs[2], stepIDs[3], stepIDs[4]}
	for i, raw := range returned {
		if int64(mustAsFloat64(t, raw)) != wantReturned[i] {
			t.Fatalf("returned[%d]=%v, want %d", i, raw, wantReturned[i])
		}
	}
	omitted := mustAsSlice(t, res["omitted_step_ids"])
	if len(omitted) != 1 || int64(mustAsFloat64(t, omitted[0])) != stepIDs[5] {
		t.Fatalf("omitted_step_ids=%v, want [%d]", res["omitted_step_ids"], stepIDs[5])
	}
	if mustAsString(t, res["notice"]) == "" {
		t.Fatalf("notice missing — model would not know a step was deferred")
	}
	if len(mustAsSlice(t, res["steps"])) != 5 {
		t.Fatalf("steps=%d, want 5 detail rows", len(mustAsSlice(t, res["steps"])))
	}

	okInput := mustMarshalJSON(t, map[string]any{"intent_id": intent, "step_ids": stepIDs[:3]})
	okRes := mustAsMap(t, callReadJSON(t, tools.getWorkerTrace(), string(okInput)))
	if _, hasNotice := okRes["notice"]; hasNotice {
		t.Fatalf("notice present for an in-cap request: %#v", okRes["notice"])
	}
	if _, hasOmitted := okRes["omitted_step_ids"]; hasOmitted {
		t.Fatalf("omitted_step_ids present for an in-cap request: %#v", okRes["omitted_step_ids"])
	}
}
