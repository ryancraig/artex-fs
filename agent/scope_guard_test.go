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

func callToolText(t *testing.T, tool actool.CoreTool, input any) string {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	result, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	return result.Flatten()
}

func decodeToolJSON(t *testing.T, text string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode tool result: %v; raw=%s", err, text)
	}
	return out
}

type scopeGuardFixture struct {
	d           *db.DB
	companies   *db.CompanyStore
	assets      *db.AssetStore
	task        *db.Task
	tools       *ToolSet
	stamp       int64
	ownID       int64
	otherID     int64
	otherName   string
	otherDomain string
	namedHost   string
	namedRoot   string
	foundHost   string
	foundRoot   string
	foundIP     string
	foundNet    string
	newCompany  string
}

func setupScopeGuardFixture(t *testing.T) scopeGuardFixture {
	t.Helper()
	d := testDB(t)
	mustCloseDB(t, d)
	companies, assets := d.Companies(), d.Assets()
	stamp := time.Now().UnixNano()

	ownID, _, err := companies.UpsertCompany(fmt.Sprintf("guard-own-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	otherName := fmt.Sprintf("guard-other-%d", stamp)
	otherID, _, err := companies.UpsertCompany(otherName, "")
	if err != nil {
		t.Fatal(err)
	}
	otherDomain := fmt.Sprintf("guard-other-%d.invalid", stamp)
	if added, _, _, errs := companies.AddScope(otherID, []string{otherDomain}, "other engagement"); added != 1 {
		t.Fatalf("seed other company scope: %v", errs)
	}
	otherAssetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: otherDomain})
	if err != nil {
		t.Fatal(err)
	}

	namedHost := fmt.Sprintf("app.guard-target-%d.invalid", stamp)
	namedRoot := fmt.Sprintf("guard-target-%d.invalid", stamp)
	task, err := d.CreateTaskWithOptions("Test https://"+namedHost+"/login only", "find an injection point", db.TaskCreateOptions{
		CompanyIDs: []int64{ownID},
	})
	if err != nil {
		t.Fatal(err)
	}

	foundHost := fmt.Sprintf("api.guard-found-%d.invalid", stamp)
	foundRoot := fmt.Sprintf("guard-found-%d.invalid", stamp)
	foundHostID, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: foundHost, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	foundIP := fmt.Sprintf("198.51.%d.7", stamp%200)
	foundNet := fmt.Sprintf("198.51.%d.0/24", stamp%200)
	foundIPID, err := assets.UpsertIP(db.UpsertIPReq{IP: foundIP, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	newCompany := fmt.Sprintf("guard-new-%d", stamp)
	cleanupDeleteTask(t, d, task.ID)
	cleanupDeleteAssets(t, assets, otherAssetID, foundHostID, foundIPID)
	cleanupDeleteCompany(t, companies, ownID)
	cleanupDeleteCompany(t, companies, otherID)
	t.Cleanup(func() {
		if c, lookupErr := companies.GetCompanyByName(newCompany); lookupErr == nil && c != nil {
			if delErr := companies.DeleteCompany(c.ID); delErr != nil {
				t.Logf("cleanup new company %d: %v", c.ID, delErr)
			}
		}
	})

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(assets, companies)
	return scopeGuardFixture{
		d: d, companies: companies, assets: assets, task: task, tools: tools,
		stamp: stamp, ownID: ownID, otherID: otherID, otherName: otherName, otherDomain: otherDomain,
		namedHost: namedHost, namedRoot: namedRoot, foundHost: foundHost, foundRoot: foundRoot,
		foundIP: foundIP, foundNet: foundNet, newCompany: newCompany,
	}
}

func (fx scopeGuardFixture) visibleCompanies(t *testing.T) map[float64]bool {
	t.Helper()
	out := map[float64]bool{}
	listed := decodeToolJSON(t, callToolText(t, fx.tools.listCompanies(), map[string]any{}))
	for _, row := range mustAsSlice(t, listed["companies"]) {
		out[mustAsFloat64(t, mustAsMap(t, row)["id"])] = true
	}
	return out
}

func (fx scopeGuardFixture) scopeAdd(t *testing.T, kind, value string) (added bool, reason string) {
	t.Helper()
	out := decodeToolJSON(t, callToolText(t, fx.tools.addTaskScope(), map[string]any{"kind": kind, "value": value, "reason": "test"}))
	if errs, ok := out["errors"].(map[string]any); ok && len(errs) > 0 {
		return false, fmt.Sprint(errs["0"])
	}
	rows, ok := out["added"].([]any)
	return ok && len(rows) == 1, ""
}

// TestTaskAgentCannotPullOtherCompanyIntoScope checks company and scope boundaries.
// A task agent cannot see or pull another company into its test scope.
func TestTaskAgentCannotPullOtherCompanyIntoScope(t *testing.T) {
	fx := setupScopeGuardFixture(t)
	if seen := fx.visibleCompanies(t); len(seen) != 1 || !seen[float64(fx.ownID)] {
		t.Fatalf("list_companies leaked other companies to a task agent: %v", seen)
	}
	verifyTaskScopeRejections(t, fx)
	verifyTaskScopeAcceptance(t, fx)
	verifyCompanyAndAppGuards(t, fx)
	verifyShareGlobalAssetsGuards(t, fx)
	verifyManualCompanyLink(t, fx)
}

func verifyTaskScopeRejections(t *testing.T, fx scopeGuardFixture) {
	t.Helper()
	// Agents cannot add companies by name or ID, and absent companies get the same error.
	for _, value := range []string{fx.otherName, fmt.Sprint(fx.otherID), fmt.Sprintf("guard-missing-%d", fx.stamp)} {
		if ok, reason := fx.scopeAdd(t, "company", value); ok || !strings.Contains(reason, "cannot add a company") {
			t.Fatalf("company %q accepted or wrong refusal: ok=%v reason=%q", value, ok, reason)
		}
	}
	// Agents cannot pull another company domain from the shared asset store.
	for _, kind := range []string{"root_domain", "subdomain"} {
		if ok, reason := fx.scopeAdd(t, kind, fx.otherDomain); ok || !strings.Contains(reason, "neither named") {
			t.Fatalf("%s %s accepted or wrong refusal: ok=%v reason=%q", kind, fx.otherDomain, ok, reason)
		}
	}
	if ok, _ := fx.scopeAdd(t, "ip", "203.0.113.9"); ok {
		t.Fatal("an address the task never saw was accepted")
	}
}

func verifyTaskScopeAcceptance(t *testing.T, fx scopeGuardFixture) {
	t.Helper()
	for _, entry := range [][2]string{{"subdomain", fx.namedHost}, {"root_domain", fx.namedRoot}} {
		if ok, reason := fx.scopeAdd(t, entry[0], entry[1]); !ok {
			t.Fatalf("operator-named %s %s refused: %s", entry[0], entry[1], reason)
		}
	}
	for _, entry := range [][2]string{{"subdomain", fx.foundHost}, {"root_domain", fx.foundRoot}, {"ip", fx.foundIP}, {"cidr", fx.foundNet}} {
		if ok, reason := fx.scopeAdd(t, entry[0], entry[1]); !ok {
			t.Fatalf("discovered %s %s refused: %s", entry[0], entry[1], reason)
		}
	}
	if ok, reason := fx.scopeAdd(t, "cidr", "198.51.0.0/16"); ok || !strings.Contains(reason, "wider") {
		t.Fatalf("wide range accepted or wrong refusal: ok=%v reason=%q", ok, reason)
	}
}

func verifyCompanyAndAppGuards(t *testing.T, fx scopeGuardFixture) {
	t.Helper()
	for _, name := range []string{fx.otherName, fx.newCompany} {
		text := callToolText(t, fx.tools.addCompanyScope(), map[string]any{"company": name, "scope": fx.foundRoot, "reason": "test"})
		if !strings.Contains(text, "linked to this task") {
			t.Fatalf("add_company_scope on %q not refused: %s", name, text)
		}
	}
	if c, err := fx.companies.GetCompanyByName(fx.newCompany); err != nil || c != nil {
		t.Fatalf("a task agent created a company: %+v %v", c, err)
	}
	ownName := companiesName(t, fx.companies, fx.ownID)
	mixed := decodeToolJSON(t, callToolText(t, fx.tools.addCompanyScope(), map[string]any{
		"company": ownName, "scope": fx.foundRoot + "\n" + fx.otherDomain, "reason": "test",
	}))
	if mixed["added"] != float64(1) || mixed["rejected"] != float64(1) {
		t.Fatalf("add_company_scope did not filter by task evidence: %v", mixed)
	}

	// insert_assets rejects app records for companies outside the task.
	apps := decodeToolJSON(t, callToolText(t, fx.tools.insertAssets(), map[string]any{"assets": []map[string]any{
		{"type": "app", "app_name": fmt.Sprintf("guard-app-other-%d", fx.stamp), "company_id": fx.otherID},
		{"type": "app", "app_name": fmt.Sprintf("guard-app-own-%d", fx.stamp), "company_id": fx.ownID},
	}}))
	appErrors := mustAsSlice(t, apps["errors"])
	appResults := mustAsSlice(t, apps["results"])
	if len(appErrors) != 1 || len(appResults) != 1 || !strings.Contains(fmt.Sprint(appErrors[0]), "not linked to this task") {
		t.Fatalf("app attribution not limited to the task's companies: %v", apps)
	}
	var createdAppIDs []int64
	for _, row := range appResults {
		createdAppIDs = append(createdAppIDs, int64(mustAsFloat64(t, mustAsMap(t, row)["id"])))
	}
	cleanupDeleteAssets(t, fx.assets, createdAppIDs...)

	scope, err := fx.assets.ListTaskScope(fx.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range scope {
		if (row.CompanyID != nil && *row.CompanyID == fx.otherID) || row.Domain == fx.otherDomain {
			t.Fatalf("other company leaked into the task scope: %+v", row)
		}
	}
}

func verifyShareGlobalAssetsGuards(t *testing.T, fx scopeGuardFixture) {
	t.Helper()
	// Share global assets widens read access, and write guards stay strict.
	shareGlobal := func(on bool) {
		t.Helper()
		if _, err := fx.d.UpdateTask(fx.task.ID, db.TaskPatch{ShareGlobalAssets: &on}); err != nil {
			t.Fatal(err)
		}
	}
	shareGlobal(true)
	if seen := fx.visibleCompanies(t); !seen[float64(fx.ownID)] || !seen[float64(fx.otherID)] {
		t.Fatalf("a sharing task should list global companies: %v", seen)
	}
	if ok, reason := fx.scopeAdd(t, "company", fx.otherName); ok || !strings.Contains(reason, "cannot add a company") {
		t.Fatalf("sharing let an agent add a company: ok=%v reason=%q", ok, reason)
	}
	if ok, reason := fx.scopeAdd(t, "root_domain", fx.otherDomain); ok || !strings.Contains(reason, "neither named") {
		t.Fatalf("sharing let an agent add a shared domain: ok=%v reason=%q", ok, reason)
	}
	if text := callToolText(t, fx.tools.addCompanyScope(), map[string]any{"company": fx.otherName, "scope": fx.foundRoot, "reason": "test"}); !strings.Contains(text, "linked to this task") {
		t.Fatalf("sharing let an agent change another company's scope: %s", text)
	}
	shared := decodeToolJSON(t, callToolText(t, fx.tools.insertAssets(), map[string]any{"assets": []map[string]any{
		{"type": "app", "app_name": fmt.Sprintf("guard-app-shared-%d", fx.stamp), "company_id": fx.otherID},
	}}))
	if sharedErrors := mustAsSlice(t, shared["errors"]); len(sharedErrors) != 1 || !strings.Contains(fmt.Sprint(sharedErrors[0]), "not linked to this task") {
		t.Fatalf("sharing let an agent attribute an app to another company: %v", shared)
	}
	shareGlobal(false)
}

func verifyManualCompanyLink(t *testing.T, fx scopeGuardFixture) {
	t.Helper()
	if _, err := fx.assets.AddAgentScope(fx.task.ID, "company", fmt.Sprint(fx.otherID), "operator decision", "manual"); err != nil {
		t.Fatalf("manual company link refused: %v", err)
	}
	if seen := fx.visibleCompanies(t); len(seen) != 2 || !seen[float64(fx.otherID)] {
		t.Fatalf("operator-linked company not visible: %v", seen)
	}
}

// TestListCompaniesUnfilteredOutsideTask verifies platform assistants outside a task see all companies.
func TestListCompaniesUnfilteredOutsideTask(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	companies := d.Companies()
	name := fmt.Sprintf("guard-global-%d", time.Now().UnixNano())
	id, _, err := companies.UpsertCompany(name, "")
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteCompany(t, companies, id)

	tools := NewToolSet(nil, "auto")
	tools.SetAssetStore(d.Assets(), companies)
	listed := decodeToolJSON(t, callToolText(t, tools.listCompanies(), map[string]any{"search": name}))
	if rows := mustAsSlice(t, listed["companies"]); len(rows) != 1 {
		t.Fatalf("company not listed outside a task: %v", listed)
	}
}
