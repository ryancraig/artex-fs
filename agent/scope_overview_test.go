package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
)

type parsedScopeOverview struct {
	Note      string `json:"note"`
	Companies []struct {
		CompanyID int64 `json:"company_id"`
		Rules     []struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		} `json:"rules"`
		RuleCount int `json:"rule_count"`
	} `json:"companies"`
	Entries []struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Source string `json:"source"`
	} `json:"entries"`
	EntryCount int `json:"entry_count"`
}

func verifyRoleScopeOverview(
	t *testing.T,
	d *db.DB,
	assets *db.AssetStore,
	companies *db.CompanyStore,
	task *db.Task,
	role string,
	ownID, bigID int64,
	ownDomain, otherDomain string,
) {
	t.Helper()
	tools := NewToolSet(d.Exploration(task.ExplorationID), role)
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(assets, companies)

	// Worker overview omits coverage, and both roles receive the scope block.
	overview := tools.graphOverviewDataWithOptions(context.Background(), role == "planner")
	raw := mustMarshalJSON(t, overview["scope"])
	var block parsedScopeOverview
	if err := json.Unmarshal(raw, &block); err != nil || len(block.Companies) != 2 {
		t.Fatalf("%s: the overview has no usable scope block: %v %s", role, err, raw)
	}
	text := string(raw)
	if !strings.Contains(block.Note, "list_assets") || !strings.Contains(block.Note, "list_companies") {
		t.Errorf("%s: the note does not explain the empty asset list or the full rule list: %s", role, block.Note)
	}
	if strings.Contains(text, otherDomain) {
		t.Fatalf("%s: the overview carries the scope of an unlinked company: %s", role, text)
	}
	verifyOverviewScopeCompanies(t, role, block, ownID, bigID)
	if !strings.Contains(text, ownDomain) || !strings.Contains(text, "10.77.3.0/24") {
		t.Errorf("%s: the company's rules are missing: %s", role, text)
	}
	if block.EntryCount != 1 || len(block.Entries) != 1 || block.Entries[0].Value != "10.77.4.0/24" || block.Entries[0].Source != "manual" {
		t.Errorf("%s: stated targets: %+v count=%d", role, block.Entries, block.EntryCount)
	}
	if strings.Contains(text, "10.77.3.9") {
		t.Errorf("%s: a row derived from a recorded asset is listed as a stated target: %s", role, text)
	}

	// With a scope set and no assets recorded, coverage marks the scope as set.
	if role == "planner" {
		coverage := mustAsMap(t, overview["coverage"])
		if status := mustAsString(t, coverage["status"]); !strings.Contains(status, "scope set") {
			t.Errorf("coverage status of a new task with a scope: %q (%v)", status, coverage)
		}
	}
}

func verifyOverviewScopeCompanies(t *testing.T, role string, block parsedScopeOverview, ownID, bigID int64) {
	t.Helper()
	for _, c := range block.Companies {
		switch c.CompanyID {
		case ownID:
			if c.RuleCount != 2 || len(c.Rules) != 2 {
				t.Errorf("%s: own company: %+v", role, c)
			}
		case bigID:
			if c.RuleCount != scopeOverviewRulesPerCompany+5 || len(c.Rules) != scopeOverviewRulesPerCompany {
				t.Errorf("%s: the large company is not bounded: count=%d shown=%d", role, c.RuleCount, len(c.Rules))
			}
		default:
			t.Errorf("%s: unexpected company %d", role, c.CompanyID)
		}
	}
}

// TestOperatorScopeReachesTaskAgentsFromTheStart checks initial scope delivery.
// Both planner and worker overviews show linked company rules and task targets.
// Unlinked companies stay out of the overview.
func TestOperatorScopeReachesTaskAgentsFromTheStart(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	companies := d.Companies()
	assets := d.Assets()
	stamp := time.Now().UnixNano()

	newCompany := func(label string, rules ...string) int64 {
		t.Helper()
		id, _, err := companies.UpsertCompany(fmt.Sprintf("scope-tool-%s-%d", label, stamp), "")
		if err != nil {
			t.Fatal(err)
		}
		if added, _, _, errs := companies.AddScope(id, rules, "test"); added != len(rules) {
			t.Fatalf("seed %s scope: added=%d %v", label, added, errs)
		}
		return id
	}
	ownDomain := fmt.Sprintf("scope-tool-own-%d.invalid", stamp)
	otherDomain := fmt.Sprintf("scope-tool-other-%d.invalid", stamp)
	ownID := newCompany("own", ownDomain, "10.77.3.0/24")
	otherID := newCompany("other", otherDomain)
	many := make([]string, 0, scopeOverviewRulesPerCompany+5)
	for i := range scopeOverviewRulesPerCompany + 5 {
		many = append(many, fmt.Sprintf("scope-tool-big-%d-%d.invalid", i, stamp))
	}
	bigID := newCompany("big", many...)

	task, err := d.CreateTaskWithOptions("scope delivery", "goal", db.TaskCreateOptions{CompanyIDs: []int64{ownID, bigID}})
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)
	cleanupDeleteCompany(t, companies, ownID)
	cleanupDeleteCompany(t, companies, otherID)
	cleanupDeleteCompany(t, companies, bigID)

	if _, err := assets.AddAgentScope(task.ID, "cidr", "10.77.4.0/24", "", "manual"); err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(task.ID, "ip", "", "", "10.77.3.9"); err != nil {
		t.Fatal(err)
	}

	for _, role := range []string{"planner", "worker"} {
		verifyRoleScopeOverview(t, d, assets, companies, task, role, ownID, bigID, ownDomain, otherDomain)
	}
}

// TestScopeOverviewNeedsAScope verifies tasks without scope omit the scope block.
func TestScopeOverviewNeedsAScope(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	task, err := d.CreateTask("no scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)

	inTask := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	inTask.SetTaskID(task.ID)
	inTask.SetAssetStore(d.Assets(), d.Companies())
	overview := inTask.graphOverviewDataWithOptions(context.Background(), true)
	if _, ok := overview["scope"]; ok {
		t.Errorf("a task with no scope has a scope block: %v", overview["scope"])
	}
	if coverage := mustAsMap(t, overview["coverage"]); coverage["status"] != "scope not anchored" {
		t.Errorf("coverage status of a task with no scope: %v", coverage["status"])
	}

	outside := NewToolSet(d.Exploration(task.ExplorationID), "mainagent")
	outside.SetAssetStore(d.Assets(), d.Companies())
	if block := outside.scopeOverview(); block != nil {
		t.Errorf("outside a task: %v", block)
	}
}
