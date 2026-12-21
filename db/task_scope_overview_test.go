package db

import (
	"fmt"
	"testing"
	"time"
)

func seedOverviewCompany(t *testing.T, companies *CompanyStore, stamp int64, label string, rules ...string) int64 {
	t.Helper()
	id, _, err := companies.UpsertCompany(fmt.Sprintf("scope-ov-%s-%d", label, stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	if added, _, _, errs := companies.AddScope(id, rules, "test"); added != len(rules) {
		t.Fatalf("seed %s scope: added=%d %v", label, added, errs)
	}
	return id
}

func assertOverviewCompanyScopes(t *testing.T, companies *CompanyStore, label string, taskID, firstID, secondID int64, firstDomain string) {
	t.Helper()
	scopes, err := companies.TaskCompanyScopes(taskID, 30, 60)
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 || scopes[0].CompanyID != firstID || scopes[1].CompanyID != secondID {
		t.Fatalf("%s: companies=%+v", label, scopes)
	}
	if scopes[0].RuleCount != 3 || len(scopes[0].Rules) != 3 || scopes[0].Rules[0].Domain != firstDomain {
		t.Errorf("%s: first company: %+v", label, scopes[0])
	}
	if scopes[1].RuleCount != 2 || len(scopes[1].Rules) != 2 {
		t.Errorf("%s: second company: %+v", label, scopes[1])
	}
}

func TestTaskScopeOverviewFollowsTheCompanyLink(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer closeDBForTest(d)
	stamp := time.Now().UnixNano()
	domain := func(label string, n int) string { return fmt.Sprintf("scope-ov-%s-%d-%d.invalid", label, n, stamp) }
	firstID := seedOverviewCompany(t, companies, stamp, "a", domain("a", 1), domain("a", 2), domain("a", 3))
	secondID := seedOverviewCompany(t, companies, stamp, "b", domain("b", 1), domain("b", 2))
	otherID := seedOverviewCompany(t, companies, stamp, "other", domain("other", 1))

	task, err := d.CreateTaskWithOptions("scope overview", "goal", TaskCreateOptions{CompanyIDs: []int64{firstID, secondID}})
	if err != nil {
		t.Fatal(err)
	}
	unlinked, err := d.CreateTask("no company", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	followUp, err := d.CreateTaskWithOptions("follow-up", "goal", TaskCreateOptions{SourceTaskIDs: []int64{task.ID}})
	if err != nil {
		t.Fatal(err)
	}
	otherAsset, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain("other", 1), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteTask(d, followUp.ID)
		cleanupDeleteTask(d, task.ID)
		cleanupDeleteTask(d, unlinked.ID)
		cleanupDeleteAssets(assets, otherAsset)
		for _, id := range []int64{firstID, secondID, otherID} {
			cleanupDeleteCompany(companies, id)
		}
	})

	assertOverviewCompanyScopes(t, companies, "linked task", task.ID, firstID, secondID, domain("a", 1))
	assertOverviewCompanyScopes(t, companies, "follow-up of the linked task", followUp.ID, firstID, secondID, domain("a", 1))
	sharing := true
	if _, err = d.UpdateTask(task.ID, TaskPatch{ShareGlobalAssets: &sharing}); err != nil {
		t.Fatal(err)
	}
	assertOverviewCompanyScopes(t, companies, "linked task sharing global assets", task.ID, firstID, secondID, domain("a", 1))
	assertOverviewBoundsAndEmpty(t, companies, task.ID, unlinked.ID)
}

func assertOverviewBoundsAndEmpty(t *testing.T, companies *CompanyStore, taskID, unlinkedID int64) {
	t.Helper()
	bounded, err := companies.TaskCompanyScopes(taskID, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(bounded) != 2 || len(bounded[0].Rules) != 2 || bounded[0].RuleCount != 3 || len(bounded[1].Rules) != 1 || bounded[1].RuleCount != 2 {
		t.Errorf("bounded: %+v", bounded)
	}
	spent, err := companies.TaskCompanyScopes(taskID, 3, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(spent) != 2 || len(spent[0].Rules) != 3 || len(spent[1].Rules) != 0 || spent[1].RuleCount != 2 {
		t.Errorf("budget spent on the first company: %+v", spent)
	}
	for label, id := range map[string]int64{"unlinked task": unlinkedID, "no task": 0} {
		scopes, scopeErr := companies.TaskCompanyScopes(id, 30, 60)
		if scopeErr != nil || len(scopes) != 0 {
			t.Errorf("%s: %+v %v", label, scopes, scopeErr)
		}
	}
}

func TestListStatedTaskScope(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer closeDBForTest(d)
	stamp := time.Now().UnixNano()
	companyID, _, err := companies.UpsertCompany(fmt.Sprintf("scope-stated-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("stated scope", "goal", TaskCreateOptions{CompanyIDs: []int64{companyID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteTask(d, task.ID)
		cleanupDeleteCompany(companies, companyID)
	})

	if entries, total, scopeErr := assets.ListStatedTaskScope(task.ID, 10); scopeErr != nil || total != 0 || len(entries) != 0 {
		t.Fatalf("a company link is not a stated target: %+v total=%d %v", entries, total, scopeErr)
	}
	agentDomain := fmt.Sprintf("scope-stated-%d.invalid", stamp)
	if err = assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: agentDomain, Source: "agent"}); err != nil {
		t.Fatal(err)
	}
	if _, err = assets.AddAgentScope(task.ID, "cidr", "10.77.2.0/24", "", "manual"); err != nil {
		t.Fatal(err)
	}
	if err = assets.AddAutoScope(task.ID, "ip", "", "", "10.77.1.5"); err != nil {
		t.Fatal(err)
	}

	entries, total, err := assets.ListStatedTaskScope(task.ID, 10)
	if err != nil || total != 2 || len(entries) != 2 {
		t.Fatalf("entries=%+v total=%d err=%v", entries, total, err)
	}
	if entries[0].Kind != "cidr" || entries[0].Net != "10.77.2.0/24" || entries[0].Source != "manual" {
		t.Errorf("the operator's row is not first: %+v", entries[0])
	}
	if entries[1].Domain != agentDomain || entries[1].Source != "agent" {
		t.Errorf("second row: %+v", entries[1])
	}
	limited, total, err := assets.ListStatedTaskScope(task.ID, 1)
	if err != nil || total != 2 || len(limited) != 1 || limited[0].Source != "manual" {
		t.Errorf("limited: %+v total=%d %v", limited, total, err)
	}
	if zeroEntries, zeroTotal, zeroErr := assets.ListStatedTaskScope(0, 10); zeroErr != nil || zeroTotal != 0 || len(zeroEntries) != 0 {
		t.Errorf("no task: %+v total=%d %v", zeroEntries, zeroTotal, zeroErr)
	}
}
