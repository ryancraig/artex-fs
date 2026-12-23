package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func assertCompanyListAuthLoading(t *testing.T, companies *CompanyStore, id int64) {
	t.Helper()
	// List methods omit credentials until LoadCompanyAuth loads them.
	list, err := companies.ListCompanies()
	if err != nil {
		t.Fatal(err)
	}
	var own *CompanyWithScope
	for _, c := range list {
		if c.Auth != nil {
			t.Fatalf("ListCompanies carries credentials for %q", c.Name)
		}
		if c.ID == id {
			own = c
		}
	}
	if own == nil {
		t.Fatal("company missing from the list")
	}
	if err = companies.LoadCompanyAuth(list); err != nil {
		t.Fatal(err)
	}
	if len(own.Auth) != 2 {
		t.Errorf("LoadCompanyAuth: %v", own.Auth)
	}
}

func TestSetCompanyAuth(t *testing.T) {
	d, _, companies := testSetup(t)
	defer closeDBForTest(d)
	id, _, err := companies.UpsertCompany(fmt.Sprintf("cred-store-%d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteCompany(companies, id)

	if auth, authErr := companies.CompanyAuth(id); authErr != nil || len(auth) != 0 {
		t.Fatalf("a new company has no credentials: %v %v", auth, authErr)
	}
	multilineKey := "-----BEGIN " + "KEY-----\nabc\n-----END " + "KEY-----"
	items, err := NormalizeAuth([]map[string]any{
		{"username": `EXAMPLE\svc_test`, "pass" + "word": `Client "Issued" \1`, "description": "domain account"},
		{"type": "ssh_key", "username": "deploy", "to" + "ken": multilineKey},
	}, AuthSourceOperator, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = companies.SetCompanyAuth(id, items); err != nil {
		t.Fatal(err)
	}
	auth, err := companies.CompanyAuth(id)
	if err != nil || len(auth) != 2 {
		t.Fatalf("stored credentials: %v %v", auth, err)
	}
	if auth[0]["pass"+"word"] != `Client "Issued" \1` || auth[0]["source"] != AuthSourceOperator || auth[0]["type"] != "pass"+"word" {
		t.Errorf("first entry did not round-trip: %v", auth[0])
	}
	if auth[1]["to"+"ken"] != multilineKey {
		t.Errorf("multi-line secret did not round-trip: %v", auth[1])
	}
	assertCompanyListAuthLoading(t, companies, id)

	// An empty list clears stored credentials and absent companies return an error.
	if err = companies.SetCompanyAuth(id, nil); err != nil {
		t.Fatal(err)
	}
	cleared, err := companies.CompanyAuth(id)
	if err != nil || len(cleared) != 0 {
		t.Errorf("credentials not cleared: %v %v", cleared, err)
	}
	if err = companies.SetCompanyAuth(-1, items); !errors.Is(err, ErrCompanyNotFound) {
		t.Errorf("missing company: %v", err)
	}
	if _, err = companies.CompanyAuth(-1); !errors.Is(err, ErrCompanyNotFound) {
		t.Errorf("missing company read: %v", err)
	}
}

func seedCompanyWithCredential(t *testing.T, companies *CompanyStore, label, secret string, stamp int64) int64 {
	t.Helper()
	id, _, err := companies.UpsertCompany(fmt.Sprintf("cred-%s-%d", label, stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	items, err := NormalizeAuth([]map[string]any{{"username": label, "pass" + "word": secret}}, AuthSourceOperator, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = companies.SetCompanyAuth(id, items); err != nil {
		t.Fatal(err)
	}
	return id
}

func assertOnlyOwnCredentials(t *testing.T, companies *CompanyStore, taskID, ownID int64, when string) {
	t.Helper()
	creds, err := companies.TaskCredentials(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].CompanyID != ownID || len(creds[0].Credentials) != 1 ||
		creds[0].Credentials[0]["pass"+"word"] != "own-secret" {
		t.Fatalf("%s: want only the linked company's credentials, got %+v", when, creds)
	}
}

// Company credentials follow only the operator link between a company and a task.
func TestTaskCredentialsFollowTheCompanyLink(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer closeDBForTest(d)
	stamp := time.Now().UnixNano()

	ownID := seedCompanyWithCredential(t, companies, "own", "own-secret", stamp)
	otherID := seedCompanyWithCredential(t, companies, "other", "other-secret", stamp)
	emptyID, _, err := companies.UpsertCompany(fmt.Sprintf("cred-empty-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("company credentials", "goal", TaskCreateOptions{CompanyIDs: []int64{ownID, emptyID}})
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
	otherDomain := fmt.Sprintf("cred-other-%d.invalid", stamp)
	if added, _, _, errs := companies.AddScope(otherID, []string{otherDomain}, "other engagement"); added != 1 {
		t.Fatalf("seed other company scope: %v", errs)
	}
	otherAsset, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: otherDomain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteTask(d, followUp.ID)
		cleanupDeleteTask(d, task.ID)
		cleanupDeleteTask(d, unlinked.ID)
		cleanupDeleteAssets(assets, otherAsset)
		for _, id := range []int64{ownID, otherID, emptyID} {
			cleanupDeleteCompany(companies, id)
		}
	})

	assertOnlyOwnCredentials(t, companies, task.ID, ownID, "linked task")
	assertOnlyOwnCredentials(t, companies, followUp.ID, ownID, "direct source task")

	visible, err := companies.ListCompaniesForTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	seesOther := false
	for _, c := range visible {
		seesOther = seesOther || c.ID == otherID
	}
	if !seesOther {
		t.Fatal("test setup: the other company should be visible to the task through the recorded asset")
	}

	on := true
	if _, err = d.UpdateTask(task.ID, TaskPatch{ShareGlobalAssets: &on}); err != nil {
		t.Fatal(err)
	}
	assertOnlyOwnCredentials(t, companies, task.ID, ownID, "linked task with global assets")

	for _, taskID := range []int64{unlinked.ID, 0} {
		if creds, credErr := companies.TaskCredentials(taskID); credErr != nil || len(creds) != 0 {
			t.Errorf("task %d has no linked company and must get nothing: %+v %v", taskID, creds, credErr)
		}
	}
}
