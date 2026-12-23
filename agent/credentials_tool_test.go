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

func verifyRoleCredentialsAccess(
	t *testing.T,
	d *db.DB,
	companies *db.CompanyStore,
	task *db.Task,
	role string,
	sharing bool,
	ownSecret, otherSecret string,
) {
	t.Helper()
	tools := NewToolSet(d.Exploration(task.ExplorationID), role)
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), companies)

	// Worker overview omits coverage, and both roles receive the credentials block.
	overview := tools.graphOverviewDataWithOptions(context.Background(), role == "planner")
	block, ok := overview["credentials"].(map[string]any)
	if !ok {
		t.Fatalf("%s sharing=%v: the overview has no credentials block", role, sharing)
	}
	raw, err := json.Marshal(block)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, ownSecret) || strings.Contains(text, otherSecret) {
		t.Fatalf("%s sharing=%v: the overview carries a secret value: %s", role, sharing, text)
	}
	if !strings.Contains(text, `EXAMPLE\\svc_test`) || !strings.Contains(text, "api_key") || !strings.Contains(text, "list_credentials") {
		t.Errorf("%s sharing=%v: the overview does not name the credentials or the tool: %s", role, sharing, text)
	}
	if strings.Contains(text, "other-admin") {
		t.Errorf("%s sharing=%v: the overview names another engagement's credential: %s", role, sharing, text)
	}
	if strings.Contains(text, strings.Repeat("d", credentialNoteRunes+1)) {
		t.Errorf("%s sharing=%v: the note is not truncated in the overview", role, sharing)
	}

	listed := callToolText(t, tools.listCredentials(), map[string]any{})
	if !strings.Contains(listed, ownSecret) || !strings.Contains(listed, ownSecret+"-key") {
		t.Errorf("%s sharing=%v: list_credentials does not return the values: %s", role, sharing, listed)
	}
	if strings.Contains(listed, otherSecret) || strings.Contains(listed, "other-admin") {
		t.Fatalf("%s sharing=%v: list_credentials returned another engagement's credential: %s", role, sharing, listed)
	}
	if got := decodeToolJSON(t, listed)["count"]; got != float64(2) {
		t.Errorf("%s sharing=%v: count=%v", role, sharing, got)
	}

	if role == "planner" {
		if out := callToolText(t, tools.listCompanies(), map[string]any{}); strings.Contains(out, ownSecret) || strings.Contains(out, otherSecret) {
			t.Fatalf("sharing=%v: list_companies carries credentials: %s", sharing, out)
		}
	}
}

func verifyCredentialsToolCatalog(t *testing.T) {
	t.Helper()
	hasTool := func(role string) bool {
		ts := NewToolSet(nil, role)
		set := ts.PlannerTools()
		if role == "worker" {
			set = ts.WorkerTools()
		}
		for _, tool := range set {
			if tool.Name() == "list_credentials" {
				return true
			}
		}
		return false
	}
	if !hasTool("planner") || !hasTool("worker") {
		t.Error("list_credentials is missing from the planner or worker tool set")
	}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "list_credentials" && strings.Join(seed.Agents, ",") != "planner,worker" {
			t.Errorf("list_credentials default bindings: %v", seed.Agents)
		}
	}
}

// TestCompanyCredentialsReachTaskAgentsFromTheStart checks linked company credentials.
// Task overviews list credential names without secrets, and list_credentials returns values.
// Unlinked companies stay hidden even when a task shares global assets.
func TestCompanyCredentialsReachTaskAgentsFromTheStart(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	companies := d.Companies()
	stamp := time.Now().UnixNano()

	store := func(label string, entries ...map[string]any) int64 {
		t.Helper()
		id, _, err := companies.UpsertCompany(fmt.Sprintf("cred-tool-%s-%d", label, stamp), "")
		if err != nil {
			t.Fatal(err)
		}
		items, err := db.NormalizeAuth(entries, db.AuthSourceOperator, true)
		if err != nil {
			t.Fatal(err)
		}
		if setErr := companies.SetCompanyAuth(id, items); setErr != nil {
			t.Fatal(setErr)
		}
		return id
	}
	const ownSecret, otherSecret = "Own-Engagement-Secret-1", "Other-Engagement-Secret-1"
	ownID := store("own",
		map[string]any{"username": `EXAMPLE\svc_test`, "password": ownSecret, "description": strings.Repeat("d", credentialNoteRunes+50), "status": "valid"},
		map[string]any{"type": "api_key", "token": ownSecret + "-key"})
	otherID := store("other", map[string]any{"username": "other-admin", "password": otherSecret})

	task, err := d.CreateTaskWithOptions("credential delivery", "goal", db.TaskCreateOptions{CompanyIDs: []int64{ownID}})
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)
	cleanupDeleteCompany(t, companies, ownID)
	cleanupDeleteCompany(t, companies, otherID)

	for _, sharing := range []bool{false, true} {
		if _, updateErr := d.UpdateTask(task.ID, db.TaskPatch{ShareGlobalAssets: &sharing}); updateErr != nil {
			t.Fatal(updateErr)
		}
		for _, role := range []string{"planner", "worker"} {
			verifyRoleCredentialsAccess(t, d, companies, task, role, sharing, ownSecret, otherSecret)
		}
	}
	verifyCredentialsToolCatalog(t)
}

// TestCompanyCredentialsNeedALinkedTask checks that unlinked tasks receive no credentials.
func TestCompanyCredentialsNeedALinkedTask(t *testing.T) {
	d := testDB(t)
	mustCloseDB(t, d)
	companies := d.Companies()
	stamp := time.Now().UnixNano()
	id, _, err := companies.UpsertCompany(fmt.Sprintf("cred-tool-unlinked-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	items, err := db.NormalizeAuth([]map[string]any{{"username": "admin", "password": "Unlinked-Secret-1"}}, db.AuthSourceOperator, true)
	if err != nil {
		t.Fatal(err)
	}
	if setErr := companies.SetCompanyAuth(id, items); setErr != nil {
		t.Fatal(setErr)
	}
	task, err := d.CreateTask("no linked company", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupDeleteTask(t, d, task.ID)
	cleanupDeleteCompany(t, companies, id)

	inTask := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	inTask.SetTaskID(task.ID)
	inTask.SetAssetStore(d.Assets(), companies)
	if _, ok := inTask.graphOverviewDataWithOptions(context.Background(), false)["credentials"]; ok {
		t.Error("a task with no linked company has a credentials block")
	}
	if out := callToolText(t, inTask.listCredentials(), map[string]any{}); strings.Contains(out, "Unlinked-Secret-1") || decodeToolJSON(t, out)["count"] != float64(0) {
		t.Errorf("a task with no linked company got credentials: %s", out)
	}

	outside := NewToolSet(d.Exploration(task.ExplorationID), "mainagent")
	outside.SetAssetStore(d.Assets(), companies)
	if out := callToolText(t, outside.listCredentials(), map[string]any{}); strings.Contains(out, "Unlinked-Secret-1") || !strings.Contains(out, "inside a task") {
		t.Errorf("outside a task: %s", out)
	}
	if out := callToolText(t, NewToolSet(nil, "worker").listCredentials(), map[string]any{}); !strings.Contains(out, "not enabled") {
		t.Errorf("nil store: %s", out)
	}
}
