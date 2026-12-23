package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

func TestTaskAssetSharingOffAllowsManualAssociations(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer closeDBForTest(d)
	task, err := d.CreateTask("manual assets while sharing off", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)
	if task.ShareGlobalAssets {
		t.Fatal("task must default to sharing off")
	}
	var ids []int64
	defer func() { cleanupDeleteAssets(assets, ids...) }()
	for _, name := range []string{"selected", "unrelated"} {
		id, upErr := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("manual-sharing-%d-%s.invalid", task.ID, name)})
		if upErr != nil {
			t.Fatal(upErr)
		}
		ids = append(ids, id)
	}
	if got, scopeErr := assets.GetByIDsInScope(task.ID, ids); scopeErr != nil || len(got) != 0 {
		t.Fatalf("unassociated global assets must be invisible: got=%v err=%v", got, scopeErr)
	}
	if _, err = assets.AttachAssetsToTask(task.ID, ids[:1], "test asset explicitly selected by the user"); err != nil {
		t.Fatal(err)
	}
	got, err := assets.GetByIDsInScope(task.ID, ids)
	if err != nil || len(got) != 1 || got[0].ID != ids[0] {
		t.Fatalf("only the manually associated asset should be visible: got=%v err=%v", got, err)
	}
	query := fmt.Sprintf("id==%d OR id==%d", ids[0], ids[1])
	got, err = assets.QueryDSLInScope(query, "", task.ID, 10, 0)
	if err != nil || len(got) != 1 || got[0].ID != ids[0] {
		t.Fatalf("DSL must allow the association without exposing unrelated assets: got=%v err=%v", got, err)
	}
}

func TestTaskAssetSharingLegacyArchiveDefault(t *testing.T) {
	d, _, _ := testSetup(t)
	defer closeDBForTest(d)
	task, err := d.CreateTaskWithOptions("legacy sharing archive", "goal", TaskCreateOptions{ShareGlobalAssets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)
	var raw []byte
	if err = d.queryRowBG(`SELECT row_to_json(t) FROM tasks t WHERE id=$1`, task.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	if err = json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	delete(row, "share_global_assets")
	tx, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	if err := restoreTaskStub(context.Background(), tx, row, task.ID, 0); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err := queryRowTx(context.Background(), tx, `SELECT share_global_assets FROM tasks WHERE id=$1`, task.ID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("archives created before the sharing field must restore with sharing disabled")
	}
}

func TestIsolatedTaskAgentCannotAttachForeignCompanyScope(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer closeDBForTest(d)
	task, err := d.CreateTask("isolated company scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)
	otherID, _, err := companies.UpsertCompany(fmt.Sprintf("isolated-foreign-%d", task.ID), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteCompany(companies, otherID)

	if _, err := assets.AddAgentScope(task.ID, "company", fmt.Sprint(otherID), "agent guess", "agent"); err == nil {
		t.Fatal("agent must not attach an unlinked company while share_global_assets is off")
	}
	// Manual attach still works, and once linked an agent re-add succeeds.
	if _, err := assets.AddAgentScope(task.ID, "company", fmt.Sprint(otherID), "operator link", "manual"); err != nil {
		t.Fatalf("manual company link failed: %v", err)
	}
	if _, err := assets.AddAgentScope(task.ID, "company", fmt.Sprint(otherID), "already linked", "agent"); err != nil {
		t.Fatalf("already-linked company should be accepted: %v", err)
	}
}
