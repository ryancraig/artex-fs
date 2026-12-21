package db

import (
	"testing"
	"time"
)

func mustSetIntelligenceSettings(t *testing.T, d *DB, recording, agent, binding *bool) {
	t.Helper()
	if err := d.SetIntelligenceSettings(t.Context(), recording, agent, binding); err != nil {
		t.Fatal(err)
	}
}

func mustSetCredentialSettings(t *testing.T, d *DB, agent, binding *bool) {
	t.Helper()
	if err := d.SetCredentialAgentSettings(t.Context(), agent, binding); err != nil {
		t.Fatal(err)
	}
}

func mustGetIntelligence(t *testing.T, d *DB, id int64) *Intelligence {
	t.Helper()
	got, err := d.GetIntelligence(t.Context(), id)
	if err != nil || got == nil {
		t.Fatalf("get intelligence %d: got=%+v err=%v", id, got, err)
	}
	return got
}

func assertCredentialSwitchDependencies(t *testing.T, d *DB) {
	t.Helper()
	off, on := false, true
	mustSetIntelligenceSettings(t, d, &off, nil, nil)
	if err := d.SetCredentialAgentSettings(t.Context(), &on, nil); err == nil {
		t.Fatal("agent enabled without recording")
	}
	mustSetIntelligenceSettings(t, d, &on, nil, nil)
	mustSetCredentialSettings(t, d, &off, nil)
	if err := d.SetCredentialAgentSettings(t.Context(), nil, &on); err == nil {
		t.Fatal("binding allowed without parent")
	}
	mustSetCredentialSettings(t, d, &on, &on)
	if err := d.SetCredentialAgentSettings(t.Context(), &off, nil); err != nil || d.GetBool(SettingCredentialTraffic, true) {
		t.Fatal("parent off did not clear dependent switch", err)
	}
	mustSetCredentialSettings(t, d, &on, nil)
	mustSetIntelligenceSettings(t, d, &off, nil, nil)
	if d.GetBool(SettingCredentialAgent, true) || d.GetBool(SettingCredentialTraffic, true) {
		t.Fatal("recording off did not cascade")
	}
	mustSetIntelligenceSettings(t, d, &on, &on, nil)
}

func assertCredentialLeaseRecovery(t *testing.T, d *DB, taskID, itemID int64, first *Intelligence, result CredentialAnalysis) {
	t.Helper()
	off, on := false, true
	// Stale lease completions do not overwrite a newer lease.
	second, err := d.ClaimCredentialJob(t.Context(), true, taskID)
	if err != nil || second == nil {
		t.Fatal("late binding not queued", err)
	}
	stale := result
	stale.State = "error"
	if err = d.FinishCredentialJob(t.Context(), first, stale); err != nil {
		t.Fatal(err)
	}
	got := mustGetIntelligence(t, d, itemID)
	if got.Credentials.State != "processing" || got.Credentials.Lease != second.Credentials.Lease {
		t.Fatal("stale completion overwrote newer lease")
	}
	mustSetCredentialSettings(t, d, &off, nil)
	if err = d.FinishCredentialJob(t.Context(), second, result); err != nil {
		t.Fatal(err)
	}
	if got = mustGetIntelligence(t, d, itemID); got.Credentials.State != "queued" {
		t.Fatal("disabled job published")
	}
	mustSetCredentialSettings(t, d, &on, nil)
	third, err := d.ClaimCredentialJob(t.Context(), false, taskID)
	if err != nil || third == nil {
		t.Fatal("interrupted job not recoverable", err)
	}
	expiry := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	raw := mustMarshalJSON(t, expiry)
	if _, err = d.execBG(`UPDATE task_intelligence SET credential_analysis=jsonb_set(credential_analysis,'{lease_until}',$2::jsonb) WHERE id=$1`, itemID, string(raw)); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.ClaimCredentialJob(t.Context(), false, taskID)
	if err != nil || recovered == nil || recovered.Credentials.Lease == third.Credentials.Lease {
		t.Fatal("expired lease not recovered", err)
	}
}

func restoreCredentialSettings(t *testing.T, d *DB, oldRecording, oldAgent, oldBinding bool) {
	t.Helper()
	if err := d.SetBool(SettingTaskIntelligence, oldRecording); err != nil {
		t.Logf("restore recording setting: %v", err)
	}
	if err := d.SetCredentialAgentSettings(t.Context(), &oldAgent, nil); err != nil {
		t.Logf("restore agent setting: %v", err)
	}
	if oldAgent {
		if err := d.SetCredentialAgentSettings(t.Context(), nil, &oldBinding); err != nil {
			t.Logf("restore binding setting: %v", err)
		}
	}
}

func TestCredentialSwitchDependencyAndLeases(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDBForTest(d)
	oldRecording := d.GetBool(SettingTaskIntelligence, DefaultTaskIntelligence)
	oldAgent, oldBinding := d.GetBool(SettingCredentialAgent, false), d.GetBool(SettingCredentialTraffic, false)
	defer restoreCredentialSettings(t, d, oldRecording, oldAgent, oldBinding)
	assertCredentialSwitchDependencies(t, d)

	task, err := d.CreateTask("credential queue", "local fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupDeleteTask(d, task.ID)
	in := testIntelligenceInput()
	in.Status = "verified"
	item, err := d.RecordIntelligence(t.Context(), task.ID, 0, "qa", in)
	if err != nil {
		t.Fatal(err)
	}
	first, err := d.ClaimCredentialJob(t.Context(), false, task.ID)
	if err != nil || first == nil || first.ID != item.ID {
		t.Fatalf("claim %+v %v", first, err)
	}
	if duplicate, dupErr := d.ClaimCredentialJob(t.Context(), false, task.ID); dupErr != nil || duplicate != nil {
		t.Fatal("same lease claimed twice", duplicate, dupErr)
	}
	result := CredentialAnalysis{State: "ready", Method: "rules", SourceHash: CredentialSourceHash(in.Content), Accounts: []CredentialAccount{{Username: "qa", Password: "local-fixture-secret"}}, TrafficState: "off"}
	if err = d.FinishCredentialJob(t.Context(), first, result); err != nil {
		t.Fatal(err)
	}
	got := mustGetIntelligence(t, d, item.ID)
	if got.Credentials == nil || got.Credentials.State != "ready" || got.Status != "verified" || got.Content != in.Content {
		t.Fatalf("result: %+v", got)
	}
	if duplicate, dupErr := d.ClaimCredentialJob(t.Context(), false, task.ID); dupErr != nil || duplicate != nil {
		t.Fatal("ready record reprocessed")
	}
	assertCredentialLeaseRecovery(t, d, task.ID, item.ID, first, result)
}
