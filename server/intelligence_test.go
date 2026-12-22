package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
)

// checkIntelligenceSettings checks the default settings, the auto title
// switches and the recording switch. The test resets the auto title switches
// at the end.
func checkIntelligenceSettings(t *testing.T, s *Server, request credentialRequest) {
	t.Helper()
	if s.settingsPayload()[db.SettingTaskIntelligence] != true {
		t.Fatal("default must be on")
	}
	if s.settingsPayload()[db.SettingTaskAutoTitle] != false || s.settingsPayload()[db.SettingChatAutoTitle] != false {
		t.Fatal("auto title settings must default to off")
	}
	if r := request("PUT", "/api/settings", `{"task_auto_title_enabled":true,"chat_auto_title_enabled":true}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if !s.m.pg.GetBool(db.SettingTaskAutoTitle, false) || !s.m.pg.GetBool(db.SettingChatAutoTitle, false) {
		t.Fatal("auto title settings were not persisted")
	}
	t.Cleanup(func() {
		checkCleanup(t, "reset chat auto title", s.m.pg.SetBool(db.SettingChatAutoTitle, false))
		checkCleanup(t, "reset task auto title", s.m.pg.SetBool(db.SettingTaskAutoTitle, false))
	})
	if r := request("PUT", "/api/settings", `{"task_intelligence_enabled":false}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) {
		t.Fatal("disable setting not persisted")
	}
	if r := request("PUT", "/api/settings", `{"task_intelligence_enabled":true}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if !s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) {
		t.Fatal("setting not persisted")
	}
}

// checkIntelligenceTaskScope checks that an unrelated task cannot read or
// change the item. A task that inherits from the task can only read it.
func checkIntelligenceTaskScope(t *testing.T, s *Server, request credentialRequest, taskID, itemID int64) {
	t.Helper()
	other, err := s.m.pg.CreateTask("unrelated intel API", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { checkCleanup(t, "delete task", s.m.pg.DeleteTask(other.ID)) }()
	for _, method := range []string{"GET", "PATCH"} {
		r := request(method, fmt.Sprintf("/api/tasks/%d/intelligence/%d", other.ID, itemID), `{"status":"invalid"}`)
		if r.Code != 404 {
			t.Fatal("cross task access", method, r.Code, r.Body)
		}
	}
	if _, err = s.m.pg.ExecContext(t.Context(), `INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, other.ID, taskID); err != nil {
		t.Fatal(err)
	}
	r := request("GET", fmt.Sprintf("/api/tasks/%d/intelligence/%d", other.ID, itemID), "")
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	var got db.Intelligence
	if err = json.Unmarshal(r.Body.Bytes(), &got); err != nil || !got.Inherited {
		t.Fatal("missing inherited marker")
	}
	if r = request("PATCH", fmt.Sprintf("/api/tasks/%d/intelligence/%d", other.ID, itemID), `{"status":"invalid"}`); r.Code != 404 {
		t.Fatal("inherited mutation accepted")
	}
}

func TestIntelligenceHTTPSettingsAndScope(t *testing.T) {
	s, initial, request := trafficEvidenceServer(t)
	f, err := s.m.pg.GetFinding(initial.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	taskID := *f.TaskID
	if _, execErr := s.m.pg.ExecContext(t.Context(), `DELETE FROM settings WHERE key=$1`, db.SettingTaskIntelligence); execErr != nil {
		t.Fatal(execErr)
	}
	defer g1CleanupExec(t, s.m.pg, `DELETE FROM settings WHERE key=$1`, db.SettingTaskIntelligence)
	checkIntelligenceSettings(t, s, request)
	in := db.IntelligenceInput{Kind: "credential", Title: "test credential", Content: "local-api-fixture-secret", Evidence: "local fixture evidence", Confidence: "observed"}
	item, err := s.m.pg.RecordIntelligence(t.Context(), taskID, 0, "qa", in)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/tasks/%d/intelligence", taskID)
	r := request("GET", base, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), in.Content) || !strings.Contains(r.Body.String(), in.Evidence) {
		t.Fatalf("list omitted content or evidence: %d %s", r.Code, r.Body)
	}
	r = request("GET", fmt.Sprintf("%s/%d", base, item.ID), "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), in.Content) {
		t.Fatal("detail content missing", r.Code, r.Body)
	}
	if r = request("PATCH", fmt.Sprintf("%s/%d", base, item.ID), `{"status":"verified"}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	checkIntelligenceTaskScope(t, s, request, taskID, item.ID)
	if r = request("PUT", "/api/settings", `{"task_intelligence_enabled":false}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if r = request("GET", base, ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"total":1`) {
		t.Fatal("disable hid saved records")
	}
}
