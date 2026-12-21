package server

import (
	"fmt"
	"testing"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/fingerprint"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

// TestResponsesAgreeWithContracts compares the main responses with their closed
// contracts. A new field in a response must also be in its contract.
func TestResponsesAgreeWithContracts(t *testing.T) {
	s, first, request := trafficEvidenceServer(t)
	f, err := s.m.pg.GetFinding(first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.pg.GetTask(*f.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	made, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test", VulnClass: "IDOR", Name: "Contract", Severity: "high",
		Summary: "contract", Evidence: "response",
		Location: fingerprint.Location{Weakness: "CWE-639", Target: "example.com", Method: "GET", Path: "/orders/1", Parameter: "id"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := request("PUT", fmt.Sprintf("/api/tasks/%d/scope-policy", task.ID), `{"allowed_hosts":["example.com"]}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	v, err := cueschema.Shared()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, definition string
		status           int
	}{
		{"/api/health", "#HealthResponse", 200},
		{"/api/version", "#VersionResponse", 200},
		{"/api/tasks", "#TaskListResponse", 200},
		{fmt.Sprintf("/api/tasks/%d", task.ID), "#TaskResponse", 200},
		{fmt.Sprintf("/api/tasks/%d/scope-policy", task.ID), "#TaskScopeResponse", 200},
		{"/api/tasks/999999999", "#ErrorResponse", 404},
		{"/api/exploration/findings", "#FindingListResponse", 200},
		{fmt.Sprintf("/api/exploration/findings?task=%d", task.ID), "#FindingListResponse", 200},
		{"/api/exploration/findings?page=1&limit=5", "#FindingPageResponse", 200},
		{fmt.Sprintf("/api/exploration/findings/%d", made.FindingID), "#FindingResponse", 200},
		{fmt.Sprintf("/api/exploration/findings/%d", first.FindingID), "#FindingResponse", 200},
	} {
		r := request("GET", tc.path, "")
		if r.Code != tc.status {
			t.Errorf("%s: status %d, want %d: %s", tc.path, r.Code, tc.status, r.Body)
			continue
		}
		if err := v.Verify(tc.definition, r.Body.Bytes(), nil); err != nil {
			t.Errorf("%s: %v", tc.path, err)
		}
	}
	envelope := request("GET", "/api/exploration/findings/export?format=envelope", "")
	if err := v.Verify("#PentestReport", envelope.Body.Bytes(), nil); err != nil {
		t.Errorf("envelope: %v", err)
	}
}
