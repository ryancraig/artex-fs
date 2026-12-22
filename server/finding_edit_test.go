package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/report"
)

func TestReportExportsIncludeFindingRemark(t *testing.T) {
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	f := &db.Finding{
		ID:        42,
		Name:      "Admin export IDOR",
		VulnClass: "IDOR",
		Severity:  db.SeverityHigh,
		Status:    db.FindingConfirmed,
		Summary:   "A regular user can export administrator reports",
		Remark:    "Confirmed with the business team; fix due by Friday",
		Evidence:  "GET /api/export?id=1 HTTP/1.1",
		CreatedAt: now,
	}

	combined := report.FindingsMarkdown([]*db.Finding{f}, now)
	if !strings.Contains(combined, "**Notes:**\n\nConfirmed with the business team; fix due by Friday") {
		t.Fatalf("combined markdown missing remark:\n%s", combined)
	}
	single := report.SingleFindingMarkdown(f, now)
	if !strings.Contains(single, "## Notes\n\nConfirmed with the business team; fix due by Friday") {
		t.Fatalf("single markdown missing remark:\n%s", single)
	}
	csvOut := string(report.FindingsCSV([]*db.Finding{f}))
	if !strings.Contains(csvOut, "Notes") || !strings.Contains(csvOut, "Confirmed with the business team; fix due by Friday") {
		t.Fatalf("csv missing remark:\n%s", csvOut)
	}
}

func TestPatchFindingManualEditAndRemark(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { checkCleanup(t, "close database", pg.Close()) })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{
		ctx: ctx,
		m:   &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}},
	}

	vc := fmt.Sprintf("__test_patch_finding_%d__", time.Now().UnixNano())
	fid, err := pg.AddFinding(0, 0, vc, "original title", db.SeverityMedium, "original summary", "original evidence", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	t.Cleanup(func() { g3Exec(t, pg, `DELETE FROM findings WHERE id=$1`, fid) })

	patch := func(id string, payload string) *httptest.ResponseRecorder {
		req := newTestRequest(t, http.MethodPatch, "/api/exploration/findings/"+id, bytes.NewBufferString(payload))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.patchFinding(rec, req)
		return rec
	}
	idStr := fmt.Sprintf("%d", fid)

	// Empty payload must return 400.
	if w := patch(idStr, `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty patch: want 400 got %d %s", w.Code, w.Body.String())
	}

	// Over-limit remark must return 400 and must NOT partially mutate name.
	tooLong := strings.Repeat("注", db.MaxFindingRemarkRunes+1)
	badBody := mustMarshal(t, map[string]string{"name": "must not apply", "remark": tooLong})
	if w := patch(idStr, string(badBody)); w.Code != http.StatusBadRequest {
		t.Fatalf("over-limit remark: want 400 got %d %s", w.Code, w.Body.String())
	}
	before, err := pg.GetFinding(fid)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if before.Name != "original title" || before.Remark != "" {
		t.Fatalf("validation failure mutated row: %+v", before)
	}

	// Edit all fields at once.
	fullBody := mustMarshal(t, map[string]string{
		"name":      "manually edited title",
		"vulnclass": vc + "_edited",
		"severity":  db.SeverityCritical,
		"status":    db.FindingConfirmed,
		"summary":   "manually edited summary",
		"evidence":  "  indented evidence line\nline 2",
		"report":    "## Manual report\n\ndetails",
		"remark":    "  payment endpoint permissions need review  ",
	})
	w := patch(idStr, string(fullBody))
	if w.Code != http.StatusOK {
		t.Fatalf("full patch: want 200 got %d %s", w.Code, w.Body.String())
	}
	var dto FindingDTO
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode dto: %v", err)
	}
	if dto.Name != "manually edited title" || dto.VulnClass != vc+"_edited" || dto.Severity != db.SeverityCritical ||
		dto.Status != db.FindingConfirmed || dto.Summary != "manually edited summary" ||
		dto.Evidence != "  indented evidence line\nline 2" || dto.Report != "## Manual report\n\ndetails" ||
		dto.Remark != "payment endpoint permissions need review" {
		t.Fatalf("unexpected patched dto: %+v", dto)
	}

	// A patch that sets a blank remark clears it and persists cleanly.
	w = patch(idStr, `{"remark":"   "}`)
	if w.Code != http.StatusOK {
		t.Fatalf("clear remark: want 200 got %d %s", w.Code, w.Body.String())
	}
	var cleared FindingDTO
	if err := json.Unmarshal(w.Body.Bytes(), &cleared); err != nil {
		t.Fatalf("decode cleared dto: %v", err)
	}
	if cleared.Remark != "" || cleared.Name != "manually edited title" {
		t.Fatalf("unexpected cleared dto: %+v", cleared)
	}
}
