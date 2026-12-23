package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
)

// ensureReporterAgent creates the reporter agent that seedFindingCaseTools binds
// its tools to. These tests build the server without the startup seeds, so an
// isolated test database has no such agent. Without it, seedFindingCaseTools returns early.
func ensureReporterAgent(t *testing.T, pg *db.DB) {
	t.Helper()
	existing, err := pg.GetAgentByKey("reporter")
	if err != nil {
		t.Fatal(err)
	}
	if existing != nil {
		return
	}
	if _, err := pg.CreateAgent("reporter", reporterAgentName, reporterAgentDescription); err != nil {
		t.Fatal(err)
	}
}

// testCaseServer returns a server on the test database with one task and
// three findings of that task.
func testCaseServer(t *testing.T) (s *Server, taskID int64, ids []int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "close database", pg.Close()) })
	task, err := pg.CreateTask("case server", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ids = []int64{}
	for _, sev := range []string{"high", "medium", "low"} {
		id, err := pg.AddFinding(task.ID, 0, "IDOR", "orders", sev, "same endpoint", "proof "+sev, "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	t.Cleanup(func() {
		g3Exec(t, pg, `DELETE FROM findings WHERE task_id=$1`, task.ID)
		checkCleanup(t, "delete task", pg.DeleteTask(task.ID))
	})
	return &Server{ctx: t.Context(), m: &Manager{pg: pg}}, task.ID, ids
}

// findingCaseMigrationCase is one start state of the finding case tools.
type findingCaseMigrationCase struct {
	name          string
	v1, v2, fresh bool
}

func TestFindingCaseToolMigrationPreservesBindings(t *testing.T) {
	s, _, _ := testCaseServer(t)
	pg := s.m.pg
	t.Cleanup(g3RestoreSettings(t, pg, "finding_case_tools_v1", "finding_case_tools_v2_review", "finding_case_tools_v3_review", "finding_case_tools_v4_auto_merge"))
	preserveFindingCaseTools(t, s)
	for _, tc := range []findingCaseMigrationCase{
		{name: "fresh", fresh: true},
		{name: "initial"},
		{name: "v1_to_v3", v1: true},
		{name: "v2_to_v3", v1: true, v2: true},
		{name: "v2_without_v1_flag", v2: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prepareFindingCaseToolMigration(t, s, &tc)
			ensureReporterAgent(t, pg)
			s.seedFindingCaseTools(context.Background())
			checkFindingCaseToolsMigrated(t, s, &tc)
			for _, flag := range []string{"finding_case_tools_v2_review", "finding_case_tools_v3_review", "finding_case_tools_v4_auto_merge"} {
				if value, _, err := pg.GetSetting(flag); err != nil || value != "true" {
					t.Fatalf("migration flag %s not saved: %q, %v", flag, value, err)
				}
			}
			checkFindingCaseRefreshKeepsUnbinding(t, s)
		})
	}
}

// preserveFindingCaseTools saves the catalog rows of the finding case tools
// and puts them back in t.Cleanup. Then it seeds each tool.
func preserveFindingCaseTools(t *testing.T, s *Server) {
	t.Helper()
	pg := s.m.pg
	for _, tool := range s.findingCaseTools() {
		key := tool.Name()
		old, err := pg.GetTool(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if old == nil {
				g3Exec(t, pg, `DELETE FROM tools WHERE key=$1`, key)
				return
			}
			bindings := mustMarshal(t, old.Agents)
			if err := pg.UpdateTool(key, old.Description, old.Schema, bindings, old.Enabled); err != nil {
				t.Error(err)
			}
		})
		if err := pg.SeedTool(key, tool.Description(), nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// prepareFindingCaseToolMigration sets the version flags and the tool rows
// to the start state of tc.
func prepareFindingCaseToolMigration(t *testing.T, s *Server, tc *findingCaseMigrationCase) {
	t.Helper()
	pg := s.m.pg
	for flag, value := range map[string]bool{
		"finding_case_tools_v1":            tc.v1,
		"finding_case_tools_v2_review":     tc.v2,
		"finding_case_tools_v3_review":     false,
		"finding_case_tools_v4_auto_merge": false,
	} {
		if value {
			if err := pg.SetSetting(flag, "true"); err != nil {
				t.Fatal(err)
			}
		} else if _, err := pg.ExecContext(t.Context(), `DELETE FROM settings WHERE key=$1`, flag); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range s.findingCaseTools() {
		if tc.fresh {
			if _, err := pg.ExecContext(t.Context(), `DELETE FROM tools WHERE key=$1`, tool.Name()); err != nil {
				t.Fatal(err)
			}
		} else if err := pg.UpdateTool(tool.Name(), "old description", json.RawMessage(`{}`), json.RawMessage(`["custom-agent"]`), false); err != nil {
			t.Fatal(err)
		}
	}
}

// checkFindingCaseToolsMigrated checks the bindings, the enabled state, the
// description and the schema of each finding case tool after the seed.
func checkFindingCaseToolsMigrated(t *testing.T, s *Server, tc *findingCaseMigrationCase) {
	t.Helper()
	for _, tool := range s.findingCaseTools() {
		row, err := s.m.pg.GetTool(tool.Name())
		if err != nil || row == nil {
			t.Fatal("missing tool", tool.Name(), err)
		}
		wantReporter := !tc.v2 && (!tc.v1 || tool.Name() == "complete_finding_case_review")
		if contains(row.Agents, "reporter") != wantReporter || contains(row.Agents, "custom-agent") == tc.fresh || row.Enabled != tc.fresh {
			t.Fatalf("binding/enabled configuration changed incorrectly: %+v", row)
		}
		if row.Description != tool.Description() || len(row.Schema) <= 2 {
			t.Fatalf("description/schema not refreshed: %+v", row)
		}
	}
}

// checkFindingCaseRefreshKeepsUnbinding removes the reporter from each tool
// and checks that a second seed does not bind it again.
func checkFindingCaseRefreshKeepsUnbinding(t *testing.T, s *Server) {
	t.Helper()
	pg := s.m.pg
	for _, tool := range s.findingCaseTools() {
		if err := pg.RemoveAgentFromTool("reporter", tool.Name()); err != nil {
			t.Fatal(err)
		}
	}
	// A refresh retry must not migrate the legacy bindings a second time.
	if err := pg.SetSetting("finding_case_tools_v4_auto_merge", "false"); err != nil {
		t.Fatal(err)
	}
	ensureReporterAgent(t, pg)
	s.seedFindingCaseTools(context.Background())
	for _, tool := range s.findingCaseTools() {
		row, err := pg.GetTool(tool.Name())
		if err != nil || row == nil || contains(row.Agents, "reporter") {
			t.Fatal("refresh restored an operator-removed binding", row, err)
		}
	}
}

func TestFindingCaseAPIPaginationAndTools(t *testing.T) {
	s, task, ids := testCaseServer(t)
	ctx := context.Background()
	a := findingCaseRequest{TaskID: json.RawMessage(fmt.Sprint(task)), Title: "Order IDOR", Reason: "same check"}
	for _, id := range ids {
		a.IDs = append(a.IDs, json.RawMessage(fmt.Sprint(id)))
	}
	result, err := s.performFindingCaseTool(ctx, "merge_finding_records", a)
	if err != nil {
		t.Fatal(err)
	}
	cid := g3As[map[string]string](t, result, "merge result")["case_id"]
	r := newTestRequest(t, "GET", fmt.Sprintf("/api/exploration/finding-cases?task_id=%d&severity=low&page=1&limit=1", task), http.NoBody)
	w := httptest.NewRecorder()
	s.listFindingCases(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var page struct {
		Total int `json:"total"`
		Items []struct {
			Case    db.FindingCase `json:"case"`
			Matched []int64        `json:"matched_ids"`
		} `json:"items"`
	}
	if decodeErr := json.Unmarshal(w.Body.Bytes(), &page); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if page.Total != 1 || page.Items[0].Case.Count != 3 || page.Items[0].Case.Report != "" || len(page.Items[0].Matched) != 1 {
		t.Fatalf("page %+v", page)
	}
	r = newTestRequest(t, "GET", "/", http.NoBody)
	r.SetPathValue("id", cid)
	w = httptest.NewRecorder()
	s.getFindingCaseMembers(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "proof high") {
		t.Fatal(w.Code, w.Body)
	}
	a.CaseID = json.RawMessage(cid)
	result, err = s.performFindingCaseTool(ctx, "get_finding_case", a)
	if err != nil {
		t.Fatal(err)
	}
	c := g3As[*db.FindingCase](t, g3As[map[string]any](t, result, "get_finding_case result")["case"], "finding case")
	a.Version = c.Version
	a.Report = completeFindingReviewReport
	a.Severity = "high"
	a.SeverityReason = "verified data disclosure"
	if _, err := s.performFindingCaseTool(ctx, "update_finding_case_report", a); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.ExecContext(t.Context(), `UPDATE findings SET evidence='new data' WHERE id=$1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.performFindingCaseTool(ctx, "update_finding_case_report", a); !errors.Is(err, db.ErrFindingCaseConflict) {
		t.Fatalf("stale report accepted %v", err)
	}
}
func TestFindingCaseConsolidatedExportPreservesScope(t *testing.T) {
	s, task, ids := testCaseServer(t)
	ctx := context.Background()
	cid, err := s.m.pg.MergeFindingCase(ctx, task, ids, "Order IDOR", "same", "reporter")
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.m.pg.GetFindingCase(cid)
	if err != nil || c == nil {
		t.Fatalf("GetFindingCase: %+v %v", c, err)
	}
	if updateErr := s.m.pg.UpdateFindingCaseReport(ctx, cid, c.Version, "Order IDOR", "complete report", "high", "verified"); updateErr != nil {
		t.Fatal(updateErr)
	}
	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{}, ids[:1])
	if err != nil {
		t.Fatal(err)
	}
	expanded, plan, err := s.prepareFindingCaseExport(fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(expanded) != 3 {
		t.Fatal("selected one child did not include complete group")
	}
	out, err := s.consolidateFindingCaseExport(expanded, plan, false)
	if err != nil || len(out) != 1 || out[0].Report != "complete report" || !strings.Contains(out[0].Summary, fmt.Sprint(ids[2])) {
		t.Fatalf("unified %+v %v", out, err)
	}
	out, err = s.consolidateFindingCaseExport(expanded, plan, true)
	if err != nil || len(out) != 4 {
		t.Fatalf("originals lost %d %v", len(out), err)
	}
	if _, execErr := s.m.pg.ExecContext(t.Context(), `UPDATE findings SET severity='critical' WHERE id=$1`, ids[0]); execErr != nil {
		t.Fatal(execErr)
	}
	out, err = s.consolidateFindingCaseExport(expanded, plan, false)
	if err != nil || !strings.Contains(out[0].Report, "out of date") || !strings.Contains(out[0].Evidence, "proof low") {
		t.Fatalf("pending export omitted evidence %+v %v", out, err)
	}
}
func TestFindingCaseManualSelectionScope(t *testing.T) {
	s, task, ids := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("reporter", "manual", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g3Exec(t, s.m.pg, `DELETE FROM conversations WHERE id=$1`, conv.ID)
	raw := mustMarshal(t, ids[:2])
	if _, err := s.m.pg.ExecContext(t.Context(), `INSERT INTO finding_case_review_runs(conversation_id,task_id,finding_ids) VALUES($1,$2,$3)`, conv.ID, task, string(raw)); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithConvID(context.Background(), conv.ID)
	a := findingCaseRequest{IDs: []json.RawMessage{json.RawMessage(fmt.Sprint(ids[0])), json.RawMessage(fmt.Sprint(ids[2]))}}
	if err := s.checkCaseReviewScope(ctx, "merge_finding_records", a); err == nil {
		t.Fatal("unselected mutation allowed")
	}
	a.IDs[1] = json.RawMessage(fmt.Sprint(ids[1]))
	if err := s.checkCaseReviewScope(ctx, "merge_finding_records", a); err != nil {
		t.Fatal(err)
	}
}

func TestFindingCaseReviewStatusSurvivesTaskDeletion(t *testing.T) {
	s, task, ids := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("reporter", "review", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g3Exec(t, s.m.pg, `DELETE FROM conversations WHERE id=$1`, conv.ID)
	if _, err := s.m.pg.ExecContext(t.Context(), `INSERT INTO finding_case_review_runs(conversation_id,task_id,finding_ids) VALUES($1,$2,$3)`, conv.ID, task, fmt.Sprintf("[%d]", ids[0])); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.DeleteTask(task); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, id := range ids {
			_, delErr := s.m.pg.DeleteFinding(id)
			checkCleanup(t, fmt.Sprintf("delete finding %d", id), delErr)
		}
	}()
	w := httptest.NewRecorder()
	s.caseReviewRuns(w, newTestRequest(t, "GET", "/", http.NoBody))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"task_id":"0"`) {
		t.Fatal(w.Code, w.Body)
	}
}

func TestFindingCaseSelectedReviewCannotRewriteOtherOriginal(t *testing.T) {
	s, task, ids := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("reporter", "review", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g3Exec(t, s.m.pg, `DELETE FROM conversations WHERE id=$1`, conv.ID)
	raw := mustMarshal(t, ids[:1])
	if _, err := s.m.pg.ExecContext(t.Context(), `INSERT INTO finding_case_review_runs(conversation_id,task_id,finding_ids) VALUES($1,$2,$3)`, conv.ID, task, string(raw)); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithConvID(context.Background(), conv.ID)
	if err := s.checkCaseReviewScope(ctx, "update_finding_report", findingCaseRequest{FindingID: json.RawMessage(fmt.Sprint(ids[1]))}); err == nil {
		t.Fatal("unselected original allowed")
	}
	if err := s.checkCaseReviewScope(ctx, "update_finding_report", findingCaseRequest{FindingID: json.RawMessage(fmt.Sprint(ids[0]))}); err == nil {
		t.Fatal("selected original was allowed to be overwritten")
	}
}

func TestFindingCaseGroupedTrafficExportAndInheritedAccess(t *testing.T) {
	s, recorded, req := trafficEvidenceServer(t)
	f, err := s.m.pg.GetFinding(recorded.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.pg.GetTask(*f.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("verified original response")
	otherID, cid := prepareFindingCaseGroupedTraffic(t, s, req, f.ID, task, body)
	url := fmt.Sprintf("/api/exploration/findings/export?mode=consolidated&include_originals=true&scope=selected&ids=%d&format=md-zip", f.ID)
	w := req("GET", url, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	checkFindingCaseGroupedZip(t, w.Body.Bytes(), otherID, body)
	w = req("GET", fmt.Sprintf("/api/exploration/findings/export?mode=consolidated&scope=selected&ids=%d&format=json", f.ID), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"id": "case:`) || !strings.Contains(w.Body.String(), `"member_ids"`) {
		t.Fatal(w.Code, w.Body)
	}
	checkFindingCaseInheritedAccess(t, s, req, task.ID, cid, f.ID)
}

// prepareFindingCaseGroupedTraffic binds traffic to the finding findingID,
// merges it with a second finding into a case and makes the case report stale.
// It returns the id of the second finding and the id of the case.
func prepareFindingCaseGroupedTraffic(t *testing.T, s *Server, req func(string, string, string) *httptest.ResponseRecorder, findingID int64, task *db.Task, body []byte) (otherID, cid int64) {
	t.Helper()
	ctx := t.Context()
	seedServerEvidenceFlow(t, s, "case-proof", body)
	if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", findingID), `{"traffic_refs":[{"traffic_id":"case-proof","role":"proof"}]}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	other, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "same permission boundary", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{findingID, other.FindingID} {
		if _, execErr := s.m.pg.ExecContext(t.Context(), `UPDATE findings SET report=$2 WHERE id=$1`, id, fmt.Sprintf("original script #%d", id)); execErr != nil {
			t.Fatal(execErr)
		}
	}
	cid, err = s.m.pg.MergeFindingCase(ctx, task.ID, []int64{findingID, other.FindingID}, "orders", "same permission check", "reporter")
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.m.pg.GetFindingCase(cid)
	if err != nil || c == nil {
		t.Fatalf("GetFindingCase: %+v %v", c, err)
	}
	if updateErr := s.m.pg.UpdateFindingCaseReport(ctx, cid, c.Version, "orders", "unified complete script", "high", "verified impact"); updateErr != nil {
		t.Fatal(updateErr)
	}
	// A binding note is evidence too: a change to it makes the aggregate report stale.
	list, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	w := req("PATCH", fmt.Sprintf("/api/exploration/findings/%d/traffic/%d", findingID, list.Bindings[0].ID), fmt.Sprintf(`{"version":%d,"note":"additional verified condition"}`, list.Version))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	c, err = s.m.pg.GetFindingCase(cid)
	if err != nil || c == nil {
		t.Fatalf("GetFindingCase: %+v %v", c, err)
	}
	if c.Version == c.ReportVersion {
		t.Fatal("binding evidence did not invalidate unified report")
	}
	return other.FindingID, cid
}

// checkFindingCaseGroupedZip checks the entries of the Markdown ZIP export:
// no duplicate entry, three reports, one case folder and the evidence body.
func checkFindingCaseGroupedZip(t *testing.T, raw []byte, otherID int64, body []byte) {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	mdCount, caseCount := 0, 0
	seen := map[string]bool{}
	recovered := false
	for _, file := range z.File {
		if seen[file.Name] {
			t.Fatalf("duplicate ZIP entry %s", file.Name)
		}
		seen[file.Name] = true
		data := readFindingCaseZipEntry(t, file)
		if strings.HasSuffix(file.Name, ".md") {
			mdCount++
			if strings.HasPrefix(file.Name, "case_") {
				caseCount++
				if !strings.Contains(string(data), fmt.Sprintf("original script #%d", otherID)) {
					t.Fatal("stale export lost an original report")
				}
			}
		}
		if strings.HasSuffix(file.Name, "response.bin") && bytes.Equal(data, body) {
			recovered = true
		}
	}
	if mdCount != 3 || caseCount != 1 || !recovered {
		t.Fatalf("ZIP reports=%d folders=%d evidence=%v", mdCount, caseCount, recovered)
	}
}

// readFindingCaseZipEntry returns the content of the ZIP entry file.
func readFindingCaseZipEntry(t *testing.T, file *zip.File) []byte {
	t.Helper()
	reader, err := file.Open()
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	checkCleanup(t, "close ZIP entry "+file.Name, reader.Close())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// checkFindingCaseInheritedAccess checks that a child task of the task taskID
// can read the case cid but cannot change it.
func checkFindingCaseInheritedAccess(t *testing.T, s *Server, req func(string, string, string) *httptest.ResponseRecorder, taskID, cid, findingID int64) {
	t.Helper()
	child, err := s.m.CreateTaskWithOptions("inherited folders", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{taskID}})
	if err != nil {
		t.Fatal(err)
	}
	childID := mustParseID(t, child.ID)
	defer func() { checkCleanup(t, "delete child task", s.m.pg.DeleteTask(childID)) }()
	base := fmt.Sprintf("/api/exploration/finding-cases/%d", cid)
	suffix := "?context_task=" + child.ID
	if w := req("GET", base+suffix, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := req("GET", base+"/members"+suffix, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"inherited":true`) {
		t.Fatal(w.Code, w.Body)
	}
	if w := req("DELETE", fmt.Sprintf("%s/members/%d%s", base, findingID, suffix), `{}`); w.Code != 403 {
		t.Fatal(w.Code, w.Body)
	}
	if w := req("PUT", base+"/report"+suffix, `{}`); w.Code != 403 {
		t.Fatal(w.Code, w.Body)
	}
	if w := req("POST", "/api/exploration/finding-case-review"+suffix, fmt.Sprintf(`{"case_id":%d}`, cid)); w.Code != 403 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestFindingCaseListIncludesContextAndFilteredCounts(t *testing.T) {
	s, task, ids := testCaseServer(t)
	cid, err := s.m.pg.MergeFindingCase(t.Context(), task, ids[:3], "same defect", "verified root cause", "human")
	if err != nil {
		t.Fatal(err)
	}
	r := newTestRequest(t, "GET", fmt.Sprintf("/api/finding-cases?task_id=%d&severity=medium", task), http.NoBody)
	w := httptest.NewRecorder()
	s.listFindingCases(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d %s", w.Code, w.Body.String())
	}
	var page struct {
		Total           int `json:"total"`
		MatchingReports int `json:"matching_reports"`
		Items           []struct {
			Case            *db.FindingCase   `json:"case"`
			TaskDescription string            `json:"task_description"`
			Assets          []FindingAssetDTO `json:"assets"`
			AssetCount      int               `json:"asset_count"`
			LastFoundAt     string            `json:"last_found_at"`
		} `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || page.MatchingReports != 1 || len(page.Items) != 1 || page.Items[0].Case.ID != cid || page.Items[0].Case.Count != 3 || page.Items[0].Case.Report != "" || page.Items[0].TaskDescription == "" || page.Items[0].LastFoundAt == "" || page.Items[0].Assets == nil {
		t.Fatalf("list payload %s", w.Body.String())
	}
}

func TestOriginalFindingRowsKeepEvidenceAndOmitReportBody(t *testing.T) {
	s, task, ids := testCaseServer(t)
	if _, err := s.m.pg.ExecContext(t.Context(), `UPDATE findings SET report=$2 WHERE id=$1`, ids[0], "large original report"); err != nil {
		t.Fatal(err)
	}
	for _, original := range []bool{false, true} {
		checkFindingCaseOriginalRows(t, s, task, original)
	}
}

// checkFindingCaseOriginalRows lists the finding cases of task, in the table
// of original rows when original is true. No row may carry the report body.
func checkFindingCaseOriginalRows(t *testing.T, s *Server, task int64, original bool) {
	t.Helper()
	suffix := ""
	if original {
		suffix = "&original_rows=1"
	}
	r := newTestRequest(t, "GET", fmt.Sprintf("/api/finding-cases?task_id=%d%s", task, suffix), http.NoBody)
	w := httptest.NewRecorder()
	s.listFindingCases(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	var page struct {
		Items []struct {
			Finding FindingDTO `json:"finding"`
		} `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 3 {
		t.Fatalf("lost original rows %s", w.Body)
	}
	for _, row := range page.Items {
		if row.Finding.Report != "" {
			t.Fatal("list loaded report body")
		}
		if original && !strings.HasPrefix(row.Finding.Evidence, "proof ") {
			t.Fatal("original table evidence missing")
		}
		if !original && row.Finding.Evidence != "" {
			t.Fatal("compact list should omit evidence")
		}
	}
}

func TestSeedFindingCaseToolsRetiresSuggestToolAndPendingSuggestions(t *testing.T) {
	s, task, ids := testCaseServer(t)
	pg := s.m.pg
	t.Cleanup(g3RestoreSettings(t, pg, "finding_case_tools_v4_auto_merge"))
	if err := pg.SeedTool("suggest_finding_merge", "legacy", json.RawMessage(`{}`), json.RawMessage(`["reporter"]`)); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpdateTool("suggest_finding_merge", "legacy", json.RawMessage(`{}`), json.RawMessage(`["reporter"]`), true); err != nil {
		t.Fatal(err)
	}
	sid, err := pg.SuggestFindingCase(t.Context(), task, ids[:2], "legacy group", "legacy reason")
	if err != nil {
		t.Fatal(err)
	}
	if _, execErr := pg.ExecContext(t.Context(), `DELETE FROM settings WHERE key='finding_case_tools_v4_auto_merge'`); execErr != nil {
		t.Fatal(execErr)
	}
	ensureReporterAgent(t, pg)
	s.seedFindingCaseTools(context.Background())
	row, err := pg.GetTool("suggest_finding_merge")
	if err != nil || row == nil || row.Enabled {
		t.Fatalf("suggest_finding_merge should be disabled after v4 migration: %+v %v", row, err)
	}
	var state string
	if err := pg.QueryRowContext(t.Context(), `SELECT state FROM finding_case_suggestions WHERE id=$1`, sid).Scan(&state); err != nil || state != "obsolete" {
		t.Fatalf("legacy pending suggestion should be obsoleted, got state=%q err=%v", state, err)
	}
}

func TestReviewFindingCasesAutoModeRequiresNoManualSelection(t *testing.T) {
	s, task, ids := testCaseServer(t)
	// Add a second task with only 1 finding; auto-merge must skip single-finding tasks.
	singleTask, err := s.m.pg.CreateTask("single finding task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		g3Exec(t, s.m.pg, `DELETE FROM findings WHERE task_id=$1`, singleTask.ID)
		checkCleanup(t, "delete single task", s.m.pg.DeleteTask(singleTask.ID))
	})
	if _, err := s.m.pg.AddFinding(singleTask.ID, 0, "XSS", "only one", "low", "s", "p", "worker", nil); err != nil {
		t.Fatal(err)
	}

	if rep, err := s.m.pg.GetAgentByKey("reporter"); err != nil {
		t.Fatal(err)
	} else if rep == nil {
		if _, err := s.m.pg.CreateAgent("reporter", "Report writer", "test"); err != nil {
			t.Fatal(err)
		}
	}
	s.m.tasks = map[string]*Task{
		strconv.FormatInt(task, 10):          {ID: strconv.FormatInt(task, 10), Description: "case server", Goal: "goal"},
		strconv.FormatInt(singleTask.ID, 10): {ID: strconv.FormatInt(singleTask.ID, 10), Description: "single", Goal: "goal"},
	}
	// Without an LLM ref, reviewFindingCases must return 409 even in auto mode (not 400 "select 1 to 200 original submissions").
	req := newTestRequest(t, "POST", "/api/exploration/finding-case-review", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	s.reviewFindingCases(w, req)
	if w.Code != 409 {
		t.Fatalf("expected 409 (no LLM ref, bypassing manual selection check), got %d: %s", w.Code, w.Body.String())
	}
	// Invalid case_id still returns 400.
	req = newTestRequest(t, "POST", "/api/exploration/finding-case-review", strings.NewReader(`{"case_id":"bad"}`))
	w = httptest.NewRecorder()
	s.reviewFindingCases(w, req)
	if w.Code != 400 {
		t.Fatalf("expected 400 for invalid case_id, got %d: %s", w.Code, w.Body.String())
	}
	_ = ids
}
