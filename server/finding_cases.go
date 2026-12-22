package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
)

// findingCaseFilters is the finding filter of an automatic review request.
type findingCaseFilters struct {
	Severity   string `json:"severity"`
	Status     string `json:"status"`
	VulnClass  string `json:"vulnclass"`
	TaskID     string `json:"task_id"`
	Query      string `json:"q"`
	From       string `json:"from"`
	To         string `json:"to"`
	AssetScope string `json:"asset_scope"`
}

// findingCaseRequest is the body of the finding case routes and tools.
type findingCaseRequest struct {
	TaskID         json.RawMessage     `json:"task_id"`
	FindingID      json.RawMessage     `json:"finding_id"`
	IDs            []json.RawMessage   `json:"finding_ids"`
	CaseID         json.RawMessage     `json:"case_id"`
	Filters        *findingCaseFilters `json:"filters"`
	Version        int64               `json:"version"`
	Title          string              `json:"title"`
	Reason         string              `json:"reason"`
	Report         string              `json:"report"`
	Severity       string              `json:"severity"`
	SeverityReason string              `json:"severity_reason"`
	Page           int                 `json:"page"`
}

// ids returns the finding IDs of the request.
func (a findingCaseRequest) ids() []int64 {
	out := []int64{}
	for _, raw := range a.IDs {
		out = append(out, parseProfileID(raw))
	}
	assert.That(len(out) == len(a.IDs), "each raw ID must give one ID")
	return out
}

// caseHTTPError writes 409 for a conflict or a busy review, and 400 for other errors.
func caseHTTPError(w http.ResponseWriter, err error) {
	assert.That(w != nil && err != nil, "writer and error must not be nil")
	code := 400
	if errors.Is(err, db.ErrFindingCaseConflict) || errors.Is(err, db.ErrFindingCaseReviewBusy) {
		code = 409
	}
	writeErr(w, code, err.Error())
}

// decodeCaseRequest reads the body into a. It writes 400 and returns false if
// the body is not valid.
func decodeCaseRequest(w http.ResponseWriter, r *http.Request, definition string, a any) bool {
	assert.That(definition != "" && a != nil, "definition and target must be set")
	if err := decodeBody(w, r, 1<<20, definition, a); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid request body")
		return false
	}
	return true
}

// caseFindingDTO returns the DTO of a finding with its assets.
func (s *Server) caseFindingDTO(f *db.Finding) FindingDTO {
	assert.That(s != nil && f != nil, "server and finding must not be nil")
	return findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
}

// listFindingCases returns one page of finding cases and standalone findings.
func (s *Server) listFindingCases(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	q := r.URL.Query()
	page := findingPaginationParam(q.Get("page"), 1, 0)
	size := findingPaginationParam(q.Get("limit"), 20, 100)
	rows, total, err := s.m.pg.ListFindingCases(findingFilterFromQuery(q), page, size)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	caseIDs := []int64{}
	for _, row := range rows {
		if row.Case != nil {
			caseIDs = append(caseIDs, row.Case.ID)
		}
	}
	contexts, err := s.m.pg.FindingCaseListContexts(caseIDs)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	assetIDs := []int64{}
	for _, c := range contexts {
		assetIDs = append(assetIDs, c.AssetIDs...)
	}
	assets := s.resolveAssetIDs(assetIDs)
	items := []map[string]any{}
	for _, row := range rows {
		v := map[string]any{"case": row.Case, "matched_ids": row.MatchedIDs}
		if row.Case != nil {
			c := contexts[row.Case.ID]
			v["task_name"], v["task_description"], v["last_found_at"], v["asset_count"] = c.TaskName, c.TaskDescription, c.LastFoundAt, c.AssetCount
			v["assets"] = append([]FindingAssetDTO{}, findingFromDB(&db.Finding{AssetIDs: c.AssetIDs}, assets).Assets...)
		}
		if row.FindingID > 0 {
			f, sumErr := s.m.pg.FindingCaseSummary(row.FindingID, q.Get("original_rows") == "1")
			if sumErr != nil {
				caseHTTPError(w, sumErr)
				return
			}
			if f == nil {
				continue
			}
			f.Report = ""
			v["finding"] = s.caseFindingDTO(f)
		}
		items = append(items, v)
	}
	stats, err := s.m.pg.DistinctFindingStats(q.Get("task_id"))
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	matchingReports, err := s.m.pg.MatchingFindingReportCount(findingFilterFromQuery(q))
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "matching_reports": matchingReports, "page": page, "page_size": size, "stats": stats})
}

// findingCaseAccess loads the case of the path and checks the task context.
// It writes the error answer and returns false if the caller cannot use it.
func (s *Server) findingCaseAccess(w http.ResponseWriter, r *http.Request, mutation bool) (*db.FindingCase, bool) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id := int64(atoiDefault(r.PathValue("id"), 0))
	c, err := s.m.pg.GetFindingCase(id)
	if err != nil {
		caseHTTPError(w, err)
		return nil, false
	}
	if c == nil {
		writeErr(w, 404, "finding case not found")
		return nil, false
	}
	if ctx := r.URL.Query().Get("context_task"); ctx != "" {
		t := s.m.ResolveTask(ctx)
		_, inherited, allowed := findingProvenanceInTask(t, c.TaskID)
		if !allowed {
			writeErr(w, 404, "finding case not found in this task")
			return nil, false
		}
		if mutation && inherited {
			writeErr(w, 403, "inherited finding cases are read-only")
			return nil, false
		}
	}
	return c, true
}

// getFindingCase returns one finding case and its events.
func (s *Server) getFindingCase(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	c, ok := s.findingCaseAccess(w, r, false)
	if !ok {
		return
	}
	events, err := s.m.pg.FindingCaseEvents(c.ID)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"case": c, "events": events})
}

// getFindingCaseMembers returns one page of the findings of a case.
func (s *Server) getFindingCaseMembers(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	c, ok := s.findingCaseAccess(w, r, false)
	if !ok {
		return
	}
	page := findingPaginationParam(r.URL.Query().Get("page"), 1, 0)
	size := findingPaginationParam(r.URL.Query().Get("limit"), 20, 100)
	fs, total, err := s.m.pg.FindingCaseMembers(c.ID, page, size)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	assets := s.resolveFindingAssets(fs)
	items := []FindingDTO{}
	for _, f := range fs {
		dto := findingFromDB(f, assets)
		if ctx := r.URL.Query().Get("context_task"); ctx != "" {
			sourceTaskID, inherited, allowed := findingProvenanceInTask(s.m.ResolveTask(ctx), f.TaskID)
			assert.That(allowed || (sourceTaskID == "" && !inherited), "a finding outside the task must have no provenance")
			dto.SourceTaskID, dto.Inherited = sourceTaskID, inherited
		}
		items = append(items, dto)
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

// removeFindingCaseMember removes one finding from a case.
func (s *Server) removeFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	c, ok := s.findingCaseAccess(w, r, true)
	if !ok {
		return
	}
	fid := int64(atoiDefault(r.PathValue("fid"), 0))
	var body struct {
		Reason string `json:"reason"`
	}
	if !decodeCaseRequest(w, r, "#ReasonRequest", &body) {
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		body.Reason = "Manually removed from the finding case"
	}
	if err := s.m.pg.RemoveFindingCaseMember(r.Context(), c.ID, fid, body.Reason); err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// caseSuggestions returns the merge suggestions of a task.
func (s *Server) caseSuggestions(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	items, err := s.m.pg.FindingCaseSuggestions(int64(atoiDefault(r.URL.Query().Get("task_id"), 0)))
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, items)
}

// resolveCaseSuggestion accepts or refuses one suggested merge.
func (s *Server) resolveCaseSuggestion(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var a struct {
		Accept     bool     `json:"accept"`
		ExcludeIDs []string `json:"exclude_ids"`
	}
	if !decodeCaseRequest(w, r, "#CaseSuggestionRequest", &a) {
		return
	}
	exclude := make([]int64, 0, len(a.ExcludeIDs))
	for _, raw := range a.ExcludeIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 {
			caseHTTPError(w, errors.New("invalid excluded record id"))
			return
		}
		exclude = append(exclude, id)
	}
	id, err := s.m.pg.ResolveFindingCaseSuggestion(r.Context(), int64(atoiDefault(r.PathValue("id"), 0)), a.Accept, exclude)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"case_id": i64s(id)})
}

// mergeFindingCase merges the selected findings into one case.
func (s *Server) mergeFindingCase(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var a findingCaseRequest
	if !decodeCaseRequest(w, r, "#FindingCaseRequest", &a) {
		return
	}
	id, err := s.m.pg.MergeFindingCase(r.Context(), parseProfileID(a.TaskID), a.ids(), a.Title, a.Reason, "human")
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"case_id": i64s(id)})
}

// updateCaseReport saves the unified report of a case.
func (s *Server) updateCaseReport(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	c, ok := s.findingCaseAccess(w, r, true)
	if !ok {
		return
	}
	var a findingCaseRequest
	if !decodeCaseRequest(w, r, "#FindingCaseRequest", &a) {
		return
	}
	if err := validateUnifiedFindingReport(a.Report); err != nil {
		caseHTTPError(w, err)
		return
	}
	if err := s.m.pg.UpdateFindingCaseReport(r.Context(), c.ID, a.Version, a.Title, a.Report, a.Severity, a.SeverityReason); err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// findingCaseTools returns the finding case tools of the reporter agent.
func (s *Server) findingCaseTools() []actool.CoreTool {
	assert.That(s != nil, "server must not be nil")
	specs := []struct {
		name, desc string
	}{
		{"search_finding_duplicates", "Read-only search of candidate summaries and assets within the same task, sorted by score and returning score, tier and hit_reasons: strong = same vulnerability class and overlapping assets; weak = not both the same vulnerability class and overlapping assets, so check against hit_reasons and treat it as a reference only. Findings of different severity can still be duplicates. Supports paging; read details as needed."},
		{"get_finding_record", "Read the complete original evidence and report of a standalone finding; returns the exploration node ID so the execution records can be traced."},
		{"merge_finding_records", "Merge directly when the AI judges from the evidence that the records are the same actual defect; all original records are kept. Never merges across tasks, never changes the original severity, and cannot bypass the merge block set after a manual removal."},
		{"get_finding_case", "Read a finding case and a page of its members. Note the version first, then read the members' original reports, evidence and traffic; if the version changes, read again."},
		{"update_finding_case_report", "Save the unified report and the severity rationale; version must come from an actual read. The original reports are kept and no new finding is created."},
	}
	out := []actool.CoreTool{}
	for _, spec := range specs {
		spec := spec
		handler := func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.runFindingCaseTool(ctx, spec.name, in), nil
		}
		if strings.HasPrefix(spec.name, "get_") || strings.HasPrefix(spec.name, "search_") {
			out = append(out, roTool(spec.name, spec.desc, handler))
		} else {
			out = append(out, wrTool(spec.name, spec.desc, handler))
		}
	}
	out = append(out, s.toolCompleteFindingCaseReview())
	assert.That(len(out) == len(specs)+1, "each spec and the complete tool must give one tool")
	return out
}

// runFindingCaseTool runs one finding case tool. A failed call gives an error
// result for the model, not a Go error.
func (s *Server) runFindingCaseTool(ctx context.Context, name string, in json.RawMessage) actool.Result {
	assert.That(s != nil && ctx != nil && name != "", "server, context, and tool name must be set")
	var a findingCaseRequest
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(err.Error())
	}
	v, err := s.performFindingCaseTool(ctx, name, a)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	return actool.Text(string(raw))
}

// performFindingCaseTool checks the review scope and runs one finding case tool.
func (s *Server) performFindingCaseTool(ctx context.Context, name string, a findingCaseRequest) (any, error) {
	assert.That(s != nil && s.m != nil && ctx != nil, "server manager and context must not be nil")
	if err := s.checkCaseReviewScope(ctx, name, a); err != nil {
		return nil, err
	}
	page := max(a.Page, 1)
	switch name {
	case "search_finding_duplicates":
		return s.searchFindingDuplicatesTool(ctx, parseProfileID(a.FindingID), page)
	case "get_finding_record":
		return s.getFindingRecordTool(ctx, parseProfileID(a.FindingID))
	case "merge_finding_records":
		id, err := s.m.pg.MergeFindingCase(ctx, parseProfileID(a.TaskID), a.ids(), a.Title, a.Reason, "reporter")
		return map[string]string{"case_id": i64s(id)}, err
	case "get_finding_case":
		return s.getFindingCaseTool(parseProfileID(a.CaseID), page)
	case "update_finding_case_report":
		if err := validateUnifiedFindingReport(a.Report); err != nil {
			return nil, err
		}
		err := s.m.pg.UpdateFindingCaseReport(ctx, parseProfileID(a.CaseID), a.Version, a.Title, a.Report, a.Severity, a.SeverityReason)
		return map[string]bool{"ok": err == nil}, err
	}
	return nil, errors.New("unknown finding case tool")
}

// searchFindingDuplicatesTool returns one page of the merge candidates of a finding.
func (s *Server) searchFindingDuplicatesTool(ctx context.Context, fid int64, page int) (any, error) {
	assert.That(s != nil && s.m != nil && page >= 1, "server manager and page must be valid")
	scope, err := s.historicalFindingReviewSelection(ctx)
	if err != nil {
		return nil, err
	}
	var scopes [][]int64
	if scope != nil {
		scopes = append(scopes, scope)
	}
	items, total, strongTotal, err := s.m.pg.FindingCaseCandidates(fid, page, 20, scopes...)
	return map[string]any{"items": items, "total": total, "strong_total": strongTotal, "page": page, "page_size": 20,
		"note": "Sorted by score; weak means not both the same vulnerability class and overlapping assets. Check against hit_reasons; it is a reference only, do not merge on this alone"}, err
}

// getFindingRecordTool returns one finding, and records it as read in the
// review run of the conversation.
func (s *Server) getFindingRecordTool(ctx context.Context, fid int64) (any, error) {
	assert.That(s != nil && s.m != nil && ctx != nil, "server manager and context must not be nil")
	f, err := s.m.pg.GetFinding(fid)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, errors.New("finding not found")
	}
	dto := s.caseFindingDTO(f)
	caseID, err := s.m.pg.FindingCaseID(f.ID)
	if err != nil {
		return nil, err
	}
	if caseID > 0 {
		dto.CaseID = i64s(caseID)
	}
	if conv := intercept.ConvIDFromContext(ctx); conv > 0 {
		if _, err := s.m.pg.ExecContext(ctx, `UPDATE finding_case_review_runs SET reviewed_ids=CASE WHEN reviewed_ids @> jsonb_build_array($2::bigint) THEN reviewed_ids ELSE reviewed_ids || jsonb_build_array($2::bigint) END WHERE conversation_id=$1 AND finding_ids @> jsonb_build_array($2::bigint)`, conv, f.ID); err != nil {
			return nil, err
		}
	}
	return map[string]any{"finding": dto, "finding_node_id": f.NodeID}, nil
}

// getFindingCaseTool returns one finding case and one page of its members.
func (s *Server) getFindingCaseTool(cid int64, page int) (any, error) {
	assert.That(s != nil && s.m != nil && page >= 1, "server manager and page must be valid")
	c, err := s.m.pg.GetFindingCase(cid)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("finding case not found")
	}
	fs, total, err := s.m.pg.FindingCaseMembers(cid, page, 20)
	members := []FindingDTO{}
	for _, f := range fs {
		members = append(members, s.caseFindingDTO(f))
	}
	return map[string]any{"case": c, "members": members, "total": total, "page": page, "page_size": 20}, err
}

// findingCaseSettingTrue reports if the setting key holds "true". It logs a
// read error and then reports false.
func (s *Server) findingCaseSettingTrue(key string) bool {
	assert.That(s != nil && s.m != nil && key != "", "server manager and key must be set")
	v, ok, err := s.m.pg.GetSetting(key)
	if err != nil {
		log.Printf("[finding-cases] read setting %s failed: %v", key, err)
		return false
	}
	return ok && v == "true"
}

// setFindingCaseSetting sets the setting key to "true", and logs an error.
func (s *Server) setFindingCaseSetting(key string) {
	assert.That(s != nil && s.m != nil && key != "", "server manager and key must be set")
	if err := s.m.pg.SetSetting(key, "true"); err != nil {
		log.Printf("[finding-cases] write setting %s failed: %v", key, err)
	}
}

// seedFindingCaseTools fails the review runs that a restart stopped, and puts
// the finding case tools and their reporter binding in the database.
func (s *Server) seedFindingCaseTools(ctx context.Context) {
	assert.That(s != nil && s.m != nil && ctx != nil, "server manager and context must not be nil")
	ctx = context.WithoutCancel(ctx)
	if _, err := s.m.pg.ExecContext(ctx, `UPDATE finding_case_review_runs SET state='failed',error='interrupted by a service restart; submit the review again' WHERE state IN ('queued','running')`); err != nil {
		log.Printf("[finding-cases] fail interrupted review runs failed: %v", err)
	}
	a, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || a == nil {
		return
	}
	const flag = "finding_case_tools_v4_auto_merge"
	if s.findingCaseSettingTrue(flag) {
		return
	}
	// v4 refreshes the descriptions and schemas, and retires suggest_finding_merge.
	// It does not run the v2 binding step again.
	previousReview := s.findingCaseSettingTrue("finding_case_tools_v2_review")
	names, ok := s.seedFindingCaseToolRows(s.findingCaseSettingTrue("finding_case_tools_v1"), previousReview)
	if !ok {
		return
	}
	if _, err := s.m.pg.ExecContext(ctx, `UPDATE tools SET enabled=false, updated_at=now() WHERE key='suggest_finding_merge' AND system`); err != nil {
		log.Printf("[finding-cases] disable suggest_finding_merge failed: %v", err)
	}
	if _, err := s.m.pg.ExecContext(ctx, `UPDATE finding_case_suggestions SET state='obsolete' WHERE state='pending'`); err != nil {
		log.Printf("[finding-cases] obsolete pending suggestions failed: %v", err)
	}
	if !previousReview {
		if err := s.m.pg.AddAgentToToolBinding("reporter", names); err != nil {
			return
		}
		if err := s.m.pg.SetSetting("finding_case_tools_v2_review", "true"); err != nil {
			return
		}
	}
	s.setFindingCaseSetting("finding_case_tools_v3_review")
	s.setFindingCaseSetting(flag)
}

// seedFindingCaseToolRows refreshes the defaults of each finding case tool.
// Before the v2 review, it also seeds the tool rows and returns the names to
// bind to the reporter. It returns false if a seed fails.
func (s *Server) seedFindingCaseToolRows(previous, previousReview bool) (names []string, ok bool) {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	names = []string{}
	for _, t := range s.findingCaseTools() {
		schema, err := json.Marshal(t.InputSchema())
		if err != nil {
			log.Printf("[finding-cases] encode %s schema failed: %v", t.Name(), err)
			continue
		}
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[finding-cases] refresh %s schema failed: %v", t.Name(), err)
		}
		if previousReview {
			continue
		}
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["reporter"]`)); err != nil {
			return nil, false
		}
		if !previous || t.Name() == "complete_finding_case_review" {
			names = append(names, t.Name())
		}
	}
	return names, true
}

const findingCaseReviewTaskMessage = "AI automatic merge review (original records are read-only): the records awaiting a verdict in this task are finding_ids=%s. Read the existing reports one by one and let the AI decide directly whether they share the same actual root cause; when the evidence clearly points to the same defect (an actual root cause such as the same endpoint/route, handler or backend component, parameter or missing check), call merge_finding_records directly to complete the merge and do not submit suggestions that wait for manual confirmation. When the evidence shows different code paths, or there is not enough evidence to confirm the same root cause, keep the record independent (the same class, asset, title, token or login entry alone is not enough to merge). Do your best to update the unified report of existing or newly created cases; a missing or stale unified report does not block complete_finding_case_review and can be completed by a later run or by hand. Do not generate or overwrite original reports, change severity or status, or add evidence bindings; do not merge records outside the scope of this run, do not probe the target, and respect revoked/rejected merge blocks. Before finishing, call complete_finding_case_review to submit a verdict for every record (merged or independent only) and pass acceptance."

const maxAutoReviewPerTask = 200

// reviewFindingCases starts reporter review runs for the selected findings, for
// the findings of a case, or for the findings that match the filters.
func (s *Server) reviewFindingCases(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var a findingCaseRequest
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		if err := decodeOptionalBody(w, r, 1<<20, "#FindingCaseRequest", &a); err != nil {
			writeErr(w, bodyErrorStatus(err), "invalid request body")
			return
		}
	}
	ids := a.ids()
	explicitCase := len(a.CaseID) > 0
	explicitIDs := len(a.IDs) > 0
	if explicitCase {
		var ok bool
		if ids, ok = s.findingCaseReviewIDs(w, r, a); !ok {
			return
		}
	} else if explicitIDs && (len(ids) == 0 || len(ids) > maxAutoReviewPerTask) {
		writeErr(w, 400, "select 1 to 200 original submissions")
		return
	}

	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || reporter == nil || !reporter.Enabled || s.chatAgentRef() == nil {
		writeErr(w, 409, "report agent is not enabled or its model is unavailable")
		return
	}

	autoMode := !explicitCase && !explicitIDs
	taskContexts := map[int64]triggeredRun{}
	var reservations []db.FindingCaseReviewReservation
	skippedBusy := 0
	var ok bool
	if autoMode {
		reservations, skippedBusy, ok = s.reserveAutoFindingReviews(w, r, a, taskContexts)
	} else {
		reservations, ok = s.reserveSelectedFindingReviews(w, r, ids, taskContexts)
	}
	if !ok {
		return
	}
	runs := s.queueFindingReviews(reservations, taskContexts, autoMode)
	writeJSON(w, 202, map[string]any{"runs": runs, "skipped_busy": skippedBusy})
}

// findingCaseReviewIDs returns the finding IDs of the case in the request. It
// writes the error answer and returns false if no review can use the case.
func (s *Server) findingCaseReviewIDs(w http.ResponseWriter, r *http.Request, a findingCaseRequest) (ids []int64, ok bool) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	cid := parseProfileID(a.CaseID)
	if cid <= 0 {
		writeErr(w, 400, "finding case unavailable")
		return nil, false
	}
	c, err := s.m.pg.GetFindingCase(cid)
	if err != nil || c == nil || !c.Active {
		writeErr(w, 400, "finding case unavailable")
		return nil, false
	}
	if ctx := r.URL.Query().Get("context_task"); ctx != "" && (c.TaskID == nil || ctx != i64s(*c.TaskID)) {
		writeErr(w, 403, "inherited finding cases are read-only")
		return nil, false
	}
	fs, _, err := s.m.pg.FindingCaseMembers(cid, 1, 100000)
	if err != nil {
		caseHTTPError(w, err)
		return nil, false
	}
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	if len(ids) == 0 {
		writeErr(w, 400, "the finding case has no original submissions to review")
		return nil, false
	}
	return ids, true
}

// findingReviewFilter returns the finding filter of an automatic review: the
// filters of the body, or else the URL query.
func findingReviewFilter(a findingCaseRequest, q url.Values) db.FindingFilter {
	var filter db.FindingFilter
	if a.Filters != nil {
		filter = db.FindingFilter{
			Severity:   normFilter(a.Filters.Severity),
			Status:     normFilter(a.Filters.Status),
			VulnClass:  normFilter(a.Filters.VulnClass),
			TaskID:     normFilter(a.Filters.TaskID),
			Query:      a.Filters.Query,
			From:       strings.TrimSpace(a.Filters.From),
			To:         strings.TrimSpace(a.Filters.To),
			AssetScope: strings.TrimSpace(a.Filters.AssetScope),
		}
	} else {
		filter = findingFilterFromQuery(q)
	}
	if tid := parseProfileID(a.TaskID); tid > 0 && filter.TaskID == "" {
		filter.TaskID = i64s(tid)
	}
	return filter
}

// reserveAutoFindingReviews reserves one review run for each live task that
// has two or more findings that match. It fills taskContexts. It writes the
// answer and returns false when the request ends here.
func (s *Server) reserveAutoFindingReviews(w http.ResponseWriter, r *http.Request, a findingCaseRequest, taskContexts map[int64]triggeredRun) (reservations []db.FindingCaseReviewReservation, skippedBusy int, ok bool) {
	assert.That(s != nil && s.m != nil && taskContexts != nil, "server manager and task contexts must not be nil")
	byTask, err := s.m.pg.ListFindingIDsByTask(findingReviewFilter(a, r.URL.Query()), maxAutoReviewPerTask)
	if err != nil {
		caseHTTPError(w, err)
		return nil, 0, false
	}
	batches := map[int64][]int64{}
	for taskID, fids := range byTask {
		if len(fids) < 2 {
			continue
		}
		t, found := s.m.Task(i64s(taskID))
		if !found {
			continue
		}
		batches[taskID] = fids
		taskContexts[taskID] = triggeredRun{taskDesc: t.Description, taskGoal: t.Goal}
	}
	if len(batches) == 0 {
		writeJSON(w, 200, map[string]any{"runs": []map[string]any{}, "skipped_busy": 0})
		return nil, 0, false
	}
	reservations, skippedBusy, err = s.m.pg.CreateAutoFindingCaseReviews(r.Context(), batches)
	if err != nil {
		caseHTTPError(w, err)
		return nil, 0, false
	}
	return reservations, skippedBusy, true
}

// reserveSelectedFindingReviews reserves one review run for each source task
// of the selected findings. It fills taskContexts. It writes the error answer
// and returns false if a finding or a task is not available.
func (s *Server) reserveSelectedFindingReviews(w http.ResponseWriter, r *http.Request, ids []int64, taskContexts map[int64]triggeredRun) ([]db.FindingCaseReviewReservation, bool) {
	assert.That(s != nil && s.m != nil && taskContexts != nil, "server manager and task contexts must not be nil")
	batches := map[int64][]int64{}
	for _, fid := range ids {
		f, err := s.m.pg.FindingCaseSummary(fid)
		if err != nil || f == nil || f.TaskID == nil {
			writeErr(w, 400, "the source task of the selected findings is unavailable")
			return nil, false
		}
		batches[*f.TaskID] = append(batches[*f.TaskID], fid)
	}
	// Check each source task and keep its context before the first batch starts.
	for taskID := range batches {
		t, ok := s.m.Task(i64s(taskID))
		if !ok {
			writeErr(w, 409, "task unavailable")
			return nil, false
		}
		taskContexts[taskID] = triggeredRun{taskDesc: t.Description, taskGoal: t.Goal}
	}
	reservations, err := s.m.pg.CreateFindingCaseReviews(r.Context(), batches)
	if err != nil {
		caseHTTPError(w, err)
		return nil, false
	}
	return reservations, true
}

// queueFindingReviews puts one reporter run for each reserved review in the
// trigger queue, and returns the runs for the answer.
func (s *Server) queueFindingReviews(reservations []db.FindingCaseReviewReservation, taskContexts map[int64]triggeredRun, autoMode bool) []map[string]any {
	assert.That(s != nil && taskContexts != nil, "server and task contexts must not be nil")
	runs := []map[string]any{}
	for _, reservation := range reservations {
		taskID, fids := reservation.TaskID, reservation.FindingIDs
		taskContext := taskContexts[taskID]
		raw, err := json.Marshal(fids)
		if err != nil {
			log.Printf("[finding-cases] encode the finding ids of task %d failed: %v", taskID, err)
			continue
		}
		msg := fmt.Sprintf(findingCaseReviewTaskMessage, raw)
		title := "Finding review · task#" + i64s(taskID)
		if autoMode {
			title = "AI finding merge · task#" + i64s(taskID)
		}
		item := triggeredRun{agentKey: "reporter", title: title, message: msg, taskID: taskID, taskDesc: taskContext.taskDesc, taskGoal: taskContext.taskGoal, conversationID: reservation.ConversationID}
		cfg := s.readTriggerBehavior("reporter")
		s.queueMu.Lock()
		s.triggerCfg["reporter"] = cfg
		s.triggerQ["reporter"] = append(s.triggerQ["reporter"], item)
		s.pumpLocked("reporter")
		s.queueMu.Unlock()
		runs = append(runs, map[string]any{"conversation_id": reservation.ConversationID, "task_id": i64s(taskID)})
	}
	return runs
}

// caseReviewRuns returns the 50 newest finding review runs.
func (s *Server) caseReviewRuns(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	rows, err := s.m.pg.QueryContext(r.Context(), `SELECT conversation_id,task_id,state,error FROM finding_case_review_runs ORDER BY conversation_id DESC LIMIT 50`)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			log.Printf("[finding-cases] close review run rows: %v", closeErr)
		}
	}()
	items := []map[string]any{}
	for rows.Next() {
		var conv int64
		var task sql.NullInt64
		var state, msg string
		if err := rows.Scan(&conv, &task, &state, &msg); err != nil {
			caseHTTPError(w, err)
			return
		}
		items = append(items, map[string]any{"conversation_id": conv, "task_id": i64s(task.Int64), "state": state, "error": msg})
	}
	if err := rows.Err(); err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, items)
}

// checkCaseReviewScope refuses a change by a review run that is outside the
// explicit selection of that run.
func (s *Server) checkCaseReviewScope(ctx context.Context, name string, a findingCaseRequest) error {
	assert.That(s != nil && s.m != nil && ctx != nil, "server manager and context must not be nil")
	conv := intercept.ConvIDFromContext(ctx)
	if conv == 0 {
		return nil
	}
	var raw, conclusion json.RawMessage
	err := s.m.pg.QueryRowContext(ctx, `SELECT finding_ids,conclusion FROM finding_case_review_runs WHERE conversation_id=$1`, conv).Scan(&raw, &conclusion)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	var ids []int64
	if err := json.Unmarshal(raw, &ids); err != nil {
		return err
	}
	if string(conclusion) != "{}" && (name == "merge_finding_records" || name == "update_finding_case_report") {
		return errors.New("the review verdicts have been submitted; no further changes are allowed after acceptance")
	}
	allowed := map[int64]bool{}
	for _, id := range ids {
		allowed[id] = true
	}
	return s.checkCaseReviewTool(name, a, allowed)
}

// checkCaseReviewTool checks one tool call of a review run against the
// findings that the run can change.
func (s *Server) checkCaseReviewTool(name string, a findingCaseRequest, allowed map[int64]bool) error {
	assert.That(s != nil && s.m != nil && allowed != nil, "server manager and allowed set must not be nil")
	switch name {
	case "search_finding_duplicates":
		if !allowed[parseProfileID(a.FindingID)] {
			return errors.New("a historical review may only search candidates for the selected records")
		}
	case "update_finding_report", "bind_finding_traffic", "report_finding":
		return errors.New("a historical review must not modify original reports, submissions or evidence; it may only write merge relations and the unified report")
	case "merge_finding_records":
		for _, id := range a.ids() {
			if !allowed[id] {
				return errors.New("this review may only merge records within its scope")
			}
		}
	case "update_finding_case_report":
		fs, _, err := s.m.pg.FindingCaseMembers(parseProfileID(a.CaseID), 1, 100000)
		if err != nil {
			return err
		}
		for _, f := range fs {
			if allowed[f.ID] {
				return nil
			}
		}
		return errors.New("this finding case is outside the scope of this review")
	}
	return nil
}
