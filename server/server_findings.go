package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/report"
)

// findings lists findings. Without a task parameter it serves the global
// Findings page from the findings table, which keeps findings after a task
// delete. With a task parameter it serves that task only, from exploration_nodes.
// The Overview and Findings tabs of the task use this. The nodes live as long as the task.
func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		s.globalFindings(w, q)
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	s.taskFindings(w, t)
}

// globalFindings serves the global Findings page. With page or limit it sends
// one page {items,total,...}. Without them it sends a bare array, which the
// dashboard summary uses, as the intents endpoint does. SQL does all filters and sorts.
func (s *Server) globalFindings(w http.ResponseWriter, q url.Values) {
	if q.Get("page") == "" && q.Get("limit") == "" {
		fs, err := s.m.pg.ListFindings(500)
		if err != nil {
			// The dashboard summary shows an empty list when the database read fails.
			log.Printf("[findings] list findings: %v", err)
		}
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			out = append(out, findingFromDB(f, assets))
		}
		writeJSON(w, 200, out)
		return
	}
	page := findingPaginationParam(q.Get("page"), 1, 0)
	limit := findingPaginationParam(q.Get("limit"), 20, 200)
	fs, total, err := s.m.pg.ListFindingsPage(findingFilterFromQuery(q), page, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assets := s.resolveFindingAssets(fs)
	out := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		out = append(out, findingFromDB(f, assets))
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": total, "page": page, "page_size": limit})
}

// taskFindings serves the findings of task t and the findings of its direct source tasks.
func (s *Server) taskFindings(w http.ResponseWriter, t *Task) {
	assert.That(t != nil && t.Store != nil, "task and its store must not be nil")
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		// The meta lookup with ID 0 finds no rows, so the findings have no meta.
		log.Printf("[findings] task=%s id: %v", strconv.Quote(t.ID), err)
	}
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", strconv.Quote(t.ID), err)
	}
	var aidSet []int64
	for _, m := range meta {
		aidSet = append(aidSet, m.AssetIDs...)
	}
	assets := s.resolveAssetIDs(aidSet)
	out := findingDTOsForTask(t, f, meta, assets)

	// The findings of a related task are a live view that the user cannot change.
	// The source fields let the task UI hide the edit controls and keep stable IDs.
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		dtos, err := s.sourceTaskFindings(source)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out = append(out, dtos...)
	}
	writeJSON(w, 200, out)
}

// sourceTaskFindings returns the findings of one direct source task, marked as inherited.
func (s *Server) sourceTaskFindings(source db.DirectSourceStore) ([]FindingDTO, error) {
	nodes, err := source.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		return nil, err
	}
	for _, node := range nodes {
		node.SourceTaskID = source.Task.TaskID
		node.Inherited = true
	}
	sourceMeta, metaErr := s.m.pg.FindingMetaByNodeID(source.Task.TaskID)
	if metaErr != nil {
		log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
	}
	var sourceAssetIDs []int64
	for _, item := range sourceMeta {
		sourceAssetIDs = append(sourceAssetIDs, item.AssetIDs...)
	}
	return findingDTOsForOwner(
		i64s(source.Task.TaskID),
		source.Task.Description,
		nodes,
		sourceMeta,
		s.resolveAssetIDs(sourceAssetIDs),
	), nil
}

// normFilter maps the frontend's "all" sentinel (and empty) to "" so the DB layer
// treats it as no filter.
func normFilter(v string) string {
	if v == "all" {
		return ""
	}
	return v
}

// resolveFindingAssets loads every asset anchored by the given findings, keyed by
// id, so each finding DTO can render its assets' labels.
func (s *Server) resolveFindingAssets(fs []*db.Finding) map[int64]*db.Asset {
	var ids []int64
	for _, f := range fs {
		ids = append(ids, f.AssetIDs...)
	}
	return s.resolveAssetIDs(ids)
}

// resolveAssetIDs de-dupes ids and loads their asset rows into an id→asset map.
func (s *Server) resolveAssetIDs(ids []int64) map[int64]*db.Asset {
	assets := map[int64]*db.Asset{}
	seen := map[int64]bool{}
	var uniq []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return assets
	}
	list, err := s.m.pg.Assets().GetByIDs(uniq)
	if err != nil {
		log.Printf("[findings] resolve assets: %v", err)
	}
	for _, a := range list {
		assets[a.ID] = a
	}
	return assets
}

// findingStats serves the filtered counts and the global options. The counts do not change with the page.
func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.FilteredFindingStats(findingFilterFromQuery(r.URL.Query()))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// getFinding returns one finding by its standalone-table id (DTO finding_id),
// with anchored assets resolved for display.
func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	dto, err := s.findingDTOWithCase(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	writeJSON(w, 200, dto)
}

// findingsExport exports the findings of the Findings page.
//
//	scope   = filtered (the filters of the page) | all (all findings) | selected (the checked IDs)
//	format  = md-single (one .md file) | md-zip (one .md file for each finding, in a ZIP)
//	          | csv | json | sarif | envelope
//	ids     = finding IDs with commas between them (scope=selected must have them)
//	The filter parameters severity/status/vulnclass/task_id/q/sort are the same as the list endpoint (for scope=filtered).
func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := q.Get("format")
	filter, ids, msg := findingExportSelection(q)
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	fs, err := s.m.pg.ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	var casePlan *findingCaseExportPlan
	if q.Get("mode") == "consolidated" {
		fs, casePlan, err = s.prepareFindingCaseExport(fs)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	stage, err := os.MkdirTemp("", "lantern-finding-export-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer removeFindingExportStage(stage)
	if err = s.evidenceStore().StageFindingsExport(r.Context(), fs, stage, format == "md-zip"); err != nil {
		evidenceError(w, err)
		return
	}
	if casePlan != nil {
		fs, err = s.consolidateFindingCaseExport(fs, casePlan, q.Get("include_originals") == "true")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.writeFindingsExport(w, r, fs, stage)
}

// findingExportSelection reads the scope of an export from q. It returns the
// filter, the selected IDs, or a message for a 400 response.
func findingExportSelection(q url.Values) (filter db.FindingFilter, ids []int64, msg string) {
	switch scope := q.Get("scope"); scope {
	case "selected":
		ids, msg = parseFindingIDList(q.Get("ids"))
		if msg != "" {
			return db.FindingFilter{}, nil, msg
		}
		if len(ids) == 0 {
			return db.FindingFilter{}, nil, "no findings selected"
		}
		return db.FindingFilter{}, ids, ""
	case "all":
		// An empty filter has no conditions.
		return db.FindingFilter{}, nil, ""
	case "filtered", "":
		return findingFilterFromQuery(q), nil, ""
	default:
		return db.FindingFilter{}, nil, "bad scope: " + scope
	}
}

// parseFindingIDList parses finding IDs with commas between them. It skips
// empty parts. It returns a message for a 400 response when an ID is bad.
func parseFindingIDList(raw string) (ids []int64, msg string) {
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil, "bad finding id: " + part
		}
		ids = append(ids, id)
	}
	return ids, ""
}

// removeFindingExportStage removes the temporary stage directory of an export and logs an error.
func removeFindingExportStage(stage string) {
	if err := os.RemoveAll(stage); err != nil {
		log.Printf("[findings] remove export stage %s: %v", strconv.Quote(stage), err)
	}
}

// setFindingDownload sets the headers of an export download. It keeps an
// ASCII fallback name for old clients and gives the real UTF-8 name through
// RFC 5987. Without it, browsers frequently decode Chinese names with the
// old code page of the platform.
func setFindingDownload(w http.ResponseWriter, contentType, filename string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q; filename*=UTF-8''%s`, sanitizeFilename(filename), url.PathEscape(filename)))
}

// writeFindingExportBody writes body as the response and logs a write error,
// because the response has started and no other report is possible.
func writeFindingExportBody(w http.ResponseWriter, format string, body []byte) {
	if _, err := io.Copy(w, bytes.NewReader(body)); err != nil {
		log.Printf("[findings] write %s export: %v", format, err)
	}
}

// writeFindingsExport writes fs in the format of the request.
func (s *Server) writeFindingsExport(w http.ResponseWriter, r *http.Request, fs []*db.Finding, stage string) {
	q := r.URL.Query()
	format := q.Get("format")
	now := time.Now()
	stamp := now.Format("20060102-150405")
	switch format {
	case "md-single":
		setFindingDownload(w, "text/markdown; charset=utf-8", "findings-"+stamp+".md")
		writeFindingExportBody(w, "md-single", []byte(report.FindingsMarkdown(fs, now)))
	case "md-zip":
		s.serveFindingsZip(w, r, fs, stage, now)
	case "csv":
		setFindingDownload(w, "text/csv; charset=utf-8", "findings-"+stamp+".csv")
		writeFindingExportBody(w, "csv", report.FindingsCSV(fs))
	case "json":
		s.writeFindingsJSONExport(w, fs, stamp)
	case "sarif", "envelope":
		if err := s.attachLatestRetests(r.Context(), fs); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if format == "sarif" {
			s.writeFindingsSARIFExport(w, fs, strings.TrimSpace(q.Get("task_id")), now)
			return
		}
		s.writeFindingsEnvelopeExport(w, fs, strings.TrimSpace(q.Get("task_id")), now)
	default:
		writeErr(w, 400, "bad format: "+format)
	}
}

// serveFindingsZip builds the ZIP of the findings with their evidence in stage and serves it.
func (s *Server) serveFindingsZip(w http.ResponseWriter, r *http.Request, fs []*db.Finding, stage string, now time.Time) {
	path := filepath.Join(stage, "findings.zip")
	if err := buildFindingsEvidenceZip(path, fs, stage, now, s.m.dir); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			log.Printf("[findings] close export ZIP: %v", closeErr)
		}
	}()
	setFindingDownload(w, "application/zip", "findings-"+now.Format("20060102-150405")+".zip")
	http.ServeContent(w, r, "findings.zip", now, file)
}

// writeFindingsJSONExport writes fs as indented JSON. It removes the raw HTTP
// heads of the traffic snapshots before the encode.
func (s *Server) writeFindingsJSONExport(w http.ResponseWriter, fs []*db.Finding, stamp string) {
	assets := s.resolveFindingAssets(fs)
	out := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		for i := range f.TrafficBindings {
			f.TrafficBindings[i].Snapshot.ReqHead = ""
			f.TrafficBindings[i].Snapshot.RespHead = ""
		}
		out = append(out, findingFromDB(f, assets))
	}
	setFindingDownload(w, "application/json; charset=utf-8", "findings-"+stamp+".json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		log.Printf("[findings] write json export: %v", err)
	}
}

// writeFindingsSARIFExport writes fs as a SARIF log.
func (s *Server) writeFindingsSARIFExport(w http.ResponseWriter, fs []*db.Finding, taskID string, now time.Time) {
	opts := report.SARIFOptions{
		HTTPIdentity: report.CurrentHTTPIdentity(),
		ToolVersion:  s.buildVersion(),
		TaskID:       taskID,
		GeneratedAt:  now,
	}
	if a := s.exportAttribution(opts.TaskID); a != nil {
		opts.Delegator, opts.Actor = a.Delegator, a.Actor
	}
	sarifBytes, err := report.FindingsSARIF(fs, opts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	setFindingDownload(w, "application/sarif+json; charset=utf-8", "findings-"+now.Format("20060102-150405")+".sarif.json")
	writeFindingExportBody(w, "sarif", sarifBytes)
}

// writeFindingsEnvelopeExport writes fs as a pentest report envelope.
func (s *Server) writeFindingsEnvelopeExport(w http.ResponseWriter, fs []*db.Finding, taskID string, now time.Time) {
	eOpts := report.EnvelopeOptions{
		HTTPIdentity: report.CurrentHTTPIdentity(),
		TaskID:       taskID,
		GeneratedAt:  now,
	}
	eOpts.Attribution = s.exportAttribution(eOpts.TaskID)
	envBytes, err := report.BuildPentestReport(fs, eOpts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	setFindingDownload(w, "application/json; charset=utf-8", "findings-"+now.Format("20060102-150405")+".report.json")
	writeFindingExportBody(w, "envelope", envBytes)
}

func findingProvenanceInTask(contextTask *Task, findingTaskID *int64) (sourceTaskID string, inherited, allowed bool) {
	if contextTask == nil || findingTaskID == nil {
		return "", false, false
	}
	contextID, err := strconv.ParseInt(contextTask.ID, 10, 64)
	if err != nil {
		return "", false, false
	}
	if *findingTaskID == contextID {
		return "", false, true
	}
	for _, sourceID := range contextTask.lifecycleSnapshot().SourceTaskIDs {
		if sourceID == *findingTaskID {
			return i64s(sourceID), true, true
		}
	}
	return "", false, false
}

// findingLineage returns the exploration sub-DAG from the task root to the finding.
// It has the finding node, all its ancestors and the edges between them.
// The detail page uses it to show how the agent got to the finding. It returns an
// empty {nodes,edges} when the finding has no node or task (for example, after a
// user deleted the source task).
func (s *Server) findingLineage(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	empty := map[string]any{"nodes": []any{}, "edges": []any{}}
	if f.NodeID == nil || f.TaskID == nil {
		writeJSON(w, 200, empty)
		return
	}
	t := s.m.ResolveTask(i64s(*f.TaskID))
	if t == nil {
		writeJSON(w, 200, empty)
		return
	}
	nodes, edges, err := t.Store.FindingLineage(*f.NodeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// findingPatch is the body of a finding patch. A nil field stays the same.
type findingPatch struct {
	Status    *string `json:"status"`
	Severity  *string `json:"severity"`
	Name      *string `json:"name"`
	VulnClass *string `json:"vulnclass"`
	Summary   *string `json:"summary"`
	Evidence  *string `json:"evidence"`
	Report    *string `json:"report"`
	Remark    *string `json:"remark"`
}

// empty reports if the patch changes no field.
func (p *findingPatch) empty() bool {
	return p.Status == nil && p.Severity == nil && p.Name == nil && p.VulnClass == nil &&
		p.Summary == nil && p.Evidence == nil && p.Report == nil && p.Remark == nil
}

// check examines all fields before a write, so bad input cannot cause a
// partial write. It returns the trimmed remark, or a message for a 400 response.
func (p *findingPatch) check() (remark, msg string) {
	if p.Status != nil && !db.ValidFindingStatus(*p.Status) {
		return "", "bad status: " + *p.Status
	}
	if p.Severity != nil && !db.ValidSeverity(*p.Severity) {
		return "", "bad severity: " + *p.Severity
	}
	if p.Remark != nil {
		remark = strings.TrimSpace(*p.Remark)
		if utf8.RuneCountInString(remark) > db.MaxFindingRemarkRunes {
			return "", fmt.Sprintf("remark must be at most %d characters", db.MaxFindingRemarkRunes)
		}
	}
	return remark, ""
}

// patchFinding changes some fields of a finding: a subset of {status, severity, name, vulnclass,
// summary, evidence, report, remark}. The id is the ID in the findings table (DTO finding_id).
// The store copies the core text fields to the source exploration node, so the task view
// stays the same. It returns the changed finding DTO.
func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body findingPatch
	if err := decodeBody(w, r, maxFileBodyBytes, "#PatchFindingRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), "bad json: "+err.Error())
		return
	}
	if body.empty() {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass/summary/evidence/report/remark")
		return
	}
	remark, msg := body.check()
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if body.Status != nil {
		if code, msg := s.patchFindingStatus(r, id, *body.Status); code != 0 {
			writeErr(w, code, msg)
			return
		}
	}
	if code, msg := s.patchFindingFields(id, &body, remark); code != 0 {
		writeErr(w, code, msg)
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	dto, err := s.findingDTOWithCase(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, dto)
}

// patchFindingStatus sets the status of finding id. It returns an HTTP status
// and a message on a failure, or 0.
//
// It uses the variant that records an event: one transaction keeps the status
// and the status change event. So the status cannot change without its event.
// A failure to record the event does not stop the status change. The function
// logs it and does not tell the caller.
func (s *Server) patchFindingStatus(r *http.Request, id int64, status string) (code int, msg string) {
	from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(r.Context(), id, status)
	if err != nil {
		return 500, err.Error()
	}
	if !found {
		return 404, "finding not found"
	}
	if !notified && from != status {
		log.Printf("[notify] status change event not recorded finding=%d %s→%s (status was updated)", id, from, status)
	}
	return 0, ""
}

// patchFindingFields writes the fields of p other than the status, in a fixed
// order. It returns an HTTP status and a message at the first failure, or 0.
func (s *Server) patchFindingFields(id int64, p *findingPatch, remark string) (status int, errText string) {
	if p.Severity != nil {
		if code, msg := findingWriteResult(s.m.pg.SetFindingSeverity(id, *p.Severity)); code != 0 {
			return code, msg
		}
	}
	if p.Name != nil {
		if code, msg := findingWriteResult(s.m.pg.SetFindingName(id, strings.TrimSpace(*p.Name))); code != 0 {
			return code, msg
		}
	}
	if p.VulnClass != nil {
		if code, msg := findingWriteResult(s.m.pg.SetFindingVulnClass(id, strings.TrimSpace(*p.VulnClass))); code != 0 {
			return code, msg
		}
	}
	if p.Summary != nil {
		if code, msg := findingWriteResult(s.m.pg.SetFindingSummary(id, strings.TrimSpace(*p.Summary))); code != 0 {
			return code, msg
		}
	}
	return s.patchFindingTexts(id, p, remark)
}

// patchFindingTexts writes the evidence, the report and the remark of p.
// It returns an HTTP status and a message at the first failure, or 0.
func (s *Server) patchFindingTexts(id int64, p *findingPatch, remark string) (status int, errText string) {
	if p.Evidence != nil {
		if code, msg := findingWriteResult(s.m.pg.SetFindingEvidence(id, blankToEmpty(*p.Evidence))); code != 0 {
			return code, msg
		}
	}
	if p.Report != nil {
		if code, msg := findingWriteResult(s.m.pg.SetFindingReport(id, blankToEmpty(*p.Report))); code != 0 {
			return code, msg
		}
	}
	if p.Remark != nil {
		if code, msg := findingWriteResult(s.m.pg.SetFindingRemark(id, remark)); code != 0 {
			return code, msg
		}
	}
	return 0, ""
}

// findingWriteResult turns the result of a write to a finding field into an
// HTTP status and a message. It gives 500 on an error, 404 when no row changed, and else 0.
func findingWriteResult(n int64, err error) (code int, msg string) {
	if err != nil {
		return 500, err.Error()
	}
	if n == 0 {
		return 404, "finding not found"
	}
	return 0, ""
}

// blankToEmpty returns "" for a text that has only white space, and else the text.
func blankToEmpty(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	return text
}

// findingDTOWithCase returns the DTO of f with its assets and its case ID.
func (s *Server) findingDTOWithCase(f *db.Finding) (FindingDTO, error) {
	assert.That(f != nil, "finding must not be nil")
	dto := findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
	cid, err := s.m.pg.FindingCaseID(f.ID)
	if err != nil {
		return FindingDTO{}, err
	}
	if cid > 0 {
		dto.CaseID = i64s(cid)
	}
	return dto, nil
}

// deleteFinding removes a finding (the findings row and the source exploration node).
// id is the standalone findings-table id (DTO finding_id).
func (s *Server) deleteFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	n, err := s.m.pg.DeleteFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

// deleteFindingsFilters holds the filter fields of a bulk delete body.
type deleteFindingsFilters struct {
	Severity   string `json:"severity"`
	Status     string `json:"status"`
	VulnClass  string `json:"vulnclass"`
	TaskID     string `json:"task_id"`
	Query      string `json:"q"`
	From       string `json:"from"`
	To         string `json:"to"`
	AssetScope string `json:"asset_scope"`
}

// deleteFindingsRequest is the body of a bulk delete.
type deleteFindingsRequest struct {
	Scope   string                 `json:"scope"`
	IDs     []json.RawMessage      `json:"ids"`
	Filters *deleteFindingsFilters `json:"filters"`
}

// deleteFindings deletes findings in bulk, as the scope tells:
//   - scope="all": delete all findings
//   - scope="filtered": delete the findings that agree with the shared FindingFilter fields
//   - scope="selected": delete the findings in ids (necessary, positive int64)
//
// It accepts a JSON body (better for long ID lists) or query parameters.
func (s *Server) deleteFindings(w http.ResponseWriter, r *http.Request) {
	var req deleteFindingsRequest
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		if err := decodeOptionalBody(w, r, 1<<20, "#DeleteFindingsRequest", &req); err != nil {
			writeErr(w, bodyErrorStatus(err), "invalid body")
			return
		}
	}
	filter, ids, msg := deleteFindingsSelection(&req, r.URL.Query())
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	n, err := s.m.pg.DeleteFindings(r.Context(), filter, ids)
	if err != nil {
		if errors.Is(err, db.ErrTaskArchiveState) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteFindingsSelection reads the scope of a bulk delete from the body and
// then from q. It returns the filter, the selected IDs, or a message for a 400 response.
func deleteFindingsSelection(req *deleteFindingsRequest, q url.Values) (filter db.FindingFilter, ids []int64, msg string) {
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = strings.TrimSpace(q.Get("scope"))
	}
	switch scope {
	case "selected":
		if len(req.IDs) > 0 {
			ids, msg = parseFindingIDsJSON(req.IDs)
		} else {
			ids, msg = parseFindingIDList(q.Get("ids"))
		}
		if msg != "" {
			return db.FindingFilter{}, nil, msg
		}
		if len(ids) == 0 {
			return db.FindingFilter{}, nil, "no findings selected"
		}
		return db.FindingFilter{}, ids, ""
	case "all":
		// An empty filter deletes all findings in the findings table.
		return db.FindingFilter{}, nil, ""
	case "filtered":
		if req.Filters != nil {
			return req.Filters.findingFilter(), nil, ""
		}
		return findingFilterFromQuery(q), nil, ""
	default:
		return db.FindingFilter{}, nil, "bad scope: " + scope
	}
}

// findingFilter turns the body filters into a db.FindingFilter.
func (f *deleteFindingsFilters) findingFilter() db.FindingFilter {
	return db.FindingFilter{
		Severity:   normFilter(f.Severity),
		Status:     normFilter(f.Status),
		VulnClass:  normFilter(f.VulnClass),
		TaskID:     normFilter(f.TaskID),
		Query:      f.Query,
		From:       strings.TrimSpace(f.From),
		To:         strings.TrimSpace(f.To),
		AssetScope: strings.TrimSpace(f.AssetScope),
	}
}

// parseFindingIDsJSON parses JSON finding IDs. Each ID is a number or a
// string with a number. It returns a message for a 400 response when an ID is bad.
func parseFindingIDsJSON(raws []json.RawMessage) (ids []int64, msg string) {
	ids = make([]int64, 0, len(raws))
	for _, raw := range raws {
		var id int64
		if err := json.Unmarshal(raw, &id); err != nil {
			var str string
			if strErr := json.Unmarshal(raw, &str); strErr != nil {
				return nil, "bad finding id"
			}
			parsed, parseErr := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
			if parseErr != nil {
				return nil, "bad finding id: " + str
			}
			id = parsed
		}
		if id <= 0 {
			return nil, "bad finding id"
		}
		ids = append(ids, id)
	}
	return ids, ""
}
