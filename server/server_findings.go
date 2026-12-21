package server

import (
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/infrashift/lantern/report"
)

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// No task param → the global "Findings" page: read from the standalone findings table (findings survive task deletion).
	// With a task param → that task only (used by the task Overview/Findings tabs), read from exploration_nodes (the nodes live as long as the task does).
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		// With page/limit → server-side pagination {items,total,...}; without → a bare array
		// (used by the dashboard summary, the same compatibility policy as the intents
		// endpoint). Filtering/sorting is pushed down to SQL throughout.
		if q.Get("page") == "" && q.Get("limit") == "" {
			fs, _ := s.m.pg.ListFindings(500)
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
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", t.ID, err)
	}
	var aidSet []int64
	for _, m := range meta {
		aidSet = append(aidSet, m.AssetIDs...)
	}
	assets := s.resolveAssetIDs(aidSet)
	out := findingDTOsForTask(t, f, meta, assets)

	// Related-task findings are a live, read-only view. Provenance metadata lets
	// the task UI suppress mutation affordances while retaining stable ids.
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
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
		out = append(out, findingDTOsForOwner(
			i64s(source.Task.TaskID),
			source.Task.Description,
			nodes,
			sourceMeta,
			s.resolveAssetIDs(sourceAssetIDs),
		)...)
	}
	writeJSON(w, 200, out)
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

// findingStats serves filtered, pagination-independent counts and global options.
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
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	cid, err := s.m.pg.FindingCaseID(f.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cid > 0 {
		dto.CaseID = i64s(cid)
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
//	scope   = filtered (reuse the page's filters) | all (everything) | selected (the checked ids)
//	format  = md-single (one combined .md) | md-zip (one .md per finding, zipped)
//	          | csv | json
//	ids     = comma-separated finding ids (required when scope=selected)
//	The filter params severity/status/vulnclass/task_id/q/sort match the list endpoint (used by scope=filtered).
func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := q.Get("scope")
	format := q.Get("format")

	var ids []int64
	var filter db.FindingFilter
	switch scope {
	case "selected":
		for _, part := range strings.Split(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		// An empty filter = no conditions at all.
	case "filtered", "":
		filter = findingFilterFromQuery(q)
	default:
		writeErr(w, 400, "bad scope: "+scope)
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
	defer os.RemoveAll(stage)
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
	now := time.Now()
	stamp := now.Format("20060102-150405")
	setDownload := func(contentType, filename string) {
		w.Header().Set("Content-Type", contentType)
		// Keep an ASCII fallback for older clients and provide the real UTF-8
		// name through RFC 5987. Browsers otherwise commonly decode Chinese
		// names using the platform legacy code page.
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, sanitizeFilename(filename), url.PathEscape(filename)))
	}

	switch format {
	case "md-single":
		setDownload("text/markdown; charset=utf-8", "findings-"+stamp+".md")
		_, _ = w.Write([]byte(report.FindingsMarkdown(fs, now)))
	case "md-zip":
		path := filepath.Join(stage, "findings.zip")
		if err := buildFindingsEvidenceZip(path, fs, stage, now, s.m.dir); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(path)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-"+stamp+".zip")
		http.ServeContent(w, r, "findings.zip", now, file)
	case "csv":
		setDownload("text/csv; charset=utf-8", "findings-"+stamp+".csv")
		_, _ = w.Write(report.FindingsCSV(fs))
	case "json":
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			for i := range f.TrafficBindings {
				f.TrafficBindings[i].Snapshot.ReqHead = ""
				f.TrafficBindings[i].Snapshot.RespHead = ""
			}
			out = append(out, findingFromDB(f, assets))
		}
		setDownload("application/json; charset=utf-8", "findings-"+stamp+".json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	case "sarif":
		opts := report.SARIFOptions{
			HTTPIdentity: report.CurrentHTTPIdentity(),
			ToolVersion:  BuildVersion,
			TaskID:       strings.TrimSpace(q.Get("task_id")),
			GeneratedAt:  now,
		}
		if a := s.exportAttribution(opts.TaskID); a != nil {
			opts.Delegator, opts.Actor = a.Delegator, a.Actor
		}
		sarifBytes, serr := report.FindingsSARIF(fs, opts)
		if serr != nil {
			writeErr(w, 500, serr.Error())
			return
		}
		setDownload("application/sarif+json; charset=utf-8", "findings-"+stamp+".sarif.json")
		_, _ = w.Write(sarifBytes)
	case "envelope":
		eOpts := report.EnvelopeOptions{
			HTTPIdentity: report.CurrentHTTPIdentity(),
			TaskID:       strings.TrimSpace(q.Get("task_id")),
			GeneratedAt:  now,
		}
		eOpts.Attribution = s.exportAttribution(eOpts.TaskID)
		envBytes, eerr := report.BuildPentestReport(fs, eOpts)
		if eerr != nil {
			writeErr(w, 500, eerr.Error())
			return
		}
		setDownload("application/json; charset=utf-8", "findings-"+stamp+".report.json")
		_, _ = w.Write(envBytes)
	default:
		writeErr(w, 400, "bad format: "+format)
	}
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

// findingLineage returns the exploration sub-DAG from the task root to this
// finding's node — the finding node + all its ancestors + edges among them — so
// the detail page can show "how this finding was reached". Empty {nodes,edges}
// when the finding has no node/task (e.g. the originating task was deleted).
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

// patchFinding partially updates a finding: any subset of {status, severity, name, vulnclass,
// summary, evidence, report, remark}. The id is the standalone findings-table id (DTO finding_id).
// Core text fields are mirrored onto the originating exploration node so the per-task view stays
// in sync. Returns the updated finding DTO.
func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Status    *string `json:"status"`
		Severity  *string `json:"severity"`
		Name      *string `json:"name"`
		VulnClass *string `json:"vulnclass"`
		Summary   *string `json:"summary"`
		Evidence  *string `json:"evidence"`
		Report    *string `json:"report"`
		Remark    *string `json:"remark"`
	}
	if err := decodeBody(w, r, maxFileBodyBytes, "#PatchFindingRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), "bad json: "+err.Error())
		return
	}
	if body.Status == nil && body.Severity == nil && body.Name == nil && body.VulnClass == nil &&
		body.Summary == nil && body.Evidence == nil && body.Report == nil && body.Remark == nil {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass/summary/evidence/report/remark")
		return
	}
	// Validate all fields before mutating so invalid input never leaves partial writes.
	if body.Status != nil && !db.ValidFindingStatus(*body.Status) {
		writeErr(w, 400, "bad status: "+*body.Status)
		return
	}
	if body.Severity != nil && !db.ValidSeverity(*body.Severity) {
		writeErr(w, 400, "bad severity: "+*body.Severity)
		return
	}
	var remark string
	if body.Remark != nil {
		remark = strings.TrimSpace(*body.Remark)
		if utf8.RuneCountInString(remark) > db.MaxFindingRemarkRunes {
			writeErr(w, 400, fmt.Sprintf("remark must be at most %d characters", db.MaxFindingRemarkRunes))
			return
		}
	}
	if body.Status != nil {
		// Use the notifying variant: the status update and the "status change notification
		// event" are persisted in the same transaction, closing the window where the status
		// has changed but the notification event is lost. A failure to record the event does
		// not affect the status update, so it is only logged and not reported to the caller.
		from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(r.Context(), id, *body.Status)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !found {
			writeErr(w, 404, "finding not found")
			return
		}
		if !notified && from != *body.Status {
			log.Printf("[notify] status change event not recorded finding=%d %s→%s (status was updated)", id, from, *body.Status)
		}
	}
	if body.Severity != nil {
		n, err := s.m.pg.SetFindingSeverity(id, *body.Severity)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Name != nil {
		n, err := s.m.pg.SetFindingName(id, strings.TrimSpace(*body.Name))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.VulnClass != nil {
		n, err := s.m.pg.SetFindingVulnClass(id, strings.TrimSpace(*body.VulnClass))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Summary != nil {
		n, err := s.m.pg.SetFindingSummary(id, strings.TrimSpace(*body.Summary))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Evidence != nil {
		ev := *body.Evidence
		if strings.TrimSpace(ev) == "" {
			ev = ""
		}
		n, err := s.m.pg.SetFindingEvidence(id, ev)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Report != nil {
		rep := *body.Report
		if strings.TrimSpace(rep) == "" {
			rep = ""
		}
		n, err := s.m.pg.SetFindingReport(id, rep)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Remark != nil {
		n, err := s.m.pg.SetFindingRemark(id, remark)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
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
	dto := findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
	cid, err := s.m.pg.FindingCaseID(f.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cid > 0 {
		dto.CaseID = i64s(cid)
	}
	writeJSON(w, 200, dto)
}

// deleteFinding removes a finding (findings row + originating exploration node).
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

// deleteFindings bulk-deletes findings according to scope:
//   - scope="all": delete all findings
//   - scope="filtered": delete findings matching the shared FindingFilter fields
//   - scope="selected": delete findings listed in ids (required, positive int64)
//
// Accepts a JSON body (preferred for large id lists) or query parameters.
func (s *Server) deleteFindings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope   string            `json:"scope"`
		IDs     []json.RawMessage `json:"ids"`
		Filters *struct {
			Severity   string `json:"severity"`
			Status     string `json:"status"`
			VulnClass  string `json:"vulnclass"`
			TaskID     string `json:"task_id"`
			Query      string `json:"q"`
			From       string `json:"from"`
			To         string `json:"to"`
			AssetScope string `json:"asset_scope"`
		} `json:"filters"`
	}
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		if err := decodeOptionalBody(w, r, 1<<20, "#DeleteFindingsRequest", &req); err != nil {
			writeErr(w, bodyErrorStatus(err), "invalid body")
			return
		}
	}

	q := r.URL.Query()
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = strings.TrimSpace(q.Get("scope"))
	}

	var (
		ids    []int64
		filter db.FindingFilter
	)
	switch scope {
	case "selected":
		if len(req.IDs) > 0 {
			for _, raw := range req.IDs {
				var (
					id  int64
					str string
				)
				if err := json.Unmarshal(raw, &id); err != nil {
					if err2 := json.Unmarshal(raw, &str); err2 != nil {
						writeErr(w, 400, "bad finding id")
						return
					}
					parsed, err2 := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
					if err2 != nil {
						writeErr(w, 400, "bad finding id: "+str)
						return
					}
					id = parsed
				}
				if id <= 0 {
					writeErr(w, 400, "bad finding id")
					return
				}
				ids = append(ids, id)
			}
		} else {
			for _, part := range strings.Split(q.Get("ids"), ",") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				id, err := strconv.ParseInt(part, 10, 64)
				if err != nil || id <= 0 {
					writeErr(w, 400, "bad finding id: "+part)
					return
				}
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		// Empty filter deletes every finding in the standalone findings table.
	case "filtered":
		if req.Filters != nil {
			filter = db.FindingFilter{
				Severity:   normFilter(req.Filters.Severity),
				Status:     normFilter(req.Filters.Status),
				VulnClass:  normFilter(req.Filters.VulnClass),
				TaskID:     normFilter(req.Filters.TaskID),
				Query:      req.Filters.Query,
				From:       strings.TrimSpace(req.Filters.From),
				To:         strings.TrimSpace(req.Filters.To),
				AssetScope: strings.TrimSpace(req.Filters.AssetScope),
			}
		} else {
			filter = findingFilterFromQuery(q)
		}
	default:
		writeErr(w, 400, "bad scope: "+scope)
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
