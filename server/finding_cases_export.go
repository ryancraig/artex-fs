package server

import (
	"fmt"
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

type findingCaseExportPlan struct {
	cases      map[int64]*db.FindingCase
	membership map[int64]int64
	selected   map[int64]bool
}

// prepareFindingCaseExport expands selection to complete cases before the
// evidence store freezes snapshots.
func (s *Server) prepareFindingCaseExport(fs []*db.Finding) ([]*db.Finding, *findingCaseExportPlan, error) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	plan := &findingCaseExportPlan{cases: map[int64]*db.FindingCase{}, membership: map[int64]int64{}, selected: map[int64]bool{}}
	expanded := append([]*db.Finding{}, fs...)
	seen := map[int64]bool{}
	for _, f := range fs {
		seen[f.ID] = true
		plan.selected[f.ID] = true
	}
	for _, f := range fs {
		var err error
		expanded, err = s.addFindingCaseToExport(f.ID, plan, seen, expanded)
		if err != nil {
			return nil, nil, err
		}
	}
	assert.That(len(expanded) >= len(fs), "expanded findings must include all selected findings")
	return expanded, plan, nil
}

// addFindingCaseToExport adds the active case of one finding to plan, and
// appends the case members that are not in seen to expanded.
func (s *Server) addFindingCaseToExport(findingID int64, plan *findingCaseExportPlan, seen map[int64]bool, expanded []*db.Finding) ([]*db.Finding, error) {
	assert.That(s != nil && plan != nil && seen != nil, "server, export plan and seen set must not be nil")
	cid, err := s.m.pg.FindingCaseID(findingID)
	if err != nil {
		return nil, err
	}
	if cid == 0 {
		return expanded, nil
	}
	if _, ok := plan.cases[cid]; ok {
		return expanded, nil
	}
	c, err := s.m.pg.GetFindingCase(cid)
	if err != nil {
		return nil, err
	}
	if c == nil || !c.Active {
		return expanded, nil
	}
	plan.cases[cid] = c
	members, _, err := s.m.pg.FindingCaseMembers(cid, 1, 1000000)
	if err != nil {
		return nil, err
	}
	for _, m := range members {
		plan.membership[m.ID] = cid
		if !seen[m.ID] {
			seen[m.ID] = true
			expanded = append(expanded, m)
		}
	}
	assert.That(plan.cases[cid] == c, "export plan must hold the added case")
	return expanded, nil
}

func (s *Server) buildCompositeCaseFinding(first *db.Finding, cid int64, fs []*db.Finding, plan *findingCaseExportPlan) (*db.Finding, error) {
	assert.That(first != nil && plan != nil && cid > 0, "composite finding inputs must be valid")
	c := plan.cases[cid]
	latest, err := s.m.pg.GetFindingCase(cid)
	if err != nil {
		return nil, err
	}
	stale := latest == nil || latest.Version != c.Version || c.ReportVersion != c.Version
	sev := c.Severity
	if sev == "" {
		sev = "unassessed"
	}
	composite := &db.Finding{
		ID: first.ID, ExportCaseID: c.ID, TaskID: c.TaskID, TaskDescription: first.TaskDescription,
		Name: c.Title, VulnClass: "Merged finding", Severity: sev, Status: first.Status,
		CreatedAt: c.CreatedAt, Report: c.Report, EvidenceVersion: c.Version, ReportEvidenceVersion: c.ReportVersion,
	}
	refs, evidence := mergeCaseMembers(composite, cid, fs, plan.membership)
	composite.Summary = fmt.Sprintf("Finding case #%d; original records: %s. Unified severity rationale: %s", cid, strings.Join(refs, "; "), c.SeverityReason)
	composite.TrafficCount = len(composite.TrafficBindings)
	if stale || c.Report == "" {
		composite.Report = "**The unified report has not been generated yet or is out of date; all original evidence is provided below and must not be treated as a fully verified reproduction.**\n\n" + c.Report
		composite.Evidence = evidence
		composite.ReportEvidenceVersion = -1
	}
	assert.That(composite.ExportCaseID == c.ID, "composite export case id mismatch")
	return composite, nil
}

func mergeCaseMembers(composite *db.Finding, cid int64, fs []*db.Finding, membership map[int64]int64) (refs []string, evidence string) {
	assert.That(composite != nil && cid > 0, "composite finding and case id must be valid")
	assets := map[int64]bool{}
	var ev strings.Builder
	for _, member := range fs {
		if membership[member.ID] != cid {
			continue
		}
		composite.ExportMemberIDs = append(composite.ExportMemberIDs, member.ID)
		for _, aid := range member.AssetIDs {
			if !assets[aid] {
				assets[aid] = true
				composite.AssetIDs = append(composite.AssetIDs, aid)
			}
		}
		refs = append(refs, fmt.Sprintf("#%d [%s] %s", member.ID, member.Severity, member.Name))
		fmt.Fprintf(&ev, "Original submission #%d: %s\n%s\n\n", member.ID, member.Summary, member.Evidence)
		if member.Report != "" {
			fmt.Fprintf(&ev, "Original report #%d:\n%s\n\n", member.ID, member.Report)
		}
		for _, b := range member.TrafficBindings {
			b.Note = fmt.Sprintf("From submission #%d; %s", member.ID, b.Note)
			composite.TrafficBindings = append(composite.TrafficBindings, b)
		}
	}
	assert.That(len(composite.ExportMemberIDs) == len(refs), "member id and reference counts must match")
	return refs, ev.String()
}

// consolidateFindingCaseExport builds composite records after staging real
// records, so traffic attachments stay private frozen export copies.
func (s *Server) consolidateFindingCaseExport(fs []*db.Finding, plan *findingCaseExportPlan, includeOriginals bool) ([]*db.Finding, error) {
	assert.That(s != nil && plan != nil, "server and export plan must not be nil")
	out := []*db.Finding{}
	emitted := map[int64]bool{}
	for _, f := range fs {
		cid := plan.membership[f.ID]
		if cid == 0 {
			if plan.selected[f.ID] {
				out = append(out, f)
			}
			continue
		}
		if !emitted[cid] {
			emitted[cid] = true
			composite, err := s.buildCompositeCaseFinding(f, cid, fs, plan)
			if err != nil {
				return nil, err
			}
			out = append(out, composite)
		}
		if includeOriginals {
			out = append(out, f)
		}
	}
	assert.That(out != nil, "consolidated findings slice must not be nil")
	return out, nil
}
