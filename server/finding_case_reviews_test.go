package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/infrashift/lantern/intercept"
)

func TestFindingCaseReviewTaskMessagePolicy(t *testing.T) {
	message := fmt.Sprintf(findingCaseReviewTaskMessage, `[101,102,103]`)
	for _, want := range []string{
		"finding_ids=[101,102,103]",
		"let the AI decide directly whether they share the same actual root cause",
		"the same endpoint/route, handler or backend component, parameter or missing check",
		"call merge_finding_records directly to complete the merge",
		"do not submit suggestions that wait for manual confirmation",
		"keep the record independent",
		"Do your best to update the unified report",
		"a missing or stale unified report does not block complete_finding_case_review",
		"do not merge records outside the scope of this run",
		"do not probe the target",
		"merged or independent only",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("task message missing policy: %s", want)
		}
	}
	for _, banned := range []string{"manually selected review", "suggest_finding_merge", "submit a suggestion when unsure", "suspected member"} {
		if strings.Contains(message, banned) {
			t.Fatalf("task message still references manual selection/suggestion: %s", banned)
		}
	}
	schema, err := json.Marshal((&Server{}).toolCompleteFindingCaseReview().InputSchema())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(schema), `"suggested"`) {
		t.Fatalf("completion schema must not allow suggested verdict: %s", schema)
	}
	if !strings.Contains(string(schema), `"independent"`) || !strings.Contains(string(schema), `"merged"`) {
		t.Fatalf("completion schema missing binary verdicts: %s", schema)
	}
	for _, tool := range (&Server{}).findingCaseTools() {
		if tool.Name() == "suggest_finding_merge" {
			t.Fatal("retired suggest_finding_merge still registered in findingCaseTools")
		}
	}
}

const completeFindingReviewReport = `# Shared authorization flaw
## Overview
The same object-level authorization check is missing.
## Impact
Reading another account's orders was verified.
## Prerequisites
An existing low-privilege session and an order number.
## Reproduction steps
Compare your own order with another account's order; the response proves the same check is missing.
## Evidence
Saved responses and command output from the original reports; nothing was probed again.
## PoC
The complete commands are in the original evidence; this test uses isolated material.
## Root cause analysis
The same order handler does not verify the order owner.
## Remediation
Verify the requester against the order owner in one place and regression-test the object-level authorization check.
`

func TestUnifiedFindingReportRejectsIncompleteAndTruncated(t *testing.T) {
	if err := validateUnifiedFindingReport(completeFindingReviewReport); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{strings.Split(completeFindingReviewReport, "## Root cause analysis")[0], completeFindingReviewReport + "\n```bash\nunclosed", strings.Replace(completeFindingReviewReport, "Verify the requester against the order owner in one place and regression-test the object-level authorization check.", "", 1)} {
		if err := validateUnifiedFindingReport(s); err == nil {
			t.Fatal("incomplete report accepted")
		}
	}
	// Section labels that appear inside a script are not real report sections.
	if err := validateUnifiedFindingReport("## Overview\ntext\n```bash\n" + completeFindingReviewReport + "\n```"); err == nil {
		t.Fatal("script comments counted as sections")
	}
}

func TestFindingCaseReviewCompletionRequiresReadsNotFreshReport(t *testing.T) {
	s, task, ids := testCaseServer(t)
	runs, err := s.m.pg.CreateFindingCaseReviews(t.Context(), map[int64][]int64{task: ids})
	if err != nil {
		t.Fatal(err)
	}
	conv := runs[0].ConversationID
	defer g2CleanupExec(t, s.m.pg, `DELETE FROM conversations WHERE id=$1`, conv)
	if _, execErr := s.m.pg.ExecContext(t.Context(), `UPDATE finding_case_review_runs SET state='running' WHERE conversation_id=$1`, conv); execErr != nil {
		t.Fatal(execErr)
	}
	ctx := intercept.WithConvID(context.Background(), conv)
	a := findingReviewConclusion{Summary: "Judged from concrete evidence of the object-level authorization check"}
	for _, id := range ids {
		a.Decisions = append(a.Decisions, findingReviewDecision{FindingID: id, Verdict: "merged", Reason: "same handler", RootCauseEvidence: "the baseline/proof of each record points to the same missing object-owner check"})
	}
	if saveErr := s.saveFindingReviewConclusion(ctx, conv, a); saveErr == nil {
		t.Fatal("unread findings accepted")
	}
	for _, id := range ids {
		if _, readErr := s.performFindingCaseTool(ctx, "get_finding_record", findingCaseRequest{FindingID: json.RawMessage(fmt.Sprint(id))}); readErr != nil {
			t.Fatal(readErr)
		}
	}
	cid, err := s.m.pg.MergeFindingCase(ctx, task, ids, "orders", "same concrete check", "reporter")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.saveFindingReviewConclusion(ctx, conv, a); err != nil {
		t.Fatal(err)
	}
	if err := s.validateFindingReviewCompletion(ctx, conv); err != nil {
		t.Fatal(err)
	}
	if err := s.checkCaseReviewScope(ctx, "update_finding_case_report", findingCaseRequest{CaseID: json.RawMessage(fmt.Sprint(cid))}); err == nil {
		t.Fatal("sealed review can still mutate")
	}
	if _, err := s.m.pg.ExecContext(t.Context(), `UPDATE findings SET evidence='new proof' WHERE id=$1`, ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.validateFindingReviewCompletion(ctx, conv); err != nil {
		t.Fatalf("stale unified report should not block merged conclusion: %v", err)
	}
}

func TestFindingCaseReviewProtectsOriginalToolWrites(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	original, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := s.m.pg.CreateFindingCaseReviews(t.Context(), map[int64][]int64{*original.TaskID: {original.ID}})
	if err != nil {
		t.Fatal(err)
	}
	conv := runs[0].ConversationID
	defer g2CleanupExec(t, s.m.pg, `DELETE FROM conversations WHERE id=$1`, conv)
	ctx := intercept.WithConvID(context.Background(), conv)
	workflowCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{"finding_id": f.NodeID, "report": "OVERWRITE", "evidence_version": original.EvidenceVersion}, true)
	if accessErr := s.agentFindingTrafficAccess(ctx, f.FindingID, true); accessErr == nil {
		t.Fatal("historical review can change evidence")
	}
	after, err := s.m.pg.GetFinding(original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Report != original.Report || after.EvidenceVersion != original.EvidenceVersion || after.Status != original.Status || after.Severity != original.Severity {
		t.Fatal("original changed")
	}
	// The normal report path can still write its own standalone report.
	workflowCall(t, context.Background(), s.toolUpdateFindingReport(), map[string]any{"finding_id": f.NodeID, "report": "normal report", "evidence_version": original.EvidenceVersion}, false)
}

func TestFindingCaseReviewRejectsSuggestedVerdict(t *testing.T) {
	s, task, ids := testCaseServer(t)
	runs, err := s.m.pg.CreateFindingCaseReviews(t.Context(), map[int64][]int64{task: ids[:2]})
	if err != nil {
		t.Fatal(err)
	}
	conv := runs[0].ConversationID
	defer g2CleanupExec(t, s.m.pg, `DELETE FROM conversations WHERE id=$1`, conv)
	if _, execErr := s.m.pg.ExecContext(t.Context(), `UPDATE finding_case_review_runs SET state='running' WHERE conversation_id=$1`, conv); execErr != nil {
		t.Fatal(execErr)
	}
	ctx := intercept.WithConvID(context.Background(), conv)
	a := findingReviewConclusion{Summary: "attempt to submit the retired suggested verdict"}
	for _, id := range ids[:2] {
		if _, readErr := s.performFindingCaseTool(ctx, "get_finding_record", findingCaseRequest{FindingID: json.RawMessage(fmt.Sprint(id))}); readErr != nil {
			t.Fatal(readErr)
		}
		a.Decisions = append(a.Decisions, findingReviewDecision{FindingID: id, Verdict: "suggested", Reason: "suspected duplicate", RootCauseEvidence: "root-cause evidence missing"})
	}
	if err := s.saveFindingReviewConclusion(ctx, conv, a); err == nil {
		t.Fatal("retired suggested verdict was accepted")
	}
	if _, err := s.performFindingCaseTool(ctx, "suggest_finding_merge", findingCaseRequest{TaskID: json.RawMessage(fmt.Sprint(task)), IDs: []json.RawMessage{json.RawMessage(fmt.Sprint(ids[0])), json.RawMessage(fmt.Sprint(ids[1]))}, Title: "orders", Reason: "uncertain"}); err == nil {
		t.Fatal("retired suggest_finding_merge tool was allowed")
	}
}

func TestFindingCaseReviewCandidatesStayWithinSelection(t *testing.T) {
	s, task, ids := testCaseServer(t)
	runs, err := s.m.pg.CreateFindingCaseReviews(t.Context(), map[int64][]int64{task: ids[:2]})
	if err != nil {
		t.Fatal(err)
	}
	conv := runs[0].ConversationID
	defer g2CleanupExec(t, s.m.pg, `DELETE FROM conversations WHERE id=$1`, conv)
	ctx := intercept.WithConvID(context.Background(), conv)
	a := findingCaseRequest{FindingID: json.RawMessage(fmt.Sprint(ids[0]))}
	v, err := s.performFindingCaseTool(ctx, "search_finding_duplicates", a)
	if err != nil {
		t.Fatal(err)
	}
	if g2DuplicateTotal(t, v) != 1 {
		t.Fatal("unselected candidates leaked", v)
	}
	v, err = s.performFindingCaseTool(context.Background(), "search_finding_duplicates", a)
	if err != nil || g2DuplicateTotal(t, v) != 2 {
		t.Fatal("normal candidate search changed", v, err)
	}
}

// g2DuplicateTotal returns the "total" number of a duplicate search answer,
// or stops the test when the answer has another shape.
func g2DuplicateTotal(t *testing.T, v any) int {
	t.Helper()
	answer, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("search answer is %T, want map", v)
	}
	total, ok := answer["total"].(int)
	if !ok {
		t.Fatalf("search total is %T, want int", answer["total"])
	}
	return total
}
