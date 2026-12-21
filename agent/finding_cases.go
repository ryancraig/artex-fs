package agent

import (
	"context"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

type findingReviewKey struct{}

// WithFindingCaseReview marks ctx for historical finding case review mode.
func WithFindingCaseReview(ctx context.Context) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	out := context.WithValue(ctx, findingReviewKey{}, true)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

func isFindingCaseReview(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, ok := ctx.Value(findingReviewKey{}).(bool)
	assert.That(ok || !v, "non-boolean context value yields false")
	return ok && v
}

func historicalFindingCaseTools(tools []actool.CoreTool) []actool.CoreTool {
	allowed := map[string]bool{}
	for _, name := range []string{
		"search_finding_duplicates", "get_finding_record", "merge_finding_records",
		"get_finding_case", "update_finding_case_report", "complete_finding_case_review",
		"get_finding_traffic", "traffic_search", "traffic_get", "traffic_blob",
		"get_task_node_detail", "list_task_findings", "get_task_graph",
		"list_task_worker_traces", "get_task_worker_trace", "Read",
	} {
		allowed[name] = true
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if allowed[tool.Name()] {
			out = append(out, tool)
		}
	}
	assert.That(len(out) <= len(tools), "filtered case review tools cannot exceed input")
	assert.That(out != nil, "filtered tool slice must not be nil")
	return out
}

// findingCaseWorkflow appends duplicate-case instructions for reporter runs when
// the required finding-case tools exist in tools.
func findingCaseWorkflow(key string, tools []actool.CoreTool) (filtered []actool.CoreTool, guide string) {
	if key != "reporter" {
		return tools, ""
	}
	has := map[string]bool{}
	for _, t := range tools {
		has[t.Name()] = true
	}
	if !has["search_finding_duplicates"] || !has["merge_finding_records"] || !has["get_finding_case"] || !has["update_finding_case_report"] {
		return tools, ""
	}
	assert.That(key == "reporter", "finding case guidance applies only to reporter")
	return tools, `

[Consolidating repeated reports of the same vulnerability] Keep this run's independent report and do not overwrite the other original reports. The old guidance of stopping as soon as the report is done is extended here: first save this report, then page through the same-task candidate summaries with search_finding_duplicates(finding_id=<independent record ID>) (sorted by score; strong = same vulnerability class and asset overlap, check these first; weak = does not have both the same vulnerability class and asset overlap, check it together with hit_reasons, for reference only), and look at the evidence with get_finding_record as needed. A similar vulnerability class, title, token, login entry point or high/medium/low severity alone is not grounds for merging; you must check the target, endpoint, parameter, permission boundary, root cause and the actual verification evidence. Only the same task may be handled, and revoked/rejected finding_case_blocks must be respected.
[Judgment criteria] The AI makes the final judgment directly and completes the merge; it no longer submits suggestions awaiting human selection or confirmation. You must check the endpoint/route, the handler or backend component, the vulnerable parameter, the permission boundary, the missing check and the actual verification evidence: if the evidence is sufficient to conclude that they are same actual defect/root cause, call merge_finding_records(task_id,finding_ids,title,reason) directly to complete the merge; if the evidence shows different code paths/different defects, or there is no sufficient basis to confirm the same root cause, keep them independent (do not force a merge merely because the vulnerability class, asset, title, token or login entry point is similar). Do not report duplicates, delete records or re-probe the target. When automatically consolidating historical records, only the records within this run's scope may be handled, and out-of-scope records must not be added (existing group members may serve as report context).
When the merge succeeds or a case_id already exists, use get_finding_case to record the actual version, page through all members, and read the original reports, PoCs and saved traffic with get_finding_record and get_finding_traffic as needed. When the root cause is clear, merging is not blocked by the unified report; afterwards do your best to save the unified report with update_finding_case_report; if that cannot be completed in this run, the folder shows "Unified report needs updating", to be completed by a later reporter run or by a human. When saved, the unified report must still contain non-empty Overview, Impact, Preconditions, Reproduction steps, Evidence, PoC, Root cause analysis and Remediation sections and must not be cut off halfway; the severity and severity_reason must be based on the verified impact and cannot simply take the highest severity among the members. Give the preconditions, the complete execution order, how inputs and outputs chain together, and the complete runnable scripts and commands in one place, without scattering necessary steps across the original reports; state missing conditions and unverified steps truthfully. On a version conflict, re-read the material and regenerate; do not just retry with a different version. Each member still has its own independent report, severity and evidence. When a tool is disabled, do not work around the configuration.`
}

const historicalFindingReviewGuidance = `

[Historical consolidation mode, takes priority over the old report-writing and automatic traffic-binding guidance] In this run the AI automatically judges and completes the merging of reports that already exist. Even if an original report is empty or pending an update, only record what is missing; never call update_finding_report, report_finding or bind_finding_traffic, do not modify the original title, severity, status, evidence or report, and do not run Bash, write files or re-probe the target.
First read the records within this run's scope one by one with get_finding_record; existing original reports are reused directly as judgment material and are not rewritten. Check for the same actual defect only within this run's scope; evidence that already exists may be read as needed. When the evidence clearly points to a common root cause such as the same endpoint/route, handler or backend component, parameter or missing check, call merge_finding_records directly to complete the merge; when the structured evidence shows different code paths or there is not enough root-cause basis, keep them independent (a similar class, asset, title, token or login entry point alone is not enough to merge). Merge suggestions awaiting human selection or confirmation are no longer submitted; the same-task restriction and the revoked/rejected merge blocks must be obeyed.
Historical mode forbids calling update_finding_report, report_finding and bind_finding_traffic, modifying the original title, severity, status, evidence or report, and running Bash, writing files or re-probing the target. For an existing or newly created folder, read all members and do your best to write a complete, up-to-date unified report with update_finding_case_report; merging is not blocked by a missing report, and when it is not completed the folder shows "Unified report needs updating", which a later run or a human can complete. The unified report is a separate document and does not overwrite the original reports. At the end you must call complete_finding_case_review, submitting for every finding_id awaiting judgment a verdict (independent or merged only), a reason and root_cause_evidence, and provide a summary. The root-cause evidence should state the specific identical/different checks and the evidence sources. Only after the server-side acceptance check passes may you declare completion. Historical consolidation can only handle this run's scope and cannot add out-of-scope records. When a tool is unavailable or acceptance fails, report it truthfully; you cannot merely claim completion in natural language.`
