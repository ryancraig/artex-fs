package agent

import (
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestFindingCaseGuidanceRespectsToolsAndTrafficSwitch(t *testing.T) {
	tools := []actool.CoreTool{}
	for _, name := range []string{"search_finding_duplicates", "merge_finding_records", "get_finding_case", "update_finding_case_report"} {
		tools = append(tools, namedTool(name))
	}
	_, guide := findingCaseWorkflow("reporter", tools)
	if !strings.Contains(guide, "cannot simply take the highest severity among the members") || !strings.Contains(guide, "independent report") || !strings.Contains(guide, "The AI makes the final judgment directly and completes the merge") {
		t.Fatal("missing preservation or auto-merge rules")
	}
	if strings.Contains(guide, "suggest_finding_merge") {
		t.Fatal("retired suggest_finding_merge still referenced in workflow guidance")
	}
	if _, workerGuide := findingCaseWorkflow("worker", tools); workerGuide != "" {
		t.Fatal("worker changed")
	}
	if _, partialGuide := findingCaseWorkflow("reporter", tools[:2]); partialGuide != "" {
		t.Fatal("unbound tools reintroduced")
	}
	system, _ := deferredSystem("CUSTOM PROMPT", DeferredInfo{CaseGuidance: guide})
	if !strings.HasPrefix(system[0], "CUSTOM PROMPT") || !strings.Contains(system[0], guide) {
		t.Fatal("custom prompt lost")
	}
}

func TestHistoricalFindingReviewFiltersMutationAndProbeTools(t *testing.T) {
	tools := []actool.CoreTool{}
	for _, name := range []string{"update_finding_report", "bind_finding_traffic", "report_finding", "suggest_finding_merge", "Bash", "Write", "Edit", "mcp__custom__write", "get_finding_record", "merge_finding_records", "search_finding_duplicates", "get_finding_case", "update_finding_case_report", "complete_finding_case_review"} {
		tools = append(tools, namedTool(name))
	}
	out, def, cleanup := AugmentTools(WithFindingCaseReview(t.Context()), "reporter", tools)
	defer cleanup.Cleanup()
	for _, tool := range out {
		switch tool.Name() {
		case "update_finding_report", "bind_finding_traffic", "report_finding", "suggest_finding_merge", "Bash", "Write", "Edit", "mcp__custom__write":
			t.Fatal("historical mutation or retired suggestion capability", tool.Name())
		}
	}
	if len(out) != 6 || def.FindingGuidance != "" || !strings.Contains(def.CaseGuidance, "Historical consolidation mode") || !strings.Contains(def.CaseGuidance, "endpoint/route") || !strings.Contains(def.CaseGuidance, "independent or merged only") || strings.Contains(def.CaseGuidance, "suggest_finding_merge") {
		t.Fatal("missing historical isolation or auto-merge guidance", def)
	}
	normal, _, cl := AugmentTools(t.Context(), "reporter", tools)
	defer cl.Cleanup()
	found := map[string]bool{}
	for _, tool := range normal {
		found[tool.Name()] = true
	}
	if !found["update_finding_report"] || !found["Bash"] || !found["report_finding"] {
		t.Fatal("normal reporting was restricted")
	}
}

// namedTool makes a tool with only a name. It can have a name that is not in
// the contracts, such as the name of an external tool.
func namedTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: name, Run: boundRunner{runner: okToolRunner{}}.call})
}
