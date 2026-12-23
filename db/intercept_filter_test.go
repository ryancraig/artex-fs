package db

import (
	"encoding/json"
	"slices"
	"strconv"
	"testing"
)

type interceptFilterCase struct {
	name   string
	filter InterceptApprovalFilter
	want   int
}

func seedInterceptFilterFixtures(t *testing.T, d *DB, scope string, ruleID int64) []int64 {
	t.Helper()
	var expected []int64
	for _, task := range []string{scope, scope + "-other"} {
		copies := 3
		if task != scope {
			copies = 1
		}
		expected = append(expected, seedTaskInterceptFixtures(t, d, task, scope, ruleID, copies)...)
	}
	if _, err := d.execBG(`UPDATE intercept_pending SET created_at='2099-01-01' WHERE task_id IN ($1,$2)`, scope, scope+"-other"); err != nil {
		t.Fatal(err)
	}
	return expected
}

func seedTaskInterceptFixtures(t *testing.T, d *DB, task, scope string, ruleID int64, copies int) []int64 {
	t.Helper()
	var expected []int64
	for _, status := range []string{"pending", "allowed", "denied", "timeout"} {
		for _, source := range []string{"model", "rule", "unknown"} {
			expected = append(expected, seedInterceptCombo(t, d, task, scope, ruleID, status, source, copies)...)
		}
	}
	return expected
}

func seedInterceptCombo(t *testing.T, d *DB, task, scope string, ruleID int64, status, source string, copies int) []int64 {
	t.Helper()
	var expected []int64
	var targetRuleID int64
	reason := "legacy reason"
	if source == "rule" {
		targetRuleID = ruleID
	}
	if source == "model" {
		reason = "[Model] fixture"
	}
	for i := range copies {
		id, err := d.CreateDecidedIntercept(targetRuleID, 0, task, "test", "Bash", []byte(`{"command":"fixture"}`), status, reason)
		if err != nil {
			t.Fatal(err)
		}
		// Empty source rows test legacy filter queries with equal timestamps.
		if i == 0 {
			if _, err = d.execBG(`UPDATE intercept_pending SET decision_source='' WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
		}
		if task == scope && status == "denied" && source == "model" {
			expected = append(expected, id)
		}
	}
	return expected
}

func buildInterceptFilterCases() []interceptFilterCase {
	cases := []interceptFilterCase{
		{"all", InterceptApprovalFilter{}, 36},
	}
	for _, s := range []string{"pending", "allowed", "denied", "timeout"} {
		cases = append(cases, interceptFilterCase{s, InterceptApprovalFilter{Status: s}, 9})
	}
	for _, s := range []string{"model", "rule", "unknown"} {
		cases = append(cases, interceptFilterCase{s, InterceptApprovalFilter{DecisionSource: s}, 12})
	}
	return cases
}

func assertInterceptFilterCase(t *testing.T, d *DB, scope string, tc interceptFilterCase) {
	t.Helper()
	res, err := d.ListTaskInterceptsPage(scope, 1, 100, tc.filter)
	if err != nil || res.Total != tc.want || len(res.Items) != tc.want {
		t.Fatalf("count=%d rows=%d err=%v", res.Total, len(res.Items), err)
	}
	for _, r := range res.Items {
		badStatus := tc.filter.Status != "" && r.Status != tc.filter.Status
		badSource := tc.filter.DecisionSource != "" && r.DecisionSource != tc.filter.DecisionSource
		if r.TaskID == nil || *r.TaskID != scope || badStatus || badSource {
			t.Fatalf("nonmatching row: %+v", r)
		}
	}
}

func assertInterceptPagination(t *testing.T, d *DB, scope string, filter InterceptApprovalFilter, expected []int64) {
	t.Helper()
	slices.Reverse(expected)
	var seen []int64
	for page := 1; page <= 2; page++ {
		res, err := d.ListTaskInterceptsPage(scope, page, 2, filter)
		if err != nil || res.Total != 3 {
			t.Fatalf("page %d total=%d err=%v", page, res.Total, err)
		}
		if wantMore := page == 1; res.HasMore != wantMore {
			t.Fatalf("page %d hasMore=%v want=%v", page, res.HasMore, wantMore)
		}
		for _, r := range res.Items {
			seen = append(seen, r.ID)
		}
	}
	if !slices.Equal(seen, expected) {
		t.Fatalf("unstable combined-filter pagination: got %v want %v", seen, expected)
	}
	res, err := d.ListTaskInterceptsPage(scope, 3, 2, filter)
	if err != nil || len(res.Items) != 0 || res.Total != 3 || res.HasMore {
		t.Fatalf("empty page count=%d rows=%d hasMore=%v err=%v", res.Total, len(res.Items), res.HasMore, err)
	}
}

func assertInterceptSearchAndRuleRetention(t *testing.T, d *DB, scope string, ruleID int64) {
	t.Helper()
	// DeleteInterceptRule keeps the stored decision source on prior records.
	if _, err := d.execBG(`UPDATE intercept_pending SET decision_source='rule' WHERE task_id=$1 AND rule_id=$2`, scope, ruleID); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteInterceptRule(ruleID); err != nil {
		t.Fatal(err)
	}
	res, err := d.ListTaskInterceptsPage(scope, 1, 100, InterceptApprovalFilter{DecisionSource: "rule"})
	if err != nil || res.Total != 12 {
		t.Fatalf("deleted-rule source count=%d err=%v", res.Total, err)
	}
	for _, r := range res.Items {
		if r.RuleID != nil || r.DecisionSource != "rule" {
			t.Fatal("deleted rule lost its source")
		}
	}

	modelInput := json.RawMessage(`{"script_files":[{"path":"scripts/check.py","content":"https://example.test/a?x=100%"}]}`)
	searchID, err := d.CreateDecidedIntercept(0, 0, scope, "search-agent", "Bash", []byte(`{"command":"python3 scripts/check.py"}`), "denied", "[Model] searched", &InterceptAudit{ModelInput: modelInput, Output: "response contains example.test"})
	if err != nil {
		t.Fatal(err)
	}
	assertSingleInterceptMatch(t, d, scope, InterceptApprovalFilter{Search: "example.test"}, searchID, "snapshot search")
	assertSingleInterceptMatch(t, d, scope, InterceptApprovalFilter{Search: "100%"}, searchID, "literal percent search")
	assertSingleInterceptMatch(t, d, scope, InterceptApprovalFilter{Search: "#" + strconv.FormatInt(searchID, 10)}, searchID, "id search")

	if _, err = d.execBG(`UPDATE intercept_pending SET created_at='2099-01-01' WHERE id=$1`, searchID); err != nil {
		t.Fatal(err)
	}
	assertSingleInterceptMatch(t, d, scope, InterceptApprovalFilter{
		Search: "example.test", CreatedFrom: "2099-01-01", CreatedTo: "2099-01-01",
	}, searchID, "date search")
}

func assertSingleInterceptMatch(t *testing.T, d *DB, scope string, filter InterceptApprovalFilter, wantID int64, label string) {
	t.Helper()
	res, err := d.ListTaskInterceptsPage(scope, 1, 20, filter)
	if err != nil || res.Total != 1 || len(res.Items) != 1 || res.Items[0].ID != wantID {
		t.Fatalf("%s total=%d rows=%d err=%v", label, res.Total, len(res.Items), err)
	}
}

func TestInterceptApprovalFilters(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDBForTest(d) })
	scope := "approval-filter-" + t.Name()
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM intercept_pending WHERE task_id IN ($1,$2)`, scope, scope+"-other")
	})
	rule, err := d.CreateInterceptRule("filter fixture", "tool_name", "string", "Bash", "deny", "fixture", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(d, `DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	filter := InterceptApprovalFilter{Status: "denied", DecisionSource: "model"}
	basePage, err := d.ListAllInterceptsPage(1, 20, filter)
	if err != nil {
		t.Fatal(err)
	}
	expected := seedInterceptFilterFixtures(t, d, scope, rule.ID)

	for _, tc := range buildInterceptFilterCases() {
		t.Run(tc.name, func(t *testing.T) {
			assertInterceptFilterCase(t, d, scope, tc)
		})
	}
	assertInterceptPagination(t, d, scope, filter, expected)

	globalRes, err := d.ListAllInterceptsPage(1, 100, filter)
	if err != nil || globalRes.Total != basePage.Total+4 {
		t.Fatalf("global filter count=%d want=%d err=%v", globalRes.Total, basePage.Total+4, err)
	}
	// Filter values stay bound as SQL parameters for direct callers.
	res, err := d.ListTaskInterceptsPage(scope, 1, 20, InterceptApprovalFilter{Status: "denied' OR 1=1 --"})
	if err != nil || res.Total != 0 || len(res.Items) != 0 {
		t.Fatalf("invalid value escaped filter: %d %v", res.Total, err)
	}
	assertInterceptSearchAndRuleRetention(t, d, scope, rule.ID)
}

func seedPendingSummaryFixtures(t *testing.T, d *DB, scope, other string) {
	t.Helper()
	for _, agent := range []string{"mainagent", "work#1 · #101", "work#1 · #101", "planner"} {
		if _, err := d.CreateInterceptPending(0, 0, scope, agent, "Bash", []byte(`{"command":"id"}`), "ask"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.CreateInterceptPending(0, 0, other, "mainagent", "Bash", []byte(`{"command":"id"}`), "ask"); err != nil {
		t.Fatal(err)
	}
	for range 8 {
		if _, err := d.CreateDecidedIntercept(0, 0, scope, "work#2 · #202", "Bash", []byte(`{"command":"ls"}`), "allowed", "ok"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInterceptPendingSummaryAndBoundedCount(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDBForTest(d) })
	scope := "approval-summary-" + t.Name()
	other := scope + "-other"
	t.Cleanup(func() { cleanupExec(d, `DELETE FROM intercept_pending WHERE task_id IN ($1,$2)`, scope, other) })

	baseCount, err := d.CountPendingIntercepts()
	if err != nil {
		t.Fatal(err)
	}
	seedPendingSummaryFixtures(t, d, scope, other)

	globalCount, err := d.CountPendingIntercepts()
	if err != nil || globalCount != baseCount+5 {
		t.Fatalf("CountPendingIntercepts=%d want=%d err=%v", globalCount, baseCount+5, err)
	}
	summary, err := d.TaskPendingInterceptSummary(scope)
	if err != nil {
		t.Fatal(err)
	}
	wantAgents := []string{"mainagent", "planner", "work#1 · #101"}
	if summary.Count != 4 || !slices.Equal(summary.AgentNames, wantAgents) {
		t.Fatalf("TaskPendingInterceptSummary=%+v want count=4 agents=%v", summary, wantAgents)
	}
	taskPending, err := d.ListPendingInterceptsByTask(scope)
	if err != nil || len(taskPending) != 4 {
		t.Fatalf("ListPendingInterceptsByTask len=%d err=%v", len(taskPending), err)
	}
	limited, err := d.ListTaskInterceptsLimit(scope, 5)
	if err != nil || len(limited) != 5 {
		t.Fatalf("ListTaskInterceptsLimit len=%d err=%v", len(limited), err)
	}

	// Test the bounded count cap and approximate estimate with a small cap.
	prevCap := d.interceptExactCountCap
	d.interceptExactCountCap = 5
	t.Cleanup(func() { d.interceptExactCountCap = prevCap })

	capped, err := d.ListTaskInterceptsPage(scope, 1, 3, InterceptApprovalFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(capped.Items) != 3 || !capped.HasMore || !capped.TotalApproximate || !capped.TotalCapped || capped.Total != 5 {
		t.Fatalf("capped task page=%+v", capped)
	}

	if _, err = d.execBG(`ANALYZE intercept_pending`); err != nil {
		t.Fatal(err)
	}
	approx, err := d.ListAllInterceptsPage(1, 3, InterceptApprovalFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(approx.Items) != 3 || !approx.HasMore || !approx.TotalApproximate || approx.TotalCapped || approx.Total < 13 {
		t.Fatalf("unfiltered approximate page=%+v", approx)
	}
}
