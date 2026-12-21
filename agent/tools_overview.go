package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
	maxRecentTerminalIntentPages       = 64
)

type graphOverviewRunner struct{ ts *ToolSet }

func (r graphOverviewRunner) Run(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	data := r.ts.graphOverviewData(ctx)
	assert.That(data != nil, "graph overview data must not be nil")
	return jsonResult(data)
}

func (t *ToolSet) graphOverview() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("graph_overview",
		"(Exploration graph) Distilled summary of the exploration situation: asset counts, sites with no endpoints, frontier, findings, hints (strategic hints from the human/main agent, which must be taken into account when generating intents). Call it first when planning.",
		obj(map[string]any{}),
		graphOverviewRunner{ts: t})
	assert.That(tool != nil, "graph overview tool must not be nil")
	return tool
}

func (t *ToolSet) graphOverviewData(ctx context.Context) map[string]any {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	return t.graphOverviewDataWithOptions(ctx, true)
}

func (t *ToolSet) graphOverviewDataWithOptions(ctx context.Context, includeCoverage bool) map[string]any {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	out := map[string]any{}
	t.overviewGoalsAndHints(ctx, out)
	parentsOf, yieldsOf, factFrom := collectEdgeMaps(t.ts)
	hidden := hiddenMembersFor(t.ts)
	t.overviewIntents(out, parentsOf, yieldsOf, hidden)
	t.overviewFindingsAndFacts(out, factFrom, hidden)
	t.overviewDigestsAndContext(out, includeCoverage)
	assert.That(out != nil, "overview map must not be nil")
	return out
}

func (t *ToolSet) overviewGoalsAndHints(ctx context.Context, out map[string]any) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(out != nil, "output map must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	goals, err := t.ts.ListByKind(db.KindGoal, 100)
	if err != nil {
		goals = nil
	}
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		p := unmarshalPayloadMap(g.Payload)
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
	}
	out["goals"] = gsum

	hints, err := t.ts.ListByKind(db.KindHint, 50)
	if err != nil {
		hints = nil
	}
	hsum := make([]map[string]any, 0, len(hints))
	bindingOn := findingTrafficBindingEnabled(ctx)
	for _, h := range hints {
		p := unmarshalPayloadMap(h.Payload)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if bindingOn && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	assert.That(out["goals"] != nil, "goals must be populated")
	assert.That(out["hints"] != nil, "hints must be populated")
}

func collectEdgeMaps(store *db.ExplorationStore) (parentsOf, yieldsOf map[int64][]int64, factFrom map[int64]int64) {
	assert.That(store != nil, "exploration store must not be nil")
	edges, err := store.Edges(5000)
	if err != nil {
		edges = nil
	}
	parentsOf = map[int64][]int64{}
	yieldsOf = map[int64][]int64{}
	factFrom = map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns:
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields:
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	assert.That(len(edges) >= len(factFrom), "fact source count cannot exceed edges")
	return parentsOf, yieldsOf, factFrom
}

func (t *ToolSet) overviewIntents(out map[string]any, parentsOf, yieldsOf map[int64][]int64, hidden hiddenMembersSet) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(out != nil, "output map must not be nil")
	const openIntentsCap = 30
	const recentDoneCap = 12
	fr, err := t.ts.Frontier(openIntentsCap)
	if err != nil {
		fr = nil
	}
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, err := t.ts.ListByKind(db.KindIntent, 300)
	if err != nil {
		all = nil
	}
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if !hidden.IsHidden(n.ID) {
				recentDone = append(recentDone, n)
			}
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	if dt, dtErr := t.ts.CountFinishedIntents(); dtErr == nil {
		out["done_intents_total"] = dt
	}
	if fo, foErr := t.ts.CountOpenIntents(); foErr == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	assert.That(out["open_intents"] != nil, "open intents must be populated")
}

func (t *ToolSet) overviewFindingsAndFacts(out map[string]any, factFrom map[int64]int64, hidden hiddenMembersSet) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(out != nil, "output map must not be nil")
	assert.That(factFrom != nil, "fact source map must not be nil")
	vulnNodes, err := t.ts.ListByKind(db.KindFinding, 1000)
	if err != nil {
		vulnNodes = nil
	}
	factNodes, err := t.ts.ListByKind(db.KindFact, 1000)
	if err != nil {
		factNodes = nil
	}
	out["findings_total"] = len(vulnNodes)
	out["facts"] = len(factNodes)
	out["finding_list"] = buildOverviewFindingList(vulnNodes, factFrom, 10)
	out["recent_facts"] = buildOverviewRecentFacts(factNodes, factFrom, hidden, 20)
	assert.That(out["finding_list"] != nil, "findings list must be populated")
	assert.That(out["recent_facts"] != nil, "recent facts list must be populated")
}

func buildOverviewFindingList(vulnNodes []*db.Node, factFrom map[int64]int64, capLimit int) []map[string]any {
	assert.That(factFrom != nil, "fact source map must not be nil")
	assert.That(capLimit > 0, "finding cap limit must be positive")
	out := make([]map[string]any, 0, capLimit)
	for _, n := range vulnNodes {
		if len(out) >= capLimit {
			break
		}
		fp := unmarshalPayloadMap(n.Payload)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		out = append(out, m)
	}
	assert.That(len(out) <= capLimit, "finding list must not exceed cap")
	return out
}

func buildOverviewRecentFacts(factNodes []*db.Node, factFrom map[int64]int64, hidden hiddenMembersSet, capLimit int) []map[string]any {
	assert.That(factFrom != nil, "fact source map must not be nil")
	assert.That(capLimit > 0, "fact cap limit must be positive")
	out := make([]map[string]any, 0, capLimit)
	for _, n := range factNodes {
		if len(out) >= capLimit {
			break
		}
		if hidden.IsHidden(n.ID) {
			continue
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		fp := unmarshalPayloadMap(n.Payload)
		if c, ok := fp["confidence"].(string); ok && c != "" {
			m["confidence"] = c
		}
		out = append(out, m)
	}
	assert.That(len(out) <= capLimit, "recent facts must not exceed cap")
	return out
}

func (t *ToolSet) overviewDigestsAndContext(out map[string]any, includeCoverage bool) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(out != nil, "output map must not be nil")
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds
		if len(more) > 0 {
			out["cold_digests_more"] = more
		}
	}
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	out["related_tasks"] = t.relatedTaskOverviews()
	if block := t.scopeOverview(); block != nil {
		out["scope"] = block
	}
	if block := t.credentialOverview(); block != nil {
		out["credentials"] = block
	}
	if covBlock := t.overviewCoverageBlock(includeCoverage); len(covBlock) > 0 {
		out["coverage"] = covBlock
	}
	assert.That(out["related_tasks"] != nil, "related tasks must be populated")
}

func (t *ToolSet) overviewCoverageBlock(includeCoverage bool) map[string]any {
	assert.That(t != nil, "tool set must not be nil")
	if !includeCoverage || t.as == nil || t.ts == nil || t.taskID <= 0 {
		return nil
	}
	m := map[string]any{}
	if !t.coverageDisabled {
		t.fillCoverageMetrics(m)
	}
	if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
		m["host_count"] = len(hosts)
	}
	assert.That(m != nil, "coverage map must not be nil")
	return m
}

func (t *ToolSet) fillCoverageMetrics(m map[string]any) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.as != nil, "asset store must not be nil")
	assert.That(m != nil, "coverage map must not be nil")
	cov, err := t.as.TaskCoverageWithSources(t.taskID)
	if err != nil {
		return
	}
	m["denominator"] = cov.Denominator
	m["tested"] = cov.Tested
	m["by_type"] = cov.ByType
	m["note"] = "coverage = asset test coverage (covering all related assets such as endpoints); a rough estimate, for reference only: it includes the scope and fact anchors of the current task and of directly linked tasks; linked scope is read-only. Container-type assets / heavy enumeration make it read low, so do not conclude from it that testing is finished; add_task_scope can add targets this task has discovered to its scope, and list_untested_assets shows untested assets [normally do not call list_untested_assets; just keep advancing the task];"
	if cov.Denominator == 0 {
		m["pct"] = nil
		m["status"] = "scope not anchored"
		if cov.ScopeRows > 0 {
			m["status"] = "scope set (see the scope block); no asset recorded in it yet"
		}
	} else {
		m["pct"] = cov.Pct
	}
	assert.That(m["note"] != nil, "coverage note must be populated")
}

type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	assert.That(perSource > 0, "per-source budget must be positive")
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	assert.That(b != nil, "overview text budget must not be nil")
	text := formatBudgetValue(value)
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := min(fieldLimit, b.remaining)
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	assert.That(b.remaining >= 0, "remaining text budget must be non-negative")
	return text
}

func formatBudgetValue(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case nil:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	assert.That(store != nil, "exploration store must not be nil")
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for pageNum := 0; pageNum < maxRecentTerminalIntentPages && len(out) < limit; pageNum++ {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			if inheritedIntentSummaryState(intent.State) {
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	assert.That(len(out) <= limit, "terminal intent slice must not exceed limit")
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		out = append(out, t.buildRelatedTaskOverview(source, perSourceBudget))
	}
	assert.That(len(out) == len(sources), "related overviews count must match sources")
	return out
}

func (t *ToolSet) buildRelatedTaskOverview(source db.DirectSourceStore, perSourceBudget int) map[string]any {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(source.Store != nil, "source store must not be nil")
	ts := source.Store
	hidden := hiddenMembersFor(ts)
	budget := &overviewTextBudget{remaining: perSourceBudget}
	item := map[string]any{
		"source_task_id": source.Task.TaskID,
		"inherited":      true,
		"task": map[string]any{
			"description": budget.take(source.Task.Description, 800),
			"goal":        budget.take(source.Task.Goal, 800),
			"status":      source.Task.Status,
		},
	}
	stats, statsErr := ts.Stats()
	parentsOf, yieldsOf, factFrom := collectEdgeMaps(ts)
	goalsCount, hintsCount := fillRelatedGoalsAndHints(ts, source.Task.TaskID, budget, item)
	factsCount, findingsCount := fillRelatedFactsAndFindings(ts, source.Task.TaskID, factFrom, hidden, budget, item)
	applyRelatedStats(stats, statsErr, goalsCount, hintsCount, factsCount, findingsCount, budget, item)
	fillRelatedIntents(ts, source.Task.TaskID, parentsOf, yieldsOf, hidden, budget, item)
	fillRelatedDigests(ts, source.Task.TaskID, item)
	t.fillRelatedAssets(source, budget, item)
	if budget.truncated {
		item["summary_truncated"] = true
	}
	assert.That(item["inherited"] == true, "related overview must be marked inherited")
	return item
}

func fillRelatedGoalsAndHints(ts *db.ExplorationStore, sourceTaskID int64, budget *overviewTextBudget, item map[string]any) (goalsCount, hintsCount int) {
	assert.That(ts != nil, "exploration store must not be nil")
	assert.That(budget != nil, "overview budget must not be nil")
	assert.That(item != nil, "overview item must not be nil")
	goals, err := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
	if err != nil {
		goals = nil
	}
	goalSummary := make([]map[string]any, 0, len(goals))
	for _, goal := range goals {
		payload := unmarshalPayloadMap(goal.Payload)
		goalSummary = append(goalSummary, inheritedMap(map[string]any{
			"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
		}, sourceTaskID))
	}
	item["goals"] = goalSummary

	hints, err := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
	if err != nil {
		hints = nil
	}
	hintSummary := make([]map[string]any, 0, len(hints))
	for _, hint := range hints {
		payload := unmarshalPayloadMap(hint.Payload)
		hintSummary = append(hintSummary, inheritedMap(map[string]any{
			"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
		}, sourceTaskID))
	}
	item["hints"] = hintSummary
	assert.That(item["goals"] != nil, "related goals must be populated")
	assert.That(item["hints"] != nil, "related hints must be populated")
	return len(goals), len(hints)
}

func fillRelatedFactsAndFindings(ts *db.ExplorationStore, sourceTaskID int64, factFrom map[int64]int64, hidden hiddenMembersSet, budget *overviewTextBudget, item map[string]any) (factsCount, findingsCount int) {
	assert.That(ts != nil, "exploration store must not be nil")
	assert.That(budget != nil, "overview budget must not be nil")
	assert.That(item != nil, "overview item must not be nil")
	facts, err := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
	if err != nil {
		facts = nil
	}
	findings, err := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
	if err != nil {
		findings = nil
	}
	terminalIntent := loadTerminalIntentSet(ts)
	item["facts"] = len(facts)
	item["findings"] = len(findings)
	recentFindings := make([]map[string]any, 0, len(findings))
	for _, finding := range findings {
		entry := inheritedMap(compactFinding(finding), sourceTaskID)
		entry["summary"] = budget.take(entry["summary"], 400)
		recentFindings = append(recentFindings, entry)
	}
	item["recent_findings"] = recentFindings
	item["recent_facts"] = buildRelatedRecentFacts(facts, sourceTaskID, factFrom, terminalIntent, hidden, budget)
	assert.That(item["recent_findings"] != nil, "related findings must be populated")
	assert.That(item["recent_facts"] != nil, "related facts must be populated")
	return len(facts), len(findings)
}

func loadTerminalIntentSet(ts *db.ExplorationStore) map[int64]bool {
	assert.That(ts != nil, "exploration store must not be nil")
	intentNodes, err := ts.ListByKind(db.KindIntent, 300)
	if err != nil {
		intentNodes = nil
	}
	terminalIntent := make(map[int64]bool, len(intentNodes))
	for _, intent := range intentNodes {
		terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
	}
	assert.That(terminalIntent != nil, "terminal intent map must not be nil")
	return terminalIntent
}

func buildRelatedRecentFacts(facts []*db.Node, sourceTaskID int64, factFrom map[int64]int64, terminalIntent map[int64]bool, hidden hiddenMembersSet, budget *overviewTextBudget) []map[string]any {
	assert.That(budget != nil, "overview budget must not be nil")
	assert.That(factFrom != nil, "fact source map must not be nil")
	recentFacts := make([]map[string]any, 0, len(facts))
	for _, fact := range facts {
		if hidden.IsHidden(fact.ID) {
			continue
		}
		m := inheritedMap(compactNode(fact), sourceTaskID)
		m["summary"] = budget.take(m["summary"], 400)
		if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
			m["from_intent"] = from
		}
		payload := unmarshalPayloadMap(fact.Payload)
		if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
			m["confidence"] = confidence
		}
		recentFacts = append(recentFacts, m)
	}
	assert.That(len(recentFacts) <= len(facts), "filtered facts cannot exceed input")
	return recentFacts
}

func applyRelatedStats(stats map[string]int, statsErr error, goalsCount, hintsCount, factsCount, findingsCount int, budget *overviewTextBudget, item map[string]any) {
	assert.That(budget != nil, "overview budget must not be nil")
	assert.That(item != nil, "overview item must not be nil")
	if statsErr != nil {
		return
	}
	item["facts"] = stats[db.KindFact]
	item["findings"] = stats[db.KindFinding]
	item["node_stats"] = stats
	if stats[db.KindGoal] > goalsCount || stats[db.KindHint] > hintsCount ||
		stats[db.KindFact] > factsCount || stats[db.KindFinding] > findingsCount {
		budget.truncated = true
	}
	assert.That(item["node_stats"] != nil, "node stats must be populated")
}

func fillRelatedIntents(ts *db.ExplorationStore, sourceTaskID int64, parentsOf, yieldsOf map[int64][]int64, hidden hiddenMembersSet, budget *overviewTextBudget, item map[string]any) {
	assert.That(ts != nil, "exploration store must not be nil")
	assert.That(budget != nil, "overview budget must not be nil")
	assert.That(item != nil, "overview item must not be nil")
	recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
	recentDone := make([]*db.Node, 0, len(recentDoneRaw))
	for _, intent := range recentDoneRaw {
		if hidden.IsHidden(intent.ID) {
			continue
		}
		intent.Inherited = true
		intent.SourceTaskID = sourceTaskID
		recentDone = append(recentDone, intent)
	}
	intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
	for i, intent := range recentDone {
		intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
		if summary := terminalIntentResultSummary(ts, intent.ID); summary != "" {
			intentResults[i]["result_summary"] = budget.take(summary, 800)
		}
	}
	item["recent_intent_results"] = intentResults
	assert.That(item["recent_intent_results"] != nil, "related intent results must be populated")
}

func terminalIntentResultSummary(ts *db.ExplorationStore, intentID int64) string {
	assert.That(ts != nil, "exploration store must not be nil")
	assert.That(intentID > 0, "intent ID must be positive")
	acts, _, err := ts.ActivityPageForTerminalIntent(intentID, 0, 20)
	if err != nil {
		return ""
	}
	var resultSummary, textFallback string
	for _, activity := range acts {
		switch activity.Kind {
		case "result":
			resultSummary = activity.Summary
		case "text":
			textFallback = activity.Summary
		}
	}
	if resultSummary != "" {
		return resultSummary
	}
	return textFallback
}

func fillRelatedDigests(ts *db.ExplorationStore, sourceTaskID int64, item map[string]any) {
	assert.That(ts != nil, "exploration store must not be nil")
	assert.That(item != nil, "overview item must not be nil")
	cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource)
	if len(cds) == 0 {
		return
	}
	for _, cd := range cds {
		cd["inherited"] = true
		cd["source_task_id"] = sourceTaskID
	}
	item["cold_digests"] = cds
	if len(more) > 0 {
		item["cold_digests_more"] = more
	}
	assert.That(item["cold_digests"] != nil, "cold digests must be populated")
}

func (t *ToolSet) fillRelatedAssets(source db.DirectSourceStore, budget *overviewTextBudget, item map[string]any) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(budget != nil, "overview budget must not be nil")
	assert.That(item != nil, "overview item must not be nil")
	if t.as == nil {
		return
	}
	if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
		scopeCount := len(scopeRows)
		if len(scopeRows) > relatedOverviewMaxScopePerSource {
			scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
			budget.truncated = true
		}
		scope := make([]map[string]any, 0, len(scopeRows))
		for _, row := range scopeRows {
			scope = append(scope, formatRelatedScopeRow(row, budget))
		}
		item["asset_scope"] = scope
		item["asset_scope_count"] = scopeCount
	}
	if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
		item["asset_coverage"] = map[string]any{
			"denominator": coverage.Denominator,
			"tested":      coverage.Tested,
			"pct":         coverage.Pct,
			"by_type":     coverage.ByType,
		}
	}
}

func formatRelatedScopeRow(row db.TaskScope, budget *overviewTextBudget) map[string]any {
	assert.That(budget != nil, "budget must not be nil")
	entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
	switch {
	case row.Domain != "":
		entry["value"] = budget.take(row.Domain, 400)
	case row.Net != "":
		entry["value"] = budget.take(row.Net, 400)
	case row.Value != "":
		entry["value"] = budget.take(row.Value, 400)
	case row.CompanyID != nil:
		entry["company_id"] = *row.CompanyID
	}
	assert.That(entry["kind"] != nil, "scope entry kind must be set")
	return entry
}
