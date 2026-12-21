package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const factsPageSize = 20

type listFindingsRunner struct{ ts *ToolSet }

func (r listFindingsRunner) Run(_ context.Context, _ json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	f, err := r.ts.ts.ListByKindWithSources(db.KindFinding, 500)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if popErr := r.ts.ts.PopulateFindingTrafficIDs(f); popErr != nil {
		return toolErr(popErr.Error())
	}
	intentOf, err := r.ts.ts.FindingIntentsWithSources()
	if err != nil {
		intentOf = nil
	}
	taskID := r.ts.resolveTaskID()
	out := make([]map[string]any, 0, len(f))
	for _, n := range f {
		out = append(out, formatFindingListItem(n, taskID, intentOf))
	}
	assert.That(len(out) == len(f), "formatted findings count must match input")
	return jsonResult(out)
}

func (t *ToolSet) resolveTaskID() int64 {
	assert.That(t != nil, "tool set must not be nil")
	if t.taskID > 0 {
		return t.taskID
	}
	if t.ts == nil {
		return 0
	}
	id, err := t.ts.TaskID()
	if err != nil {
		return 0
	}
	return id
}

func formatFindingListItem(n *db.Node, taskID int64, intentOf map[int64]int64) map[string]any {
	assert.That(n != nil, "finding node must not be nil")
	m := compactFinding(n)
	if n.FindingID > 0 {
		m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
	}
	if n.Inherited {
		m["task_id"] = n.SourceTaskID
	} else {
		m["task_id"] = taskID
	}
	if iid, ok := intentOf[n.ID]; ok {
		m["intent_id"] = iid
	}
	assert.That(m["id"] == n.ID, "finding item ID must match node ID")
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("list_findings",
		"List the CONFIRMED FINDINGS of this task and directly linked tasks (compact: id+task_id+intent_id+vulnclass+severity+summary+state). Linked-task entries carry source_task_id/inherited=true and are read-only. This contains findings only; use list_facts for ordinary exploration facts and node_detail(id) for details.",
		obj(map[string]any{}), listFindingsRunner{ts: t})
	assert.That(tool != nil, "list_findings tool must not be nil")
	return tool
}

type listFactsRunner struct{ ts *ToolSet }

func (r listFactsRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	var a struct {
		Limit  int    `json:"limit"`
		Before int64  `json:"before"`
		Q      string `json:"q"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	limit := a.Limit
	if limit <= 0 {
		limit = factsPageSize
	}
	if limit > 100 {
		limit = 100
	}
	f, hasMore, total, err := r.ts.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
	if err != nil {
		return actool.Result{}, err
	}
	out := make([]map[string]any, 0, len(f))
	for _, n := range f {
		out = append(out, compactFact(n))
	}
	res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
	if hasMore && len(f) > 0 {
		res["next_before"] = f[len(f)-1].ID
	}
	assert.That(len(out) == len(f), "facts output count must match query")
	return jsonResult(res)
}

func (t *ToolSet) listFacts() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("list_facts",
		"Page through the EXPLORATION FACTS/CONCLUSIONS of this task and directly linked tasks, newest first (compact: id+summary+state; over-long summaries are truncated, use node_detail(id) for the full text). All parameters are optional: limit (default 20, max 100), before (cursor: pass the next_before returned by the previous page to get the next older page; omitted/0 = newest page), q (filter by summary keyword). Returns {facts, total, has_more, next_before}: total is the count after filtering; when has_more=true keep paging with next_before. Linked-task entries carry source_task_id/inherited=true and are read-only. For findings see list_findings.",
		obj(map[string]any{
			"limit":  intp("Number of entries to return, default 20, max 100"),
			"before": intp("Pagination cursor: return only older facts whose id is less than this value; omitted or 0 = newest page"),
			"q":      str("Filter by keyword in the fact summary (case-insensitive); omitted = no filter"),
		}), listFactsRunner{ts: t})
	assert.That(tool != nil, "list_facts tool must not be nil")
	return tool
}

type nodeDetailRunner struct{ ts *ToolSet }

func (r nodeDetailRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	var a struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	id := pid(a.ID)
	if id <= 0 {
		return actool.Errorf("id is required"), nil
	}
	n, err := r.ts.ts.GetNodeWithSources(id)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if n == nil {
		return actool.Errorf(fmt.Sprintf("exploration node %d not found. If you meant to look up an asset, use list_assets / asset_neighbors (assets and exploration nodes live in different id spaces; an asset id cannot be passed to node_detail).", id)), nil
	}
	if err := r.ts.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(n.ID > 0, "loaded node ID must be positive")
	return jsonResult(n)
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("node_detail",
		"Get by id the full content of an EXPLORATION GRAPH NODE of this task or a directly linked task. Inherited nodes carry source_task_id/inherited=true and are read-only. Only for exploration node ids returned by list_facts/list_findings/graph_overview; for assets use list_assets/asset_neighbors.",
		obj(map[string]any{"id": idp("Exploration graph node id (not an asset id)")}, "id"),
		nodeDetailRunner{ts: t})
	assert.That(tool != nil, "node_detail tool must not be nil")
	return tool
}

type intentItem struct {
	Summary   string            `json:"summary"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
}

func (t *ToolSet) validateIntentParents(parents []int64) error {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return fmt.Errorf("parent_id %d not found in this task or any directly linked task: parent_ids must be ids of existing fact/finding nodes; for a brand-new top-level direction leave parent_ids empty", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return fmt.Errorf("parent_id %d is a %q node and cannot be an intent anchor: an intent can only be anchored on a confirmed fact/finding, not on an intent/goal/hint; for a brand-new top-level direction leave parent_ids empty", pidv, n.Kind)
		}
	}
	assert.That(t.ts != nil, "store must remain non-nil after parent check")
	return nil
}

func uniquePositiveIDs(raw []json.RawMessage) []int64 {
	anchors := pidList(raw)
	seen := make(map[int64]bool, len(anchors))
	out := make([]int64, 0, len(anchors))
	for _, id := range anchors {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	assert.That(len(out) <= len(anchors), "deduped IDs cannot exceed input")
	return out
}

func (t *ToolSet) checkIntentAssets(summary string, anchors []int64) error {
	assert.That(t != nil, "tool set must not be nil")
	if t.as == nil || len(anchors) == 0 {
		return nil
	}
	if t.taskID > 0 {
		visible, err := t.as.GetByIDsInScope(t.taskID, anchors)
		if err != nil {
			return fmt.Errorf("asset visibility check failed: %w", err)
		}
		if len(visible) != len(anchors) {
			return fmt.Errorf("the target asset does not belong to this task or a directly related task; to use global assets, ask the user to enable \"Share global assets\"")
		}
	}
	hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
	if err != nil {
		return fmt.Errorf("asset intercept check failed: %w", err)
	}
	if len(hits) == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "the assets bound to intent \"%s\" did not pass the test-scope check; stop testing the related assets:", summary)
	for _, h := range hits {
		fmt.Fprintf(&b, "\n - %s", h.Describe())
	}
	assert.That(b.Len() > 0, "intercept error text must not be empty")
	return fmt.Errorf("%s", b.String())
}

func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty")
	}
	parents := pidList(it.ParentIDs)
	if err := t.validateIntentParents(parents); err != nil {
		return 0, err
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := uniquePositiveIDs(it.AssetIDs)
	if err := t.checkIntentAssets(it.Summary, anchors); err != nil {
		return 0, err
	}
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	t.linkIntentParents(id, parents)
	assert.That(id > 0, "created intent ID must be positive")
	return id, nil
}

func (t *ToolSet) linkIntentParents(id int64, parents []int64) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	assert.That(id > 0, "intent ID must be positive")
	for _, parent := range parents {
		if err := t.ts.Link(parent, db.RelDerivedFrom, id); err != nil {
			log.Printf("[tools] link parent=%d intent=%d: %v", parent, id, err)
		}
	}
	if len(parents) == 0 {
		origin, err := t.ts.OriginFactID()
		if err == nil && origin > 0 {
			if linkErr := t.ts.Link(origin, db.RelDerivedFrom, id); linkErr != nil {
				log.Printf("[tools] link origin=%d intent=%d: %v", origin, id, linkErr)
			}
		}
	}
	assert.That(id > 0, "linked intent ID must stay positive")
}

type addIntentRunner struct{ ts *ToolSet }

func (r addIntentRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	var a struct {
		Intents []intentItem `json:"intents"`
		intentItem
	}
	if err := r.ts.verifyToolInput("#AddIntentInput", in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	batch := len(a.Intents) > 0
	items := a.Intents
	if !batch {
		items = []intentItem{a.intentItem}
	}
	ids := make([]int64, len(items))
	errs := map[string]string{}
	createdAny := false
	for i, it := range items {
		id, err := r.ts.addOneIntent(it)
		if err != nil {
			errs[strconv.Itoa(i)] = err.Error()
			continue
		}
		ids[i] = id
		createdAny = true
	}
	if createdAny && r.ts.resumeTask != nil {
		r.ts.resumeTask.ResumeTask()
	}
	assert.That(len(ids) == len(items), "intent result IDs must match input")
	return formatBatchWriteResult(batch, ids, errs, "intent created: %d")
}

func formatBatchWriteResult(batch bool, ids []int64, errs map[string]string, singleFmt string) (actool.Result, error) {
	assert.That(singleFmt != "", "single format string required")
	if !batch {
		if e, bad := errs["0"]; bad {
			return actool.Errorf(e), nil
		}
		assert.That(len(ids) > 0, "single write result requires one ID")
		return actool.Text(fmt.Sprintf(singleFmt, ids[0])), nil
	}
	out := map[string]any{"ids": ids}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	return jsonResult(out)
}

func (t *ToolSet) addIntent() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.writeExpTool("add_intent", "Create EXPLORATION DIRECTIONS, write them to the frontier and link them into the exploration chain. An intent is an open-ended exploration direction, not a fixed type - use summary to describe freely in one sentence what to explore/verify/exploit.\n"+
		"★Prefer batching: put the several new directions selected in one round into the intents array and submit them in one call (fewer round trips than calling one by one). Returns an ids array of the same length and order as intents (failed items have id=0; see errors for details). For a single intent omit intents and give the top-level summary directly.",
		obj(map[string]any{
			"intents":    map[string]any{"type": "array", "description": "[Prefer this] Array of exploration directions to add, processed in order. Each element has the same fields as the top-level fields below (summary/asset_ids/parent_ids/priority). The returned ids has the same length and order as this array.", "items": map[string]any{"type": "object"}},
			"summary":    str("[Single] Describe this exploration direction in one sentence: what to do + why. Stating the direction clearly is enough; it does not depend on asset ids."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "The TARGET ASSET ids this direction will test/attack (**pass them whenever possible**; 0/1/many; these are asset ids returned by list_assets, not exploration node ids): which assets (sites/endpoints/parameters/hosts, etc.) this exploration direction targets. Whenever the direction revolves around specific assets, be sure to pass them - this is the structured marker of \"which targets this exploration hits\", used for coverage deduplication and for linking the intent into the asset chain. Leave it empty only for purely global recon with genuinely no specific target asset."},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Upstream anchor ids (optional; 0/1/many): which CONFIRMED facts/findings this direction was derived from. **Only ids of existing fact/finding nodes are allowed, never intents/goals/hints** - an intent must be anchored on confirmed knowledge, driven by discoveries rather than planned out of thin air. When several facts jointly produce one new intent pass all of them; for a brand-new top-level recon direction leave it empty (it is attached automatically to the task's starting origin fact)."},
			"priority":   intp("Priority 0-10, default 5"),
		}), addIntentRunner{ts: t})
	assert.That(tool != nil, "add_intent tool must not be nil")
	return tool
}

type listGoalsRunner struct{ ts *ToolSet }

func (r listGoalsRunner) Run(_ context.Context, _ json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	g, err := r.ts.ts.ListByKind(db.KindGoal, 100)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(r.ts != nil, "tool set must stay non-nil")
	return jsonResult(g)
}

func (t *ToolSet) listGoals() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("list_goals",
		"List this task's goal nodes and their state (open/met), for judging whether they are met.",
		obj(map[string]any{}), listGoalsRunner{ts: t})
	assert.That(tool != nil, "list_goals tool must not be nil")
	return tool
}

type proveGoalRunner struct{ ts *ToolSet }

func (r proveGoalRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	var a struct {
		GoalID     json.RawMessage `json:"goal_id"`
		EvidenceID json.RawMessage `json:"evidence_id"`
		Reason     string          `json:"reason"`
	}
	if err := r.ts.verifyToolInput("#ProveGoalInput", in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	goal, ev := pid(a.GoalID), pid(a.EvidenceID)
	if goal == 0 || ev == 0 {
		return actool.Errorf("goal_id and evidence_id are required"), nil
	}
	goalNode, err := r.ts.ts.GetNode(goal)
	if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
		return toolErr("goal_id must be a goal node of this task (linked-task goals are read-only)")
	}
	evidenceNode, err := r.ts.ts.GetNodeWithSources(ev)
	if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
		return toolErr("evidence_id must be a fact/finding node of this task or a directly linked task")
	}
	if err := r.ts.ts.Link(ev, db.RelProves, goal); err != nil {
		log.Printf("[tools] link proves ev=%d goal=%d: %v", ev, goal, err)
	}
	if err := r.ts.ts.SetNodeState(goal, "met"); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(goal > 0 && ev > 0, "proven goal and evidence IDs must be positive")
	if r.ts.checkAllGoalsMet(goal) {
		return actool.Text(fmt.Sprintf("goal %d marked met; all goals of this task are now met and the task is automatically judged complete", goal)), nil
	}
	return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
}

func (t *ToolSet) checkAllGoalsMet(lastGoal int64) bool {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	goals, err := t.ts.ListByKind(db.KindGoal, 1000)
	if err != nil || len(goals) == 0 {
		return false
	}
	for _, g := range goals {
		if g.State != "met" {
			return false
		}
	}
	t.GoalMet = true
	t.Reason = fmt.Sprintf("all %d goals are met (last triggered by goal %d)", len(goals), lastGoal)
	assert.That(t.GoalMet, "goal met flag must be set")
	return true
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.writeExpTool("prove_goal",
		"Call this when you judge that a finding/fact proves a goal is met: links the evidence node to the goal node and marks the goal met.",
		obj(map[string]any{
			"goal_id":     idp("Goal node id"),
			"evidence_id": idp("Id of the finding/fact node that proves it"),
			"reason":      str("Why this evidence satisfies the goal"),
		}, "goal_id", "evidence_id"), proveGoalRunner{ts: t})
	assert.That(tool != nil, "prove_goal tool must not be nil")
	return tool
}

type goalMetRunner struct{ ts *ToolSet }

func (r goalMetRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	var a struct {
		Reason string `json:"reason"`
	}
	if err := r.ts.verifyToolInput("#GoalMetInput", in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	r.ts.GoalMet = true
	r.ts.Reason = a.Reason
	assert.That(r.ts.GoalMet, "goal met flag must be set")
	return actool.Text("acknowledged: goal marked met"), nil
}

func (t *ToolSet) goalMet() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := writeTool("goal_met",
		"[END THE WHOLE TASK IMMEDIATELY] - call this only when you have confirmed that ALL of the task's goals are truly met and the task as a whole is finished (note: the task as a WHOLE is complete; merely meeting one of the goals / one finding does NOT count - in that case just mark that goal with prove_goal). ⚠️It is not for \"ending this planning round\": if this round has no new intent to dispatch, or you are waiting for worker output, just END THE ROUND DIRECTLY AND DO NOT CALL THIS TOOL (0 intents is perfectly normal). For normal judgement prefer proving goals one by one with prove_goal; goal_met is only a way to bypass the one-by-one proof and wrap up directly from a global view.",
		obj(map[string]any{"reason": str("Why the goals are met (must be evidence that the goals are truly met, not a round-ending reason such as \"no new direction this round\")")}, "reason"),
		goalMetRunner{ts: t})
	assert.That(tool != nil, "goal_met tool must not be nil")
	return tool
}

type reportFindingArgs struct {
	VulnClass      string            `json:"vulnclass"`
	Name           string            `json:"name"`
	Severity       string            `json:"severity"`
	Summary        string            `json:"summary"`
	Evidence       string            `json:"evidence"`
	Force          bool              `json:"force"`
	IntentID       json.RawMessage   `json:"intent_id"`
	AssetIDs       []json.RawMessage `json:"asset_ids"`
	TrafficRefs    []db.TrafficRef   `json:"traffic_refs"`
	EvidenceHintID json.RawMessage   `json:"evidence_hint_id"`
}

type addFindingRunner struct{ ts *ToolSet }

func (r addFindingRunner) Run(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	var a reportFindingArgs
	bindingOn := findingTrafficBindingEnabled(ctx)
	rawIn := in
	if !bindingOn {
		rawIn = stripFindingTrafficFields(in)
	}
	if err := r.ts.verifyToolInput("#ReportFindingInput", rawIn, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	if r.ts.ts == nil {
		return actool.Errorf("report_finding requires a task context; in a platform conversation hand the finding over to the corresponding task via add_task_hint, carrying any existing traffic_refs in the hint, and let the task agent record it. For a finding that is already recorded, bind_finding_traffic can add the bindings afterwards."), nil
	}
	if !bindingOn {
		a.TrafficRefs, a.EvidenceHintID = nil, nil
	}
	if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
		return actool.Errorf("evidence_hint_id must be a valid hint node ID; omit it when there is no handover hint"), nil
	}
	refs, err := r.ts.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return r.ts.persistFinding(ctx, a, refs, bindingOn)
}

func (t *ToolSet) persistFinding(ctx context.Context, a reportFindingArgs, refs []db.TrafficRef, bindingOn bool) (actool.Result, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	input := db.RecordFindingInput{
		TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID),
		VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity,
		Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs),
	}
	if !a.Force {
		if dupRes, found := t.findDuplicateFinding(input); found {
			return dupRes, nil
		}
	}
	recorded, err := t.recordFindingWithStorage(ctx, input, refs)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	t.notifyAfterFinding(input.IntentID, a.Summary)
	t.writes.Findings++
	assert.That(recorded != nil, "recorded finding must not be nil")
	return buildFindingToolResult(recorded, bindingOn)
}

func (t *ToolSet) findDuplicateFinding(input db.RecordFindingInput) (actool.Result, bool) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	fp := FindingFingerprint(input)
	if fp == "" {
		return actool.Result{}, false
	}
	existing, err := t.ts.ListFindingCandidates(200)
	if err != nil {
		return actool.Result{}, false
	}
	for _, cand := range existing {
		candFP := FindingFingerprint(db.RecordFindingInput{
			VulnClass: cand.VulnClass, Name: cand.Name,
			Summary: cand.Summary, Evidence: cand.Evidence, AssetIDs: cand.AssetIDs,
		})
		if candFP != fp {
			continue
		}
		dupPayload, mErr := json.Marshal(map[string]any{
			"duplicate":       true,
			"finding_id":      cand.FindingID,
			"finding_node_id": cand.NodeID,
			"fingerprint":     fp,
			"note":            "An identical finding (same class, target, and endpoint/parameter) is already recorded in this task. Bind any additional traffic to the existing finding_id instead of creating a duplicate, or pass force=true if this is a genuinely distinct vulnerability.",
		})
		if mErr != nil {
			dupPayload = []byte("{}")
		}
		return actool.Text(fmt.Sprintf("duplicate finding skipped: existing node %d\n%s", cand.NodeID, dupPayload)), true
	}
	return actool.Result{}, false
}

func (t *ToolSet) recordFindingWithStorage(ctx context.Context, input db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if t.findingRecorder != nil {
		return t.findingRecorder.Record(ctx, input, refs)
	}
	if len(refs) > 0 {
		return nil, fmt.Errorf("traffic evidence storage is unavailable; finding not recorded")
	}
	return t.ts.RecordFinding(ctx, input)
}

func (t *ToolSet) notifyAfterFinding(intentID int64, summary string) {
	assert.That(t != nil, "tool set must not be nil")
	if t.notifyFinding != nil {
		iid := intentID
		if iid <= 0 {
			iid = t.ownerNode
		}
		t.notifyFinding.NotifyFinding(iid, summary)
		return
	}
	if t.notify != nil {
		t.notify.Notify()
	}
}

func buildFindingToolResult(recorded *db.RecordedFinding, bindingOn bool) (actool.Result, error) {
	assert.That(recorded != nil, "recorded finding must not be nil")
	for i := range recorded.Traffic.Bindings {
		recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
		recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
	}
	result := struct {
		*db.RecordedFinding
		EvidenceStatus string `json:"evidence_status"`
		EvidenceNote   string `json:"evidence_note,omitempty"`
	}{RecordedFinding: recorded, EvidenceStatus: "bound"}
	if len(recorded.Traffic.Bindings) == 0 {
		result.EvidenceStatus = "not_bound"
		result.EvidenceNote = "Finding saved with no traffic bound. For TCP / no-capture cases just continue as normal; if you already have verified HTTP traffic, bind it afterwards with bind_finding_traffic (if available) or on the finding page, then complete the evidence handover. Do not create the finding again."
		if !bindingOn {
			result.EvidenceNote = "Finding saved. Automatic traffic binding by agents is turned off; traffic can be linked manually on the finding page."
		}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(len(raw) > 0, "marshaled finding result must not be empty")
	return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
}

func (t *ToolSet) addFinding() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := writeTool("report_finding",
		"Record a confirmed finding; use evidence to provide verifiable evidence such as command output and logs. In a task context pass the current intent_id. The returned finding_id is the standalone finding record ID and finding_node_id is the exploration node ID (the first line keeps that node number).",
		obj(map[string]any{
			"vulnclass": str("Vulnerability class"), "name": str("Finding name"), "severity": str("critical|high|medium|low"), "summary": str("Finding summary"),
			"intent_id": idp("Intent id in the current task"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Affected asset ids"},
			"evidence":         str("Evidence/PoC text"),
			"force":            map[string]any{"type": "boolean", "description": "Optional: set true to record a finding even when it shares the same deterministic fingerprint (class + target + endpoint/param) as an existing finding in this task"},
			"evidence_hint_id": idp("Optional: ID of the hint node in this task that corresponds to this finding; its structured traffic_refs are carried over automatically; it must not reference an inherited hint or another finding's hint"),
			"traffic_refs": map[string]any{"type": "array", "description": "Optional; for HTTP/HTTPS findings first search and verify one by one that the requests/responses really support the finding's conclusion, then fill in the real IDs in reproduction order. For non-HTTP findings such as TCP, or when nothing was captured or no exact record can be found, omit it or pass [] - this does not block reporting; explain the reason in evidence and provide other verifiable evidence. Do not guess IDs, infer an association from domain/time, or repeat a probe merely to capture a missing request. Roles: baseline = normal control / proof = proof of the vulnerability / verification = additional verification / supporting = supporting evidence.",
				"items": obj(map[string]any{"traffic_id": str("Real traffic ID returned by traffic_search"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("How this traffic supports the finding's conclusion")}, "traffic_id")},
		}, "vulnclass", "severity", "summary"), addFindingRunner{ts: t})
	assert.That(tool != nil, "report_finding tool must not be nil")
	return tool
}

type factItem struct {
	Intelligence []db.IntelligenceInput `json:"intelligence"`
	Summary      string                 `json:"summary"`
	Detail       string                 `json:"detail"`
	Evidence     string                 `json:"evidence"`
	Confidence   string                 `json:"confidence"`
	IntentID     json.RawMessage        `json:"intent_id"`
	AssetIDs     []json.RawMessage      `json:"asset_ids"`
}

func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id must be an intent of this task (linked-task intents are read-only)")
		}
	}
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		if linkErr := t.ts.Link(intent, db.RelYields, id); linkErr != nil {
			log.Printf("[tools] link fact intent=%d fact=%d: %v", intent, id, linkErr)
		}
	}
	t.writes.Facts++
	assert.That(id > 0, "recorded fact ID must be positive")
	return id, nil
}

type recordFactRunner struct{ ts *ToolSet }

func (r recordFactRunner) Run(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	var a struct {
		Facts []factItem `json:"facts"`
		factItem
	}
	if err := r.ts.verifyToolInput("#RecordFactInput", in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	batch := len(a.Facts) > 0
	items := a.Facts
	if !batch {
		items = []factItem{a.factItem}
	}
	defaultIntent := pid(a.IntentID)
	ids := make([]int64, len(items))
	errs := map[string]string{}
	intelOn := intelligenceEnabled(ctx)
	for i, it := range items {
		id, err := r.ts.recordOneFact(it, defaultIntent)
		if err != nil {
			errs[strconv.Itoa(i)] = err.Error()
			continue
		}
		ids[i] = id
		if intelOn {
			if intelErr := r.ts.attachFactIntelligence(ctx, id, it); intelErr != "" {
				errs[strconv.Itoa(i)] = intelErr
			}
		}
	}
	assert.That(len(ids) == len(items), "fact result IDs must match input")
	return formatBatchWriteResult(batch, ids, errs, "fact recorded: %d")
}

func (t *ToolSet) attachFactIntelligence(ctx context.Context, factID int64, it factItem) string {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(factID > 0, "fact ID must be positive")
	if len(it.Intelligence) > 20 {
		return "fact saved; at most 20 intelligence items per call"
	}
	for _, intel := range it.Intelligence {
		if len(intel.AssetIDs) == 0 {
			intel.AssetIDs = pidList(it.AssetIDs)
		}
		if _, err := t.saveIntelligence(ctx, factID, intel); err != nil {
			return fmt.Sprintf("fact #%d saved, intelligence not saved: %s", factID, err)
		}
	}
	return ""
}

func (t *ToolSet) recordFact() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.writeExpTool("record_fact", "Write an exploration FACT/CONCLUSION into the exploration graph, linked to the intent that produced it (intent_id). Used to record exploration results - including POSITIVE conclusions such as fingerprints/enumeration, and NEGATIVE conclusions such as 'port closed' / 'parameter not injectable' / 'no login entry found'.\n"+
		"⚠️The several observations of one exploration must be CONSOLIDATED INTO ONE FACT, not split into several; whatever can be merged into one fact should be expressed as one fact: summary = a one-sentence summary of this conclusion, detail = the related details (may contain several specific items). Example: fingerprint intent → one fact {summary:'Identified the tech stack and response characteristics of site X', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}, rather than one fact each for the status code, the fingerprint and the title. One intent normally yields just one fact; splitting too finely makes the graph grow without bound.\n"+
		"★The facts array is for writing several DISTINCT conclusions in one call (each item may omit intent_id and defaults to the top-level intent_id). Returns an ids array of the same length and order as facts.\n"+
		"⚠️Only write conclusions you ACTUALLY SAW in tool output; do not fill gaps with imagination. evidence and confidence exist to keep inaccurate conclusions from polluting the graph:\n"+
		"  · evidence = ONE LINE of key evidence backing this conclusion (the command + the one or two output lines that prove it best); **keep it concise** - the details are already in detail, do not paste large chunks of output here again.\n"+
		"  · confidence = observed (seen directly in the output) | inferred (deduced from symptoms).\n"+
		"  · **Negative conclusions** (not injectable / port closed / no entry found, etc.) must be written only as \"observation + tentative reading\" - state what you actually saw; whether to abandon the direction is for the Planner to decide from the global picture; always give evidence; if the techniques were not exhausted or the evidence is weak (including probing only once, or it merely looks that way) mark it inferred, and mark it observed only when the techniques really were exhausted and you saw it directly.",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "[Use when there are several distinct conclusions] Array of facts; each element has the same fields as the top-level fields below (summary/detail/evidence/confidence/intent_id/asset_ids); an omitted intent_id falls back to the top-level intent_id. The returned ids has the same length and order as this array.", "items": map[string]any{"type": "object"}},
			"summary":    str("A ONE-SENTENCE SUMMARY of this exploration's conclusion (a summary of detail)"),
			"intent_id":  idp("Id of the intent that produced this fact (the intent you were assigned; in a batch it is the default for every item)"),
			"detail":     str("Details of this fact: put all the observations from this exploration in here"),
			"evidence":   str("ONE LINE of key evidence: the command + the one or two output lines that best prove the conclusion. Keep it concise and do not paste large chunks of output (details go in detail)."),
			"confidence": str("observed (seen directly in the output) | inferred (deduced from symptoms). Negative conclusions must be labelled truthfully."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Related asset ids (optional; 0/1/many): which assets this fact involves"},
		}), recordFactRunner{ts: t})
	assert.That(tool != nil, "record_fact tool must not be nil")
	return tool
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

func (t *ToolSet) addOneHint(ctx context.Context, it hintItem) (int64, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled(ctx) {
		return 0, fmt.Errorf("automatic traffic binding by agents is turned off, so the hint carrying traffic_refs was not saved; enable it in system settings, or hand over text only")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	anchors := pidList(it.AssetIDs)
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	id, err := t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
	if err != nil {
		return 0, err
	}
	assert.That(id > 0, "created hint ID must be positive")
	return id, nil
}

type addHintRunner struct{ ts *ToolSet }

func (r addHintRunner) Run(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	var a struct {
		Hints []hintItem `json:"hints"`
		hintItem
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	batch := len(a.Hints) > 0
	items := a.Hints
	if !batch {
		items = []hintItem{a.hintItem}
	}
	ids := make([]int64, len(items))
	errs := map[string]string{}
	var addedTexts []string
	for i, it := range items {
		id, err := r.ts.addOneHint(ctx, it)
		if err != nil {
			errs[strconv.Itoa(i)] = err.Error()
			continue
		}
		ids[i] = id
		addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
	}
	if len(addedTexts) > 0 {
		switch {
		case r.ts.notifyHint != nil:
			r.ts.notifyHint.NotifyHints(addedTexts)
		case r.ts.notify != nil:
			r.ts.notify.Notify()
		}
	}
	assert.That(len(ids) == len(items), "hint result IDs must match input")
	return formatBatchWriteResult(batch, ids, errs, "hint added: %d")
}

func (t *ToolSet) addHint() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.writeExpTool("add_hint", "Attach strategic hints from the human/main agent to the exploration graph; the Planner reads them the next time it generates intents.\n"+
		"★Prefer batching: put several hints into the hints array and submit them in one call (fewer round trips than calling one by one). Returns an ids array of the same length and order as hints (failed items have id=0; see errors for details). For a single hint omit hints and give the top-level text directly.",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "[Prefer this] Array of hints to add, processed in order. Each element has the same fields as the top-level fields below (text/asset_ids/traffic_refs). The returned ids has the same length and order as this array.", "items": obj(map[string]any{"text": str("Hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[Single] Hint content, e.g. 'focus on digging into post-authentication endpoints'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Asset ids to anchor to (optional; 0/1/many)"},
		}), addHintRunner{ts: t})
	assert.That(tool != nil, "add_hint tool must not be nil")
	return tool
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	of, ofErr := t.ts.OriginFactID()
	if ofErr == nil && of > 0 && id > 0 {
		if linkErr := t.ts.Link(of, db.RelSpawns, id); linkErr != nil {
			log.Printf("[tools] link origin=%d goal=%d: %v", of, id, linkErr)
		}
	}
	assert.That(id > 0, "created goal ID must be positive")
	return id, nil
}

type setGoalsRunner struct{ ts *ToolSet }

func (r setGoalsRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	if r.ts.ts == nil {
		return actool.Errorf("set_goals not enabled: ExplorationStore is not initialized"), nil
	}
	var a struct {
		Goals []goalItem `json:"goals"`
		goalItem
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	batch := len(a.Goals) > 0
	items := a.Goals
	if !batch {
		items = []goalItem{a.goalItem}
	}
	ids := make([]int64, len(items))
	errs := map[string]string{}
	var addedTexts []string
	for i, it := range items {
		id, err := r.ts.addOneGoal(it)
		if err != nil {
			errs[strconv.Itoa(i)] = err.Error()
			continue
		}
		ids[i] = id
		addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
	}
	r.ts.notifyAfterGoals(addedTexts)
	assert.That(len(ids) == len(items), "goal result IDs must match input")
	return formatBatchWriteResult(batch, ids, errs, "goal added: %d")
}

func (t *ToolSet) notifyAfterGoals(addedTexts []string) {
	assert.That(t != nil, "tool set must not be nil")
	if len(addedTexts) == 0 {
		return
	}
	switch {
	case t.notifyGoal != nil:
		t.notifyGoal.NotifyGoals(addedTexts)
	case t.notify != nil:
		t.notify.Notify()
	}
	if t.resumeTask != nil {
		t.resumeTask.ResumeTask()
	}
}

func (t *ToolSet) setGoals() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := writeTool("set_goals",
		"Add exploration goals to THIS task. A goal = a final deliverable/verifiable outcome, not an attack step or a recon action.\n"+
			"★Prefer batching: put several goals into the goals array and submit them in one call; the returned ids has the same length and order (failed items have id=0; see errors for details). For a single goal omit goals and give the top-level text directly.\n"+
			"vulnclass is optional: the corresponding vulnerability class (e.g. SQLi/IDOR); leave it empty for business-logic goals. Whether a goal is met is judged by the system, which marks it met; this tool only adds goals.",
		obj(map[string]any{
			"goals":     map[string]any{"type": "array", "description": "[Prefer this] Array of goals to add, processed in order. Each element: text (required; one independently verifiable final goal) + vulnclass (optional). The returned ids has the same length and order as this array.", "items": map[string]any{"type": "object"}},
			"text":      str("[Single] One independently verifiable final goal"),
			"vulnclass": str("[Single] The corresponding vulnerability class (if clear), e.g. SQLi/IDOR; may be left empty for business-logic goals"),
		}), setGoalsRunner{ts: t})
	assert.That(tool != nil, "set_goals tool must not be nil")
	return tool
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"`
}

func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny"
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type must be allow or deny")
	}
	assert.That(kind == "allow" || kind == "deny", "constraint kind must be allow or deny")
	return t.ts.AddConstraint(kind, text, t.worker)
}

type setConstraintsRunner struct{ ts *ToolSet }

func (r setConstraintsRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	if r.ts.ts == nil {
		return actool.Errorf("set_constraints not enabled: ExplorationStore is not initialized"), nil
	}
	var a struct {
		Constraints []constraintItem `json:"constraints"`
		constraintItem
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	batch := len(a.Constraints) > 0
	items := a.Constraints
	if !batch {
		items = []constraintItem{a.constraintItem}
	}
	ids := make([]int64, len(items))
	errs := map[string]string{}
	for i, it := range items {
		id, err := r.ts.addOneConstraint(it)
		if err != nil {
			errs[strconv.Itoa(i)] = err.Error()
			continue
		}
		ids[i] = id
	}
	assert.That(len(ids) == len(items), "constraint result IDs must match input")
	return formatBatchWriteResult(batch, ids, errs, "constraint added: %d")
}

func (t *ToolSet) setConstraints() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := writeTool("set_constraints",
		"Add operating constraints to THIS task to frame the exploration boundary: type=allow (operations that are permitted) or deny (operations that are forbidden).\n"+
			"A constraint = a rule about \"which operations may / may not be performed\" (e.g. \"test only the current port, do not scan other ports\", \"no write operations against the production database\", \"passive recon only\"); it is neither a goal nor an attack step.\n"+
			"★Prefer batching: put several into the constraints array and submit them in one call; the returned ids has the same length and order (failed items have id=0; see errors for details). For a single constraint omit constraints and give the top-level text/type directly.\n"+
			"Record only constraints that are EXPLICITLY STATED in the task goal/description; do not invent any; when unsure of the type use deny (more conservative).",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "[Prefer this] Array of constraints to add, processed in order. Each element: text (required; one constraint) + type (allow|deny). The returned ids has the same length and order as this array.", "items": map[string]any{"type": "object"}},
			"text":        str("[Single] The content of one operating constraint"),
			"type":        str("[Single] allow (permit) or deny (forbid); defaults to deny"),
		}), setConstraintsRunner{ts: t})
	assert.That(tool != nil, "set_constraints tool must not be nil")
	return tool
}
