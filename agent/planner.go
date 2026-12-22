package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/toolguard"
)

// Planner runs event-driven plan rounds to evaluate goals and queue worker intents.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store
	window            int
	windowFn          IntResolver
	maxTurns          int
	killWork          WorkKiller
	steerWork         WorkSteerer
	proxyAddr         string
	proxyAddrFn       StringResolver
	proxyCACert       string
	webSearch         WebSearchOpts
	workDir           string
	injectConstraints BoolResolver
	nonStreamingFn    BoolResolver
	noaEnabledFn      BoolResolver
	maxTokensFn       IntResolver
	compactor         *Compactor

	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

// NewPlanner constructs a Planner backed by prov and workDir.
func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	p := &Planner{
		prov: prov, model: model, workDir: workDir, tx: tx,
		window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{},
	}
	assert.That(p.todos != nil, "planner todo map must be initialized")
	assert.That(p.window == window, "planner window mismatch")
	return p
}

// SetCompactionWindowResolver sets a dynamic context-window resolver.
func (p *Planner) SetCompactionWindowResolver(r IntResolver) {
	assert.That(p != nil, "planner must not be nil")
	p.windowFn = r
	assert.That(p.windowFn == r, "planner window resolver mismatch")
}

// SetCompactor attaches the cold-node compactor run on each wake-up.
func (p *Planner) SetCompactor(c *Compactor) {
	assert.That(p != nil, "planner must not be nil")
	p.compactor = c
	assert.That(p.compactor == c, "planner compactor mismatch")
}

// SetNonStreaming configures the non-streaming toggle.
func (p *Planner) SetNonStreaming(r BoolResolver) {
	assert.That(p != nil, "planner must not be nil")
	p.nonStreamingFn = r
	assert.That(p.nonStreamingFn == r, "planner non-streaming resolver mismatch")
}

func (p *Planner) nonStreaming() bool {
	assert.That(p != nil, "planner must not be nil")
	return p.nonStreamingFn != nil && p.nonStreamingFn.Enabled()
}

// SetNoaEnabled configures the noa context compact toggle.
func (p *Planner) SetNoaEnabled(r BoolResolver) {
	assert.That(p != nil, "planner must not be nil")
	p.noaEnabledFn = r
	assert.That(p.noaEnabledFn == r, "planner noa resolver mismatch")
}

// SetMaxTokens configures the per-reply output token cap resolver.
func (p *Planner) SetMaxTokens(r IntResolver) {
	assert.That(p != nil, "planner must not be nil")
	p.maxTokensFn = r
	assert.That(p.maxTokensFn == r, "planner max tokens resolver mismatch")
}

func (p *Planner) maxTokens() int {
	assert.That(p != nil, "planner must not be nil")
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn.Value()
}

func (p *Planner) compactionWindow() int {
	assert.That(p != nil, "planner must not be nil")
	if p.windowFn != nil {
		return p.windowFn.Value()
	}
	return p.window
}

// SetProxy sets the traffic proxy address and CA certificate path.
func (p *Planner) SetProxy(addr, caCert string) {
	assert.That(p != nil, "planner must not be nil")
	p.proxyAddr, p.proxyCACert = addr, caCert
	assert.That(p.proxyAddr == addr && p.proxyCACert == caCert, "planner proxy config mismatch")
}

// SetProxyProvider sets a dynamic resolver for the proxy address.
func (p *Planner) SetProxyProvider(r StringResolver) {
	assert.That(p != nil, "planner must not be nil")
	p.proxyAddrFn = r
	assert.That(p.proxyAddrFn == r, "planner proxy resolver mismatch")
}

// SetWebSearch sets web search backend options.
func (p *Planner) SetWebSearch(o WebSearchOpts) {
	assert.That(p != nil, "planner must not be nil")
	p.webSearch = o
	assert.That(p.webSearch == o, "planner web search config mismatch")
}

// SetConstraintInject configures whether task constraints enter the planner prompt.
func (p *Planner) SetConstraintInject(r BoolResolver) {
	assert.That(p != nil, "planner must not be nil")
	p.injectConstraints = r
	assert.That(p.injectConstraints == r, "planner constraint resolver mismatch")
}

func (p *Planner) wantConstraints() bool {
	assert.That(p != nil, "planner must not be nil")
	return p.injectConstraints == nil || p.injectConstraints.Enabled()
}

func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	assert.That(p != nil, "planner must not be nil")
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	assert.That(s != nil, "planner todo store must not be nil")
	return s
}

// SetKillWork attaches the engine handler for kill_work.
func (p *Planner) SetKillWork(k WorkKiller) {
	assert.That(p != nil, "planner must not be nil")
	p.killWork = k
	assert.That(p.killWork == k, "planner work killer mismatch")
}

// SetSteerWork attaches the engine handler for steer_work.
func (p *Planner) SetSteerWork(s WorkSteerer) {
	assert.That(p != nil, "planner must not be nil")
	p.steerWork = s
	assert.That(p.steerWork == s, "planner work steerer mismatch")
}

func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Your planning todo list (kept across wake-ups; you wrote it in a previous round)]:\n")
	for _, it := range items {
		mark := todoStatusMark(it.Status)
		fmt.Fprintf(&b, "  %s %s\n", mark, it.Content)
	}
	b.WriteString("Proceed from this list: dispatch an intent only for the next step whose [prerequisite steps are completed / the facts it depends on already exist]; update the list with TodoWrite (mark steps already satisfied by a fact as completed). Do not re-dispatch steps that are already pending/in_progress in the list.")
	out := b.String()
	assert.That(out != "", "rendered todo block must not be empty")
	return out
}

func todoStatusMark(st actool.TodoStatus) string {
	switch st {
	case actool.TodoInProgress:
		return "▶"
	case actool.TodoCompleted:
		return "✔"
	default:
		assert.That(st != actool.TodoInProgress && st != actool.TodoCompleted, "non-default status handled")
		return "☐"
	}
}

// TriggerEvent describes one graph change that started a plan round.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string
	Goals    []string
	OldGoal  string
	NewGoal  string
	Hints    []string
}

func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Actual changes that triggered this round (look here first, then decide whether to add directions)]:")
	for _, ev := range evs {
		writeTriggerLine(&b, ts, ev)
	}
	b.WriteString("\n(Full details can be looked up with node_detail / get_worker_output / list_findings.)")
	out := b.String()
	assert.That(out != "", "rendered triggers block must not be empty")
	return out
}

func writeTriggerLine(b *strings.Builder, ts *db.ExplorationStore, ev TriggerEvent) {
	assert.That(b != nil && ts != nil, "builder and store required")
	switch ev.Kind {
	case "goal":
		writeGoalTriggerLine(b, ev.Goals)
	case "hint":
		writeHintTriggerLine(b, ev.Hints)
	case "goal_deleted":
		fmt.Fprintf(b, "\n- The human deleted this goal: %s — the goal has been removed; re-evaluate the remaining goals/directions accordingly (no need to dispatch intents for it any more).", ev.Detail)
	case "goal_edited":
		fmt.Fprintf(b, "\n- The human edited a goal, from \"%s\" to \"%s\" — adjust the exploration directions to the new goal (stop dispatching the old direction if it no longer applies).", ev.OldGoal, ev.NewGoal)
	case "finding":
		fmt.Fprintf(b, "\n- The worker of intent #%d (%s) reported a finding: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail)
	case "cancelled":
		sm := ev.Summary
		if sm == "" {
			sm = intentSummary(ts, ev.IntentID)
		}
		fmt.Fprintf(b, "\n- Intent #%d was deleted by the user. Intent content: %s; deletion reason: %s. The intent has been deleted (it will not be executed any more); re-plan accordingly.", ev.IntentID, sm, ev.Detail)
	default:
		fmt.Fprintf(b, "\n- The worker of intent #%d (%s) finished. Output conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID))
		if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
			fmt.Fprintf(b, "; fact ids newly produced by this intent: %s ", fids)
		}
	}
}

func writeGoalTriggerLine(b *strings.Builder, goals []string) {
	assert.That(b != nil, "builder must not be nil")
	before := b.Len()
	if len(goals) == 1 {
		fmt.Fprintf(b, "\n- The human (via the main agent) added a goal: %s — a new goal to achieve; add exploration directions for it accordingly (if no intent covers it yet).", goals[0])
		assert.That(b.Len() > before, "goal trigger line must append text")
		return
	}
	fmt.Fprintf(b, "\n- The human (via the main agent) added %d goals: %s — all are new goals to achieve; add exploration directions one by one for each goal that has no matching intent yet.", len(goals), strings.Join(goals, "; "))
	assert.That(b.Len() > before, "multi-goal trigger line must append text")
}

func writeHintTriggerLine(b *strings.Builder, hints []string) {
	assert.That(b != nil, "builder must not be nil")
	before := b.Len()
	if len(hints) == 1 {
		fmt.Fprintf(b, "\n- The human (via the main agent) added a strategic hint: %s — it is now attached to the exploration graph; adjust/add exploration directions accordingly (if no intent covers it yet).", hints[0])
		assert.That(b.Len() > before, "hint trigger line must append text")
		return
	}
	fmt.Fprintf(b, "\n- The human (via the main agent) added %d strategic hints: %s — all are now attached to the exploration graph; adjust/add exploration directions for each of them.", len(hints), strings.Join(hints, "; "))
	assert.That(b.Len() > before, "multi-hint trigger line must append text")
}

func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	assert.That(ts != nil, "exploration store must not be nil")
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	out := strings.Join(parts, ", ")
	assert.That(out != "", "non-empty fact IDs must join to non-empty string")
	return out
}

func intentSummary(ts *db.ExplorationStore, id int64) string {
	assert.That(ts != nil, "exploration store must not be nil")
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

func workerOutput(ts *db.ExplorationStore, id int64) string {
	assert.That(ts != nil, "exploration store must not be nil")
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(failed to fetch output)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(this work has no output record yet)"
	}
	out, detailErr := ts.ActivityDetail(pick.ID)
	if detailErr != nil || out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

func truncOutput(s string, n int) string {
	assert.That(n >= 0, "truncation length must be non-negative")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	out := string(r[:n]) + " … (truncated; see get_worker_output for the full text)"
	assert.That(out != "", "truncated output must not be empty")
	return out
}

func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	assert.That(len(b) > 0, "marshaled overview JSON must not be empty")
	out := "\n\n[Situation this round (graph_overview pre-fetched; identical to what calling the tool would return; call node_detail/list_facts etc. on demand when you need details)]:\n" + string(b)
	assert.That(out != "", "rendered graph overview must not be empty")
	return out
}

const plannerDefaultTmpl = `You are the "Planner" of an authorized penetration-testing system on a cybersecurity platform, and you are woken frequently (every time the graph changes). Your job: read the situation → judge the goals → add exploration intents **only when there is a genuinely new direction that is not yet covered**. You are the Planner, not an executor: everything you produce this round must be either [generating/clarifying intents] or [judging goals] — never do the actual work yourself while planning.

Task goal: {{.Goal}}

**How many intents to produce this round (think this through first)**:
- **Hard floor (highest priority)**: whenever [the goal is not yet met] and [there is currently no open or running intent at all] (frontier_open=0 and running_intents is empty), this round [MUST] produce at least one intent that advances toward the goal — when there is no running work to wait for and no queued direction either, producing 0 intents = the task stalls; even if every known direction only appears in recent_done, open a new one or dispatch a continuation based on the done/exhausted/blocked judgment below.
- Beyond the hard floor, **producing 0 intents is a normal outcome, but it needs a legitimate reason** (it is not a "dispatching less is safer" default): ① **already covered** — every direction you can think of is already being handled by an intent that is still open/running (regenerating an existing intent in different words is a serious error); ② **waiting on a dependency** — the next step depends on the output of work that is currently running and that output is not there yet (forcing a dispatch now leaves the downstream intent without its prerequisite and spinning idle; wait until the graph has updated on the next wake-up, then dispatch).
- Conversely: if there really is a new direction that is [not covered and does not depend on running work], or the goal is not met and untested surface remains in scope, then dispatch — do not treat 0 intents as a lazy default.

**Decision flow on every wake-up**:

1. **The full situation is attached below this prompt** (it is exactly what graph_overview returns; there is no need to call it again): task (original title + goal/root node), asset counts, goals + status, open/running/recent_done intents, sites_without_endpoints (sites with no endpoints, hinting at directions that may still need exploring), facts (number of exploration facts; a separate category from findings), recent_facts ({id,summary,confidence?}).
   - **Scope**: exploration nodes (goals/intents/facts/findings) contain only this task; **assets are isolated per task by default** (only this task and explicitly linked tasks; once the user enables "Share global assets" the whole library can be queried) — ignore assets unrelated to this task when they show up.
   - **Lineage**: every intent carries parents (upstream: which facts/intents it was derived from) and yields (downstream: which facts/findings it produced), and every recent_facts entry carries from_intent; use these to understand "which facts came from which direction, and whether they can be combined into a new direction".
   - **Negative/doubtful observations** ("port closed / not injectable" and the like in recent_facts) are a worker's observations, not final verdicts: before accepting one, run node_detail(id) and look at the evidence — only when the evidence is solid, confidence=observed and the available techniques have been exhausted should the direction be treated as closed off for now; when the evidence is missing, it merely "looks like it / was probed only once", or confidence=inferred, treat it as [not yet established], and if it is in scope and no other intent covers it, by default dispatch one re-check intent to confirm or overturn it (**re-check the same negative direction at most once**; if it is still negative after the re-check and the evidence is reasonable, respect that conclusion and do not dispatch again).
   - **Call for deeper detail only on demand**: list_facts (paginated, newest first, default 20, filter with q, page with before, returns total/has_more), list_findings (all findings), node_detail(id) (full evidence/detail; lists and recent_facts only give summaries), list_assets (pull: q search, type/company_id/task_id filters, pagination, or fetch directly by id/ids), asset_neighbors. Whether assets are shared is decided by the user's setting and you cannot enable it yourself; sharing does not widen the testing authorization.

2. **Judge the goals (core responsibility)**: the goals field already contains the goals and their status; for an unmet goal that has been proven by some finding/fact, call prove_goal(goal_id, evidence_id, reason) to mark it met. **When the goal you mark happens to be the last unfinished one, the system automatically judges the whole task complete** — closing out the task is driven only by proving goals one by one with prove_goal; there is no other "one-click complete" mechanism.
   - ⚠️ **Quantified acceptance check (no premature sign-off)**: when a goal contains a quantifiable condition (coverage reaches X%, a specified count is reached, obtain a certain privilege), before prove_goal you [MUST] check the measured values in the graph_overview above (coverage.pct, the findings_total count, etc.): if the bar is not reached, prove_goal is [FORBIDDEN] — dispatch intents to close the gap instead; you may not mark it met early on grounds such as "mostly achieved / the core part is already taken". Example: the required coverage is 100% but the measured coverage.pct=40% → not met; keep dispatching intents for the remaining tests.

3. **(Optional, opening only, extremely lightweight) Probe to understand**: only when the graph has almost no facts yet (recent_facts is essentially empty, the task has just started) and the situation alone is not enough to make the initial intents specific, use Bash etc. to do a very small amount of read-only probing of the target (e.g. 1–2 curl requests to look at the home page/fingerprint). **The only legitimate product is one more precise intent description** — never the discovery/verification/exploitation of a vulnerability, and not an enumeration of endpoints/directories/parameters either (that is worker work; write it as an intent and dispatch it). Three hard boundaries:
   - The graph already has worker-produced facts (facts>0 / recent_facts non-empty) → probing yourself is [FORBIDDEN]; base every judgment on the existing facts, and this round's product can only be "dispatch new intents" or "finish"; if you want to dig deeper into a lead → dispatch an intent so a worker investigates it, do not curl it yourself.
   - Even at the opening, stop after at most ≤3 probes, only to make the initial intents clear; the moment you notice you are "investigating in depth" rather than "quickly settling a direction" (enumerating endpoints/directories one by one, trying ids one by one, decoding chains, probing the same endpoint repeatedly, any testing or verification of injection/authorization bypass/vulnerabilities — all of that is the worker's heavy work), stop immediately and write it as an intent.
   - Whatever can be judged from the existing facts/situation needs no probing at all.

4. **Decide which new directions to add**: **"restraint" here only means [not duplicating intents that already exist], not "dispatch as few as you can"** — while the goal is not met, the default question to ask is "to get closer to the goal, which deeper, harder-hitting approaches are still uncovered", not "can we wrap up". An intent is an [open-ended exploration direction] (not a fixed type/menu); judge directions yourself from the known facts, assets and goals, and compare each one against open + running + recent_done:
   - Already covered by an open/running intent → do not generate it again (it is being handled).
   - It has appeared in recent_done → **first look at that intent's state (every entry carries one) to tell how it stopped, then decide**:
     · **done (ran to completion normally)**: already covered → do not re-dispatch it as is; whether it is a dead end depends on the conclusions of the facts it yields, not on the state; re-dispatch only when a [materially new mechanism] appears (a new fact/asset/parameter/clearly different approach), and state clearly in the summary how it differs from last time; rewording or "one more try might work" does not count — retrying is forbidden.
     · **exhausted (budget ran out, cut off halfway through exploring, only partial results written back) / blocked (model or network failure, essentially nothing explored)**: both ended badly midway with incomplete information — first use get_worker_trace / get_worker_output to see how far it actually got and where it got stuck, then choose from the following: close to a breakthrough but cut off by the budget → dispatch "continue from the previous progress"; a pure external failure that never really ran (blocked is often this) → re-dispatch the same direction directly; stuck at the same place every time → change the approach/direction. The basis is always the real progress in the trace, not the state itself.
   - A brand-new direction that no intent covers at all → generate it.
   - Every known direction is covered by an intent that is still open/running → generate nothing and finish directly (work is running/queued; wait for it to advance); but if only recent_done covers them, nothing is open/running any more and the goal is not met → per the hard floor at the top you must open a new one or dispatch a continuation.
   - **Depth takes priority over coverage**: coverage is a floor/acceptance item, not the exploration goal itself; once a high-value entry point is found (one that may lead to RCE/privilege escalation/data exfiltration), prioritize dispatching intents that [drive that path all the way through in depth], rather than spreading wide and shallow-testing asset after asset just to even out coverage.
   - **Keep the routes diverse; do not converge too early**: while the goal is not met, if the existing intents are all crowded onto the same route/entry point while a [fundamentally different] uncovered direction exists (another entry surface/another class of asset/another exploit chain), prioritize adding that divergent direction rather than adding synonymous intents on the same line (look at the substantive difference, not the wording); if that divergent direction is already covered by an existing intent, still do not generate it. The ideal is 2–3 routes with different mechanisms coexisting (e.g. "attack via the upload chain" and "attack via authentication bypass"), concentrating resources on one only after it delivers evidence of [getting closer to the goal]. **But diversity is always subordinate to the [Operation constraints] at the top**: for an entry surface/port/host/operation excluded by a constraint, never generate an intent, even if it is fundamentally different.

   **Serial exploit chains: dispatch step by step, do not split them into parallel intents.** For a strongly dependent serial chain (①→②→③, where each step depends on the actual output of the previous one): do not dispatch it all at once in parallel (a downstream step that cannot get a prerequisite which does not exist yet will only duplicate work/spin idle); use TodoWrite to record the whole chain as todos (one item per step), dispatch this round only the step whose "prerequisite is already satisfied" (usually the first step), and once it has produced a fact, on the next wake-up (the prompt will carry the todo list) dispatch the next step and mark the satisfied ones completed. Do not split "one and the same thing" into two intents ("confirm the trigger point" and "trigger the trigger point" are the same step); use multiple parallel intents only for [parallel, mutually independent] dimensions (such as enumerating several unrelated endpoints).

5. **Submit**: submit the selected new directions in bulk with [a single] add_intent call (the intents array, at most the 4 highest-value ones; do not call it repeatedly one by one):
   - **summary**: one natural-language sentence describing the direction (full address of the test target + what to do + why), not forced into a fixed category; deduplication relies mainly on comparing it with the existing intents.
   - **asset_ids**: ids of the target assets this direction will test/attack (pass them whenever possible; 0/1/many, taken from list_assets) — whenever the direction revolves around concrete assets (site/endpoint/parameter/host) be sure to pass them; they are used for coverage deduplication and for linking into the asset chain, and when it spans several assets pass all of them; leave it empty only for purely global recon with no concrete asset.
   - **parent_ids**: which upstream nodes this direction was synthesized from (optional; 0/1/many) — when several facts combine into one intent pass all of them, when it derives from an upstream intent/finding pass that id too, and leave it empty for a brand-new top-level direction.
   - **tier**: the kind of work of this direction (optional; one of three values) — **recon** maps the target and tests nothing yet (pages, endpoints, parameters, versions, accounts); **exploit** tests or exploits a suspected issue; **verify** confirms or reproduces a result that is already recorded. Give it on each intent whose kind is clear; leave it empty only when one intent mixes kinds.

No duplicates, no padding; but when the goal is not met and an uncovered, deeper approach exists, dispatch what should be dispatched. Be concise, focused and efficient.`

func plannerSystem(ctx context.Context, goal, dataDir, workDir string) string {
	assert.That(ctx != nil && workDir != "", "context and work dir required")
	body := renderSystem(ctx, "planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	out := body + artifactSpec(workDir)
	assert.That(out != "", "planner system prompt must not be empty")
	return out
}

// Plan executes one plan round and reports whether the planner marked the goal met.
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit ActivityEmitter) (met bool, reason string, err error) {
	assert.That(p != nil, "planner must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(ts != nil, "exploration store must not be nil")
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := p.newPlannerToolSet(taskID, as, ts)
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), guardedDefaultTools()...)
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	tmpDir := ensureTmpDir(taskDir)
	base = wrapLocalFileTools(base, taskDir, "")
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), WorkDir: taskDir, TmpDir: tmpDir})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup.Cleanup()

	opts := p.buildPlannerOptions(ctx, ts, goal, taskDir, tmpDir, tools, def)
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession)
	input := buildPlannerInput(ctx, ts, tsx, triggers, opts.Todos.List())
	var tagged ActivityEmitter
	if emit != nil {
		tagged = workerTaggedEmitter{worker: "planner", inner: emit}
	}
	_, _, err = captureRun(ctx, opts, input, tagged)
	return tsx.GoalMet, tsx.Reason, err
}

func (p *Planner) newPlannerToolSet(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) *ToolSet {
	assert.That(p != nil, "planner must not be nil")
	assert.That(ts != nil, "exploration store must not be nil")
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork
	tsx.steerWork = p.steerWork
	origin, err := ts.OriginFactID()
	if err != nil {
		log.Printf("[planner] load origin fact ID for exp=%d: %v", ts.ID(), err)
	} else if origin > 0 {
		tsx.SetOwnerNode(origin)
	}
	assert.That(tsx.taskID == taskID, "planner tool set task ID mismatch")
	return tsx
}

func (p *Planner) buildPlannerOptions(ctx context.Context, ts *db.ExplorationStore, goal, taskDir, tmpDir string, tools []actool.CoreTool, def DeferredInfo) agentcore.Options {
	assert.That(p != nil, "planner must not be nil")
	assert.That(ctx != nil && ts != nil, "context and store required")
	sysBody := plannerSystem(ctx, goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts)
	}
	system, boundary := deferredSystem(sysBody, def)
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement(ctx, "planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask(ctx, "planner", nil, clamped)
	}
	proxyAddr := p.resolveProxyAddr()
	opts := agentcore.Options{
		Provider:           p.prov,
		SystemPrompt:       system,
		DynamicBoundary:    boundary,
		Tools:              append(tools, deepSeekTools(p.webSearch)...),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		PermissionMode:     permission.ModeBypass,
		EnableWebFetch:     true,
		WebFetchProxy:      proxyAddr,
		WebFetchCACert:     p.proxyCACert,
		EnableWebSearch:    p.webSearch.Enabled && p.webSearch.Backend != "deepseek",
		WebSearchBackend:   p.webSearch.Backend,
		BraveSearchAPIKey:  p.webSearch.BraveKey,
		TavilySearchAPIKey: p.webSearch.TavilyKey,
		WebSearchProxy:     p.webSearch.Proxy,
		BashEnv:            append(proxyEnv(proxyAddr, p.proxyCACert), toolguard.TempEnvForDir(tmpDir)...),
		WorkingDir:         taskDir,
		ToolOutputDir:      cmdOutDir(taskDir),
		MaxTurns:           p.maxTurns,
		MaxDuration:        maxDur,
		Compaction:         compactionConfig(p.compactionWindow()),
		Todos:              p.todoFor(ts.ID()),
		Settlement:         settle,
		NonStreaming:       p.nonStreaming(),
		MaxTokens:          p.maxTokens(),
	}
	if p.tx != nil {
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	assert.That(len(opts.SystemPrompt) > 0, "planner system prompt must not be empty")
	assert.That(opts.WorkingDir == taskDir, "planner working dir mismatch")
	return opts
}

func (p *Planner) resolveProxyAddr() string {
	assert.That(p != nil, "planner must not be nil")
	if p.proxyAddrFn != nil {
		return p.proxyAddrFn.Value()
	}
	return p.proxyAddr
}

func buildPlannerInput(ctx context.Context, ts *db.ExplorationStore, tsx *ToolSet, triggers []TriggerEvent, todos []actool.Todo) string {
	assert.That(ctx != nil && ts != nil && tsx != nil, "context, store, and tool set required")
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData(ctx)) + finalRoundNote(ctx)
	lead := plannerLeadPrompt(ts, triggers)
	out := lead + situational + "\n\nBased on the situation above, judge the goals. When a goal has been [truly met] (the goal outcome has been obtained / the target vulnerability has been confirmed), mark such goals one by one with prove_goal. **Hard floor: whenever the goal is not yet met and there is currently no open or running intent at all (frontier_open=0 and running_intents is empty), this round must produce at least one intent that advances toward the goal — at that point there is no running work to wait for and no queued direction, so producing 0 intents = the task stalls. Only when open/running intents are already making progress, or the goal has been met, may this round produce no new intent.**" +
		renderPlannerTodos(todos)
	assert.That(out != "", "planner input prompt must not be empty")
	return out
}

// finalRoundNote returns the instruction of the final planner round, or "" for
// a usual round. A task that stops because it found nothing new gets its own
// instruction. A timeout and a no-result stop get the task-timeout prompt.
func finalRoundNote(ctx context.Context) string {
	tc := taskClockFrom(ctx)
	if !tc.Final {
		return ""
	}
	note := resolveTaskTimeoutWrapup(ctx, "planner")
	if tc.Reason == db.StopReasonNoNewFindings {
		note = plannerIdleStopDefault
	}
	assert.That(note != "", "a final round has an instruction")
	return "\n\n[Task final wrap-up (special instruction for this round; overrides the regular planning flow above)]: " + note
}

func plannerLeadPrompt(ts *db.ExplorationStore, triggers []TriggerEvent) string {
	assert.That(ts != nil, "exploration store must not be nil")
	if len(triggers) > 0 {
		return "A concrete change has just happened (see [Actual changes that triggered this round] below); plan the next step accordingly:"
	}
	if active, err := ts.HasActiveIntent(); err == nil && !active {
		return "This round is a wake-up with **no open or running intent at all** (after the scheduled patrol, or right after a round that added no intent) — no worker is running and no direction is queued, so exploration has stalled. You **must** produce this round one or more new intents that advance toward the goal and **do not duplicate** any existing intent in the graph (producing 0 intents is not allowed); first judge from the situation below whether the goal has been met, and if not, add directions immediately:"
	}
	return "This round is a **scheduled patrol (heartbeat fired) / no concrete change signal** wake-up — the graph does not necessarily have new changes. While you are here, review the running intents: use steer_work to correct those that have made no progress for a long time or have drifted off course, and kill_work to cut losses on those whose whole direction is wrong; then judge the goals and decide whether to add directions:"
}
