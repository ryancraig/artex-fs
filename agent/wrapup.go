package agent

import (
	"context"
	"strings"

	"github.com/Autumn-27/norma/harness"

	"github.com/infrashift/lantern/internal/assert"
)

const genericWrapupTurns = 10

const plannerWrapUpDefault = "Your turn budget for this planning round is about to run out — note that only [this round] is ending; the system will wake you again to keep planning as the situation changes, the task is not terminating, and you do not need to wind up the whole plan here. Land the conclusions you have already reached this round so that the round is not wasted, but [do not pad out intents just for the sake of wrapping up] either (0 intents this round is still a perfectly normal outcome): (1) if you have already identified exploration directions that [should be dispatched right now], submit them in bulk with a single add_intent call (do not hold back what you have already thought through); (2) for goals proven met by some finding/fact, call prove_goal to mark them met (do not miss any); (3) if you have identified a serial exploit chain that needs to be done in steps, record it with TodoWrite so that dispatching can continue on the next wake-up. When done, end this round directly; no summary text is needed."

const mainAgentWrapUpDefault = "Your turn budget is about to run out and this interaction is about to end. Do not start any new exploration/operation. **In a single separate plain-text sentence**, summarize for the user the current progress, the key conclusions, and the suggested next step."

const genericWrapUpDefault = "You are about to be terminated because your budget is exhausted. First write back the results you have completed but not yet persisted, then **in a single separate plain-text sentence** summarize what you did and which key conclusions you reached (this sentence is shown as the result of this run)."

const workerTaskTimeoutDefault = "**The whole task has reached its timeout limit and is about to end** (this is not the budget of this run of yours; the entire exploration has run out of time). This is the last chance: (1) persist [everything] you have identified but not yet written back — insert_assets for new assets, record_fact for exploration conclusions/facts, report_finding for confirmed vulnerabilities; (2) do not start any new command/probe; (3) **finally, in a single separate plain-text sentence**, summarize your key conclusions on this intent."

// plannerIdleStopDefault is the final-round instruction when the task stops
// because its last intents found nothing new.
const plannerIdleStopDefault = "**The task is about to end, because its last intents ended with no new finding.** The search has stopped finding new issues on this target. Based on [all] current facts and findings, make one final goal judgment: for goals proven met by evidence, call prove_goal to mark them met (do not miss any). **Do not generate any new intents**: no worker runs them now. Wind up as soon as the judgment is done; no summary text is needed."

const plannerTaskTimeoutDefault = "**The whole task has reached its timeout limit and is about to end** (not this round — the whole task is terminating). Based on [all] current facts and findings, make one final goal judgment: for goals proven met by evidence, call prove_goal to mark them met (do not miss any). **Do not generate any new intents** (an intent dispatched now would not be executed any more). Wind up as soon as the judgment is done; no summary text is needed."

// WrapupDefault returns the built-in wrap-up prompt for agentKey.
func WrapupDefault(agentKey string) string {
	var out string
	switch agentKey {
	case "worker":
		out = settleWrapUpPrompt
	case "planner":
		out = plannerWrapUpDefault
	case "mainagent":
		out = mainAgentWrapUpDefault
	default:
		out = genericWrapUpDefault
	}
	assert.That(out != "", "default wrap-up prompt must not be empty")
	assert.That(len(out) > 10, "default wrap-up prompt must contain guidance")
	return out
}

// WrapupTurnsDefault returns the built-in wrap-up turn budget for agentKey.
func WrapupTurnsDefault(agentKey string) int {
	turns := genericWrapupTurns
	switch agentKey {
	case "worker", "planner", "mainagent":
		turns = 10
	}
	assert.That(turns > 0, "default wrap-up turns must be positive")
	assert.That(turns <= 100, "default wrap-up turns must stay bounded")
	return turns
}

// resolveWrapup returns the stored wrap-up override or the built-in default.
func resolveWrapup(ctx context.Context, agentKey string) string {
	hooks := RuntimeHooksFrom(ctx)
	if t, ok := hooks.WrapupOverride(agentKey); ok && strings.TrimSpace(t) != "" {
		assert.That(strings.TrimSpace(t) != "", "override wrap-up prompt must not be blank")
		return t
	}
	out := WrapupDefault(agentKey)
	assert.That(out != "", "resolved wrap-up prompt must not be empty")
	return out
}

// resolveWrapupTurns returns the positive stored turn override or the default budget.
func resolveWrapupTurns(ctx context.Context, agentKey string) int {
	hooks := RuntimeHooksFrom(ctx)
	if v, ok := hooks.WrapupMaxTurnsOverride(agentKey); ok && v > 0 {
		assert.That(v > 0, "override wrap-up turns must be positive")
		return v
	}
	out := WrapupTurnsDefault(agentKey)
	assert.That(out > 0, "resolved wrap-up turns must be positive")
	return out
}

// wrapupSettlement builds the wrap-up policy for one agent run.
func wrapupSettlement(ctx context.Context, agentKey string, disabledTools []string) *harness.Settlement {
	st := &harness.Settlement{
		Prompt:        resolveWrapup(ctx, agentKey),
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(ctx, agentKey),
	}
	assert.That(st.Prompt != "", "wrap-up prompt must not be empty")
	assert.That(st.MaxTurns > 0, "wrap-up max turns must be positive")
	return st
}

// TaskTimeoutWrapupDefault returns the built-in task-timeout wrap-up prompt for agentKey.
func TaskTimeoutWrapupDefault(agentKey string) string {
	switch agentKey {
	case "worker":
		assert.That(workerTaskTimeoutDefault != "", "worker timeout prompt must not be empty")
		return workerTaskTimeoutDefault
	case "planner":
		assert.That(plannerTaskTimeoutDefault != "", "planner timeout prompt must not be empty")
		return plannerTaskTimeoutDefault
	default:
		assert.That(agentKey != "worker" && agentKey != "planner", "other agents have no timeout prompt")
		return ""
	}
}

// resolveTaskTimeoutWrapup returns the stored task-timeout prompt or the built-in default.
// An empty result means the agent has no dedicated task-timeout prompt.
func resolveTaskTimeoutWrapup(ctx context.Context, agentKey string) string {
	hooks := RuntimeHooksFrom(ctx)
	if t, ok := hooks.WrapupTaskTimeoutOverride(agentKey); ok && strings.TrimSpace(t) != "" {
		assert.That(strings.TrimSpace(t) != "", "override timeout prompt must not be blank")
		return t
	}
	out := TaskTimeoutWrapupDefault(agentKey)
	assert.That(out == "" || strings.TrimSpace(out) != "", "default timeout prompt must be empty or non-blank")
	return out
}

func resolveTaskTimeoutTurns(ctx context.Context, agentKey string) int {
	hooks := RuntimeHooksFrom(ctx)
	if v, ok := hooks.WrapupTaskTimeoutTurnsOverride(agentKey); ok && v > 0 {
		assert.That(v > 0, "override timeout turns must be positive")
		return v
	}
	out := resolveWrapupTurns(ctx, agentKey)
	assert.That(out > 0, "resolved timeout turns must be positive")
	return out
}

// wrapupSettlementForTask builds the deadline-aware wrap-up config for a worker or planner run.
// When clamped is true, timeout triggers the task-timeout prompt and turn limit uses the per-run prompt.
func wrapupSettlementForTask(ctx context.Context, agentKey string, disabledTools []string, clamped bool) *harness.Settlement {
	perRun := resolveWrapup(ctx, agentKey)
	st := &harness.Settlement{
		Prompt:        perRun,
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(ctx, agentKey),
	}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(ctx, agentKey); tt != "" {
			st.PromptByReason = map[harness.TerminalReason]string{
				harness.ReasonTimeout:  tt,
				harness.ReasonMaxTurns: perRun,
			}
			st.MaxTurns = resolveTaskTimeoutTurns(ctx, agentKey)
		}
	}
	assert.That(st.Prompt != "", "task wrap-up prompt must not be empty")
	assert.That(st.MaxTurns > 0, "task wrap-up turns must be positive")
	return st
}
