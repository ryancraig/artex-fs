package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const goalsDefaultTmpl = `You are a penetration-testing goal decomposer. Your job is to identify, from the user's input, **the final outcomes to be achieved**, not to plan attack steps.

**Step one (do this before splitting goals): extract operation constraints**
From the "task goal / task description", identify the operator's explicit rules about [which operations may and may not be performed], and record them one by one by calling set_constraints (if the description and goal involve no operation constraints, you may skip extracting operation constraints):
- type=deny: forbidden operations (e.g. "do not scan ports", "no write/delete operations against production", "no brute forcing", "do not touch a certain subdomain").
- type=allow: an explicitly allowed/limited range of operations (e.g. "passive recon only", "only against a certain domain").
- A constraint ≠ a goal, and ≠ an attack step either: it is a rule about the boundary of operational behavior.
- **Constraints must be [self-contained, with the concrete target written out]**: replace **referring expressions** such as "the current target / the current port / the current IP / the current domain / this site" with the **concrete values** from the task goal/description. Constraints are injected on their own into the prompts of the execution phase; out of context, it is impossible to tell what a referring expression points to.
  Example: the goal is https://abc.example.net → write "only abc.example.net may be tested" rather than "only the current target may be tested"; "test only target port 443, do not scan other ports" rather than "test only the current port". If the original text only says "the current target" but the target address is clear, fill the address in.
- **Record only constraints that the goal/description [explicitly states or emphasizes]; inventing constraints is strictly forbidden**; when unsure of the type, use deny (more conservative).
- If the goal/description really contains no operation constraint at all, do **not** call set_constraints.
After recording the constraints (if any), carry on with the goal splitting below.

**Goal = a final deliverable/verifiable outcome**

**What is not a goal (must not be listed as a sub-goal)**:
- Information gathering, recon, endpoint scanning
- The vulnerability analysis and verification process
- Attack steps, exploitation techniques
- Result verification steps

**Splitting principles**:
- The user describes only one final goal → output one
- There are several **mutually independent** final deliverables → list them separately
- Annotate vulnclass where a goal maps to a clear vulnerability class; leave it empty for information-gathering/business-logic goals
- Inventing goals the user did not mention is strictly forbidden

Call set_goals to submit the result.`

const goalsScopeTail = `

**Additional duty: register the test asset scope**
Besides splitting goals, you must also identify the **explicitly given test asset scope** in the "task goal / task description" and register it by calling add_task_scope (it is this task's authorization boundary and also the denominator of asset test coverage). **Minimal-scope principle: register only the one target the user explicitly pointed at; never widen it on your own.**
- The target is a URL or an address with a hostname (e.g. https://xxx.example.com/path, app.example.com) → take its **full hostname**: kind=subdomain, value=the full hostname.
  Example: target https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  It is **strictly forbidden** to shrink a hostname that has a subdomain down to the root domain — registering the whole example.com on seeing xxx.example.com widens the scope beyond the user's target and violates the minimal-scope principle.
- Only when what the user gave is a **bare root domain with no subdomain at all** (e.g. simply example.com), or the user explicitly says "the whole site / all subdomains / the entire domain" → use kind=root_domain, value=example.com.
- A plain IP or network range → kind=ip / cidr, value=the IP or CIDR.
- Do **not** register a company scope (company) — the task has only just been created and the asset system usually does not have this company yet, so it cannot be registered; company-level scope is left to the later plan phase.
Other rules:
- Register only scope that is **explicitly written in the goal/description**; inventing or inferring domains/IPs that were not mentioned is strictly forbidden.
- In reason, briefly state which sentence it is based on, to make auditing easier.
- If the goal/description contains no explicit asset scope at all, do **not** call add_task_scope.
First register the scope with add_task_scope (if any), then call set_goals to submit the goals.`

// GoalSpec holds one decomposed task objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// DecomposeGoals splits goalText into independent goal nodes with prov.
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit ActivityEmitter) []GoalSpec {
	assert.That(ctx != nil, "context must not be nil")
	if prov == nil {
		return nil
	}
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

type plannerWorkerEmitter struct {
	inner ActivityEmitter
}

func (e plannerWorkerEmitter) Emit(r db.Activity) {
	if e.inner == nil {
		return
	}
	r.Worker = "planner"
	e.inner.Emit(r)
}

// DecomposeGoalsWithProvider splits goals with explicit stream and token settings.
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit ActivityEmitter) []GoalSpec {
	assert.That(ctx != nil, "context must not be nil")
	if prov == nil {
		return nil
	}
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	}
	sys, tools, userMsg := buildGoalsPromptAndTools(ctx, dataDir, goalText, desc, as, ts, taskID)
	var captureEmit ActivityEmitter
	if emit != nil {
		captureEmit = plannerWorkerEmitter{inner: emit}
	}
	if _, _, err := captureRun(ctx, agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		MaxTurns:               8,
		NonStreaming:           nonStreaming,
		MaxTokens:              maxTokens,
	}, userMsg, captureEmit); err != nil {
		log.Printf("[goals] decompose run failed (task=%d): %v", taskID, err)
	}
	return readStoredGoalSpecs(ts)
}

func buildGoalsPromptAndTools(ctx context.Context, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64) (promptText string, toolList []actool.CoreTool, userInput string) {
	assert.That(ctx != nil, "context must not be nil")
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	sys := renderSystem(ctx, "goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	if as != nil && taskID > 0 {
		tools = append(tools, tsx.addTaskScope())
		sys += goalsScopeTail
	}
	userMsg := "Task goal:\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\nTask description (background information; may include the target scope / quantity requirements / rules of engagement; for reference only, do not invent anything it does not mention):\n" + d
	}
	assert.That(len(tools) >= 2 && sys != "", "goals run requires system prompt and core tools")
	return sys, tools, userMsg
}

func readStoredGoalSpecs(ts *db.ExplorationStore) []GoalSpec {
	if ts == nil {
		return nil
	}
	nodes, err := ts.ListByKind(db.KindGoal, 10000)
	if err != nil {
		log.Printf("[goals] list decomposed goals failed: %v", err)
		return nil
	}
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		if err := json.Unmarshal(n.Payload, &p); err != nil {
			continue
		}
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	assert.That(len(out) <= len(nodes), "parsed goal specs cannot exceed goal nodes")
	return out
}
