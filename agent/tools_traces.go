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

type killWorkRunner struct{ ts *ToolSet }

func (r killWorkRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	if r.ts.killWork == nil {
		return actool.Errorf("kill_work is currently unavailable"), nil
	}
	var a struct {
		IntentID json.RawMessage `json:"intent_id"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	id := pid(a.IntentID)
	if id <= 0 {
		return actool.Errorf("intent_id is required"), nil
	}
	node, err := r.ts.ts.GetNode(id)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		return toolErr("intent_id must be an intent of this task (linked-task intents are read-only)")
	}
	if err := r.ts.killWork.KillWork(id); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(id > 0, "killed intent ID must be positive")
	return actool.Text(fmt.Sprintf("termination signal sent to the work of intent %d", id)), nil
}

func (t *ToolSet) killWorkTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.writeExpTool("kill_work",
		"Terminate a running intent (work). Used to stop an exploration that has drifted off course or is pointless; the terminated intent is marked stopped and is not re-claimed automatically. First use get_worker_output to see what it is doing, then decide.",
		obj(map[string]any{"intent_id": idp("Id of the intent to terminate (= the work handle)")}, "intent_id"),
		killWorkRunner{ts: t})
	assert.That(tool != nil, "kill_work tool must not be nil")
	return tool
}

type steerWorkRunner struct{ ts *ToolSet }

func (r steerWorkRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	if r.ts.steerWork == nil {
		return actool.Errorf("steer_work is currently unavailable"), nil
	}
	var a struct {
		IntentID json.RawMessage `json:"intent_id"`
		Message  string          `json:"message"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	id := pid(a.IntentID)
	if id <= 0 {
		return actool.Errorf("intent_id is required"), nil
	}
	node, err := r.ts.ts.GetNode(id)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		return toolErr("intent_id must be an intent of this task (linked-task intents are read-only)")
	}
	if strings.TrimSpace(a.Message) == "" {
		return actool.Errorf("message is required"), nil
	}
	if err := r.ts.steerWork.SteerWork(id, a.Message); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(id > 0, "steered intent ID must be positive")
	return actool.Text(fmt.Sprintf("course-correction instruction injected into the work of intent %d (takes effect at its next step)", id)), nil
}

func (t *ToolSet) steerWorkTool() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.writeExpTool("steer_work",
		"Inject a course-correction instruction into a running intent (work) in real time, without interrupting it or losing its progress: the worker receives your instruction before its next action and adjusts accordingly. Use it for IN-INTENT corrections such as 'stop going down X, focus on Y'; if the whole direction is wrong, use kill_work and then issue a new intent instead. It is advisable to check what it is doing with get_worker_output first.",
		obj(map[string]any{
			"intent_id": idp("Id of the intent to correct (= the work handle)"),
			"message":   str("Course-correction instruction for the worker, stating clearly what to stop and what to turn to"),
		}, "intent_id", "message"), steerWorkRunner{ts: t})
	assert.That(tool != nil, "steer_work tool must not be nil")
	return tool
}

type getWorkerOutputRunner struct{ ts *ToolSet }

func (r getWorkerOutputRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	var a struct {
		IntentID json.RawMessage `json:"intent_id"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	id := pid(a.IntentID)
	if id <= 0 {
		return actool.Errorf("intent_id is required"), nil
	}
	intentNode, err := r.ts.ts.GetNodeWithSources(id)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if intentNode == nil || intentNode.Kind != db.KindIntent {
		return actool.Errorf("intent_id does not belong to this task or any of its directly linked tasks"), nil
	}
	acts, _, err := r.ts.ts.ActivityListWithSources(id, 0, 1000)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	assert.That(intentNode.ID == id, "loaded intent ID must match")
	return r.ts.formatWorkerOutput(id, intentNode, pickWorkerOutputActivity(acts))
}

func pickWorkerOutputActivity(acts []db.Activity) *db.Activity {
	var chosen, fallback *db.Activity
	for i := range acts {
		switch acts[i].Kind {
		case "result":
			chosen = &acts[i]
			fallback = &acts[i]
		case "text":
			fallback = &acts[i]
		}
	}
	if chosen != nil {
		return chosen
	}
	return fallback
}

func (t *ToolSet) formatWorkerOutput(id int64, intentNode *db.Node, pick *db.Activity) (actool.Result, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	assert.That(intentNode != nil, "intent node must not be nil")
	if pick == nil {
		if intentNode.Inherited {
			return jsonResult(inheritedMap(map[string]any{
				"intent_id": id, "final_text": "(this work has no output yet)",
			}, intentNode.SourceTaskID))
		}
		return actool.Text("(this work has no output yet)"), nil
	}
	detail, err := t.ts.ActivityDetailWithSources(pick.ID)
	if err != nil || detail == "" {
		detail = pick.Summary
	}
	result := map[string]any{
		"intent_id": id, "final_text": detail,
		"summary": pick.Summary, "is_error": pick.IsError,
	}
	if intentNode.Inherited {
		inheritedMap(result, intentNode.SourceTaskID)
	}
	assert.That(result["intent_id"] == id, "output intent ID must match")
	return jsonResult(result)
}

func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("get_worker_output",
		"Get the final output conclusion of an intent (work) of this task or a directly linked task. Linked-task results carry source_task_id/inherited=true and are read-only. A work that ended normally returns its summary; a terminated (stopped) / abnormal work returns its last output as of the abort.",
		obj(map[string]any{"intent_id": idp("Intent id (= the work handle)")}, "intent_id"),
		getWorkerOutputRunner{ts: t})
	assert.That(tool != nil, "get_worker_output tool must not be nil")
	return tool
}

func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	assert.That(len(steps) == len(acts), "trace step count must match input")
	return steps
}

type getWorkerTraceRunner struct{ ts *ToolSet }

func (r getWorkerTraceRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	var a struct {
		IntentID json.RawMessage   `json:"intent_id"`
		Q        string            `json:"q"`
		StepIDs  []json.RawMessage `json:"step_ids"`
		Limit    int               `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	id := pid(a.IntentID)
	if id <= 0 {
		return actool.Errorf("intent_id is required"), nil
	}
	intentNode, nodeErr := r.ts.ts.GetNodeWithSources(id)
	if nodeErr != nil {
		return actool.Errorf(nodeErr.Error()), nil
	}
	if intentNode == nil || intentNode.Kind != db.KindIntent {
		return actool.Errorf("intent_id does not belong to this task or any of its directly linked tasks"), nil
	}
	assert.That(intentNode.ID == id, "loaded trace intent ID must match")
	if len(a.StepIDs) > 0 {
		return r.ts.workerTraceStepDetails(id, intentNode, a.StepIDs)
	}
	return r.ts.workerTraceSummaryStream(id, intentNode, a.Q, a.Limit)
}

func (t *ToolSet) workerTraceStepDetails(id int64, intentNode *db.Node, rawStepIDs []json.RawMessage) (actool.Result, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	assert.That(intentNode != nil, "intent node must not be nil")
	const maxStepIDs = 5
	ids := uniquePositiveIDs(rawStepIDs)
	var omitted []int64
	if len(ids) > maxStepIDs {
		omitted = append(omitted, ids[maxStepIDs:]...)
		ids = ids[:maxStepIDs]
	}
	acts, err := t.ts.ActivityByIDsWithSources(ids)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	steps := filterTraceDetailSteps(id, intentNode, acts)
	result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
	if len(omitted) > 0 {
		result["omitted_step_ids"] = omitted
		result["notice"] = fmt.Sprintf(
			"At most %d steps' full content can be fetched per call; this call returned the first %d (%v), and the %d not fetched are %v. "+
				"If this content is already enough to pin things down, there is no need to fetch the remaining steps; if you really need to continue, call again with those step_ids.",
			maxStepIDs, len(ids), ids, len(omitted), omitted)
	}
	if intentNode.Inherited {
		inheritedMap(result, intentNode.SourceTaskID)
	}
	assert.That(len(ids) <= maxStepIDs, "returned step IDs must not exceed cap")
	return jsonResult(result)
}

func filterTraceDetailSteps(id int64, intentNode *db.Node, acts []db.Activity) []map[string]any {
	assert.That(intentNode != nil, "intent node must not be nil")
	assert.That(id > 0, "intent ID must be positive")
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
			(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
			continue
		}
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "detail": acts[i].Detail,
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	assert.That(len(steps) <= len(acts), "filtered steps cannot exceed input")
	return steps
}

func (t *ToolSet) workerTraceSummaryStream(id int64, intentNode *db.Node, query string, limit int) (actool.Result, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.ts != nil, "exploration store must not be nil")
	assert.That(intentNode != nil, "intent node must not be nil")
	var acts []db.Activity
	var err error
	if strings.TrimSpace(query) != "" {
		acts, err = t.ts.ActivityTraceSearchWithSources(id, query, limit)
	} else {
		acts, err = t.ts.ActivityTraceWithSources(id, limit)
	}
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
	if intentNode.Inherited {
		inheritedMap(result, intentNode.SourceTaskID)
	}
	assert.That(result["intent_id"] == id, "summary stream intent ID must match")
	return jsonResult(result)
}

func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("get_worker_trace",
		"View the EXECUTION PROCESS of an intent (work) (as opposed to get_worker_output, which gives only the final conclusion). Three usages:\n"+
			"① intent_id only → returns the summary stream of every step of that work (summary ≤100 characters, with step_id; just an outline of the actions, without the full output);\n"+
			"② intent_id + q → returns only the summaries of steps matching the keyword (searches both the summary and the full output; still gives only summary, use ③ to see the content);\n"+
			"③ intent_id + step_ids → returns the full content (detail) of those steps; at most 5 per call - beyond that only the first 5 are returned and notice/omitted_step_ids tells you which were not fetched.\n"+
			"Typical flow: first use ①/② to locate the step_id of a suspicious step, then use ③ to fetch its full output. Thinking steps are not included. Historical traces of directly linked tasks are supported; their results carry source_task_id/inherited=true and are read-only.",
		obj(map[string]any{
			"intent_id": idp("Intent id (= the work handle)"),
			"q":         str("Keyword: return only steps whose summary/full output matches it (optional; mutually exclusive with step_ids)"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "step_ids whose full content to fetch (from the results of ①/②; at most 5 per call - if more are passed only the first 5 are returned and the rest are listed in omitted_step_ids)"},
			"limit":     intp("Maximum number of results for the summary stream/search (optional)"),
		}, "intent_id"), getWorkerTraceRunner{ts: t})
	assert.That(tool != nil, "get_worker_trace tool must not be nil")
	return tool
}

type searchAllWorkerTracesRunner struct{ ts *ToolSet }

func (r searchAllWorkerTracesRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	var a struct {
		Q     string `json:"q"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	if strings.TrimSpace(a.Q) == "" {
		return actool.Errorf("q is required"), nil
	}
	acts, err := r.ts.ts.ActivityTraceSearchAllWithSources(r.ts.ownerNode, a.Q, a.Limit)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	hits := make([]map[string]any, 0, len(acts))
	for i := range acts {
		var intent int64
		if acts[i].NodeID != nil {
			intent = *acts[i].NodeID
		}
		hit := map[string]any{
			"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
			"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
			"summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(hit, acts[i].SourceTaskID)
		}
		hits = append(hits, hit)
	}
	assert.That(len(hits) == len(acts), "trace search hits count must match query")
	return jsonResult(map[string]any{"query": a.Q, "hits": hits})
}

func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("search_all_worker_traces",
		"[Normally not recommended, because the system already provides most of the information] Search by keyword (q) in THE EXECUTION PROCESS OF THE OTHER WORKS OF THIS TASK - used to recover something a worker saw but never wrote into a fact (a path/token/error message, etc.). "+
			"The steps of your own intent are excluded automatically (those are already in your context). "+
			"Returns only the summaries of matching steps (summary ≤100 characters), each with its intent_id; from there use get_worker_trace(intent_id, step_ids=[...]) to fetch the full content.",
		obj(map[string]any{
			"q":     str("Keyword (searched in the summary + full output of every work step)"),
			"limit": intp("Maximum number of results, default 100 (optional)"),
		}, "q"), searchAllWorkerTracesRunner{ts: t})
	assert.That(tool != nil, "search_all_worker_traces tool must not be nil")
	return tool
}

type listWorkerTracesRunner struct{ ts *ToolSet }

func (r listWorkerTracesRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(r.ts.ts != nil, "exploration store must not be nil")
	var a struct {
		Q     string `json:"q"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	limit := a.Limit
	if limit <= 0 {
		limit = 50
	}
	all, err := r.ts.ts.ListByKindWithSources(db.KindIntent, 500)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	q := strings.ToLower(strings.TrimSpace(a.Q))
	out := make([]map[string]any, 0, limit)
	for _, n := range all {
		if !isListableWorkerTrace(n) {
			continue
		}
		p := unmarshalPayloadMap(n.Payload)
		summary, ok := p["summary"].(string)
		if !ok {
			summary = ""
		}
		if q != "" && !strings.Contains(strings.ToLower(summary), q) {
			continue
		}
		item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
		if n.Inherited {
			inheritedMap(item, n.SourceTaskID)
		}
		out = append(out, item)
		if len(out) >= limit {
			break
		}
	}
	assert.That(len(out) <= limit, "worker trace list must not exceed limit")
	return jsonResult(map[string]any{"works": out})
}

func isListableWorkerTrace(n *db.Node) bool {
	if n == nil || (n.Inherited && n.State == "running") {
		return false
	}
	assert.That(n != nil, "node must not be nil")
	switch n.State {
	case "running", "done", "exhausted", "blocked", "stopped":
		return true
	default:
		assert.That(n.State != "running" && n.State != "done", "executed states return true above")
		return false
	}
}

func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := t.readExpTool("list_worker_traces",
		"[Normally not recommended, because the system already provides most of the information] List an index of THE WORKS (INTENTS) THAT HAVE ALREADY RUN in this task: intent_id + one-sentence direction (summary) + state. "+
			"You (the worker) cannot see the exploration graph; use this to discover which works are worth looking through - then use get_worker_trace(intent_id) to see their steps and get_worker_trace(intent_id, step_ids=[...]) to fetch details. "+
			"Lists only those that have executed (running/done/exhausted/blocked/stopped), not open ones that have not run yet. Note: your task boundary is still the intent you were assigned; looking at other works is only for reusing observations / avoiding duplicated effort.",
		obj(map[string]any{
			"q":     str("Filter by keyword in summary (optional)"),
			"limit": intp("Maximum number of results, default 50 (optional)"),
		}), listWorkerTracesRunner{ts: t})
	assert.That(tool != nil, "list_worker_traces tool must not be nil")
	return tool
}
