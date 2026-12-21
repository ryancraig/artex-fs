package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/guard"
	"github.com/infrashift/lantern/intercept"
)

func verifyWorkerReviewInputs(t *testing.T, inputs []intercept.ReviewInput, runDir string) {
	t.Helper()
	forbidden := []string{
		"create then clean up", "PARENT_BACKGROUND_SENTINEL", `"background"`,
		"operate only inside the isolated test directory", "verify creation and cleanup",
		"no follow-up cleanup allowed", "FULL_INTENT_SENTINEL", "Global exploration situation",
		`"task_id"`, `"task"`, `"turn_input"`, `"worker_intent"`, `"history"`,
		`"history_truncated"`, `"correlation"`, "Created a new fixture",
	}
	for _, in := range inputs {
		if in.Version != 5 || in.Background != nil || in.WorkingDir != runDir {
			t.Fatalf("unexpected Worker background: %+v", in)
		}
		raw := mustMarshalJSON(t, in)
		for _, bad := range forbidden {
			if strings.Contains(string(raw), bad) {
				t.Fatalf("unexpected review data: %s", bad)
			}
		}
	}
	if string(inputs[0].Arguments) != `{"step":1}` || string(inputs[1].Arguments) != `{"step":2}` {
		t.Fatal("review lost current parameters")
	}
}

func verifyWorkerReviewAuditRows(t *testing.T, d *db.DB, taskID string) {
	t.Helper()
	rows, err := d.ListTaskIntercepts(taskID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	for _, row := range rows {
		detail, getErr := d.GetInterceptDetail(row.ID)
		if getErr != nil || detail == nil || detail.Audit == nil || len(detail.Audit.ModelInput) == 0 {
			t.Fatalf("verdict lost model input: %+v err=%v", detail, getErr)
		}
		var saved intercept.ReviewInput
		if json.Unmarshal(detail.Audit.ModelInput, &saved) != nil || saved.Background != nil || saved.Version != 5 {
			t.Fatal("stored Worker review input retained a background")
		}
		if row.Status == "allowed" && (detail.Audit.ExecutionStatus != "succeeded" || saved.Version != 5) {
			t.Fatal("automatic allow lost execution result or its original background snapshot")
		}
		if detail.Audit.Correlation != "exact" {
			t.Fatal("audit lost call correlation")
		}
		if row.Status == "denied" {
			verifyDeniedAuditRow(t, detail.Audit)
		}
	}
}

func verifyDeniedAuditRow(t *testing.T, audit *db.InterceptAudit) {
	t.Helper()
	found := false
	for _, entry := range audit.Context {
		if entry.Kind == "tool_result" && entry.ToolUseID == "call-1" && strings.Contains(entry.Text, "Created a new fixture") {
			found = true
		}
	}
	if !found {
		t.Fatal("prior execution missing from separate audit")
	}
	if audit.ExecutionStatus != "not_executed" {
		t.Fatal("denial recorded an execution")
	}
}

func newReviewContextStreamProvider(probeName string) captureUsageProvider {
	turn := 0
	return captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if turn <= 2 {
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("call-%d", turn), ToolName: probeName},
				{Type: llm.SEToolInputJSON, Text: fmt.Sprintf(`{"step":%d}`, turn)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}
}

func setupReviewContextIntercept(t *testing.T, d *db.DB, probeName string) *intercept.Interceptor {
	t.Helper()
	ic := intercept.New(d)
	priorTools, err := ic.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	priorConfig := ic.GetJudgeConfig()
	t.Cleanup(func() {
		if restoreErr := ic.SetEnabledTools(priorTools); restoreErr != nil {
			t.Logf("restore intercept tools: %v", restoreErr)
		}
		if restoreErr := ic.SetJudgeConfig(priorConfig); restoreErr != nil {
			t.Logf("restore intercept config: %v", restoreErr)
		}
	})
	if setErr := ic.SetEnabledTools([]string{probeName}); setErr != nil {
		t.Fatal(setErr)
	}
	if setErr := ic.SetJudgeConfig(intercept.JudgeConfig{Enabled: true}); setErr != nil {
		t.Fatal(setErr)
	}
	return ic
}

// TestWorkerReviewContextAcrossToolCalls checks that worker reviews get the current call only.
// The review excludes intent summaries, inherited background, and prior tool runs.
func TestWorkerReviewContextAcrossToolCalls(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	mustCloseDB(t, d)
	expID, err := d.CreateExploration("operate only inside the isolated test directory", "verify creation and cleanup")
	if err != nil {
		t.Fatal(err)
	}
	ts := d.Exploration(expID)
	taskID := fmt.Sprint(expID)
	t.Cleanup(func() {
		if _, delErr := d.ExecContext(context.Background(), `DELETE FROM intercept_pending WHERE task_id=$1`, taskID); delErr != nil {
			t.Logf("cleanup intercept_pending: %v", delErr)
		}
		if _, delErr := d.ExecContext(context.Background(), `DELETE FROM explorations WHERE id=$1`, expID); delErr != nil {
			t.Logf("cleanup explorations: %v", delErr)
		}
	})
	const probeName = "ContextEvidenceProbe"
	ic := setupReviewContextIntercept(t, d, probeName)
	var inputs []intercept.ReviewInput
	ic.SetReviewer(&recordingStepReviewer{inputs: &inputs})
	executions := 0
	provider := newReviewContextStreamProvider(probeName)
	probe := tool.Build(tool.Spec{Name: probeName, Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			executions++
			_, addErr := ts.AddConstraint("deny", "no follow-up cleanup allowed", "human")
			return tool.Text("Created a new fixture; no existing file overwritten."), addErr
		},
	})
	workDir := t.TempDir()
	ctx := intercept.WithTaskContext(t.Context(), taskID, "test-agent", nil)
	ctx = intercept.WithReviewContext(ctx, "/parent", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: "PARENT_BACKGROUND_SENTINEL"})
	intentPayload := map[string]any{"summary": "create then clean up", "extra": "FULL_INTENT_SENTINEL"}
	intentID, err := ts.AddNode("intent", intentPayload, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	rawIntent := mustMarshalJSON(t, intentPayload)
	worker := NewWorker(provider, "test-model", workDir, nil, 0, 3, probe)
	_, _, err = worker.Execute(ctx, "test-agent", expID, nil, ts, &db.Node{ID: intentID, Payload: rawIntent}, guard.NewWithInterceptor(ic).Hooks(), nil, nil, nil)
	runDir := ensureRunDir(workDir, expID, intentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 2 || executions != 1 {
		t.Fatalf("reviews=%d executions=%d", len(inputs), executions)
	}
	verifyWorkerReviewInputs(t, inputs, runDir)
	constraints, err := ts.ListConstraints()
	if err != nil || len(constraints) != 1 {
		t.Fatal("Agent task constraints were unexpectedly changed")
	}
	verifyWorkerReviewAuditRows(t, d, taskID)
}

type recordingStepReviewer struct {
	inputs *[]intercept.ReviewInput
}

func (r *recordingStepReviewer) Review(_ context.Context, _ int64, _ string, in intercept.ReviewInput) (intercept.Decision, error) {
	*r.inputs = append(*r.inputs, in)
	action := "allow"
	if string(in.Arguments) == `{"step":2}` {
		action = "deny"
	}
	return intercept.Decision{Action: action, Message: "probe policy"}, nil
}
