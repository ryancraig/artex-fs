package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/guard"
	"github.com/infrashift/lantern/intercept"
)

type approvalLifecycleCase struct {
	name, action, status, execution string
	manual, approve, toolError      bool
}

func runApprovalLifecycleCase(t *testing.T, d *db.DB, ic *intercept.Interceptor, tc approvalLifecycleCase) {
	t.Helper()
	ic.SetReviewer(staticTestReviewer{action: tc.action})
	g := guard.NewWithInterceptor(ic)
	taskID := "approval-lifecycle-" + tc.name
	t.Cleanup(func() {
		if _, err := d.ExecContext(context.Background(), `DELETE FROM intercept_pending WHERE task_id=$1`, taskID); err != nil {
			t.Logf("cleanup intercept_pending: %v", err)
		}
	})
	ctx := intercept.WithTaskContext(t.Context(), taskID, "test-agent", manualApprovalEmitter{
		t: t, ic: ic, manual: tc.manual, approve: tc.approve,
	})
	turn, executions := 0, 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if turn == 1 {
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "probe-call", ToolName: "ApprovalAuditProbe"},
				{Type: llm.SEToolInputJSON, Text: `{}`}, {Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}
	probe := tool.Build(tool.Spec{Name: "ApprovalAuditProbe", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			executions++
			if tc.toolError {
				return tool.Errorf("probe failed"), nil
			}
			return tool.Text("probe succeeded"), nil
		},
	})
	_, _, err := captureRun(ctx, agentcore.Options{Provider: provider, Tools: []tool.CoreTool{probe}, Hooks: g.Hooks(),
		PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), MaxTurns: 2}, "record this review", nil)
	if err != nil {
		t.Fatal(err)
	}
	verifyApprovalLifecycleAudit(t, d, taskID, tc, executions)
}

func verifyApprovalLifecycleAudit(t *testing.T, d *db.DB, taskID string, tc approvalLifecycleCase, executions int) {
	t.Helper()
	rows, err := d.ListTaskIntercepts(taskID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	detail, err := d.GetInterceptDetail(rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	a := detail.Audit
	initialAction := tc.action
	if tc.action == "invalid" {
		initialAction = "allow"
	}
	wantUserMessage := "record this review"
	if initialAction == "allow" {
		// Automatic allows keep decision metadata and omit replay context.
		wantUserMessage = ""
	}
	wantSource := "model"
	if tc.manual {
		wantSource = "manual"
	}
	if detail.Status != tc.status || detail.DecisionSource != wantSource || a == nil || a.ExecutionStatus != tc.execution || a.ToolUseID != "probe-call" || a.UserMessage != wantUserMessage || a.InitialAction != initialAction || a.ModelFallback != (tc.action == "invalid") || a.ProfileID != 7 {
		t.Fatalf("unexpected review: row=%+v audit=%+v", detail.InterceptApprovalRow, a)
	}
	if initialAction == "allow" && (len(a.Context) != 0 || a.UserTruncated || a.ContextTruncated) {
		t.Fatalf("routine allow retained replay context: %+v", a)
	}
	wantCalls := 1
	if tc.execution == "not_executed" {
		wantCalls = 0
	}
	if executions != wantCalls {
		t.Fatalf("tool ran %d times, wanted %d", executions, wantCalls)
	}
}

// TestCaptureApprovalLifecycle tests the SDK event, hook, tool, and result flow.
// The test uses a mock probe tool that returns a fixed string.
func TestCaptureApprovalLifecycle(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	mustCloseDB(t, d)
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
	if err := ic.SetEnabledTools([]string{"ApprovalAuditProbe"}); err != nil {
		t.Fatal(err)
	}
	if err := ic.SetJudgeConfig(intercept.JudgeConfig{Enabled: true, FailAction: "allow", AskTimeoutSeconds: 1, AskTimeoutAction: "allow"}); err != nil {
		t.Fatal(err)
	}

	cases := []approvalLifecycleCase{
		{"model_fallback", "invalid", "allowed", "succeeded", false, false, false},
		{"model_allow", "allow", "allowed", "succeeded", false, false, false},
		{"model_deny", "deny", "denied", "not_executed", false, false, false},
		{"human_allow_tool_error", "ask", "allowed", "failed", true, true, true},
		{"human_deny", "ask", "denied", "not_executed", true, false, false},
		{"timeout_allow", "ask", "timeout", "succeeded", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runApprovalLifecycleCase(t, d, ic, tc)
		})
	}
}

type staticTestReviewer struct {
	action string
}

func (r staticTestReviewer) Review(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
	return intercept.Decision{Action: r.action, Message: "probe review", ProfileID: 7}, nil
}

type manualApprovalEmitter struct {
	t       *testing.T
	ic      *intercept.Interceptor
	manual  bool
	approve bool
}

func (e manualApprovalEmitter) EmitActivity(a db.Activity) {
	if a.Kind != "intercept_request" || !e.manual {
		return
	}
	var detail struct {
		ID int64 `json:"pending_id"`
	}
	if err := json.Unmarshal([]byte(a.Detail), &detail); err != nil {
		e.t.Error(err)
		return
	}
	if err := e.ic.Decide(detail.ID, e.approve); err != nil {
		e.t.Error(err)
	}
}
