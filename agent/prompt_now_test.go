package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestChatNowVarRenders(t *testing.T) {
	ctx := WithRuntimeHooks(context.Background(), &testRuntimeHooks{
		prompts: map[string]string{"tec_benchmark": "Current time: {{.Now}}"},
	})

	out := chatSystem(ctx, "tec_benchmark", "/app/data", "/tmp/x")
	if !strings.Contains(out, "Current time: ") {
		t.Fatalf("custom prompt body missing, likely fell back to default: %q", out)
	}
	year := time.Now().Format("2006")
	if !strings.Contains(out, year) {
		t.Fatalf("{{.Now}} did not render the live time (want year %s): %q", year, out)
	}
}

func TestChatDataDirVarRenders(t *testing.T) {
	ctx := WithRuntimeHooks(context.Background(), &testRuntimeHooks{
		defaultPrompt: "Data root: {{.DataDir}}",
	})

	out := chatSystem(ctx, "tec_benchmark", "/app/data", "/tmp/x")
	if !strings.Contains(out, "Data root: /app/data") {
		t.Fatalf("{{.DataDir}} did not render the data root: %q", out)
	}
}

func TestChatUnknownVarFallsBack(t *testing.T) {
	ctx := WithRuntimeHooks(context.Background(), &testRuntimeHooks{
		defaultPrompt: "references a nonexistent variable: {{.Bogus}}",
	})

	out := chatSystem(ctx, "whatever", "/app/data", "/tmp/x")
	if strings.Contains(out, "references a nonexistent variable") {
		t.Fatalf("broken template should have fallen back, got custom body: %q", out)
	}
	if !strings.Contains(out, DefaultAssistantPrompt) {
		t.Fatalf("expected fallback to DefaultAssistantPrompt, got: %q", out)
	}
}
