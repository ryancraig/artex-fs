package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestToolDefinition(t *testing.T) {
	if got := ToolDefinition("MCP", "list_tasks"); got != "#MCPListTasksInput" {
		t.Fatalf("definition = %s", got)
	}
	if got := ToolDefinition("", "goal_met"); got != "#GoalMetInput" {
		t.Fatalf("definition = %s", got)
	}
}

func TestVerifyTool(t *testing.T) {
	for _, tc := range []struct{ tool, input, want, problem string }{
		{"list_goals", "", "{}", ""},
		{"list_goals", "null", "{}", ""},
		{"list_facts", `{"q":null,"limit":5}`, `{"limit":5}`, ""},
		{"list_facts", `{"q":"null"}`, `{"q":"null"}`, ""},
		{"goal_met", `{"reason":null}`, "", "#GoalMetInput.reason"},
		{"list_facts", `{"extra":1}`, "", "#ListFactsInput.extra"},
		{"list_facts", `[null]`, "", "JSON object"},
		{"not_a_tool", `{}`, "", "no definition"},
	} {
		got, err := VerifyTool("", tc.tool, json.RawMessage(tc.input))
		if tc.problem != "" {
			if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("%s %s: error = %v, want %q", tc.tool, tc.input, err, tc.problem)
			}
			continue
		}
		if err != nil || string(got) != tc.want {
			t.Errorf("%s %s: got %s, %v", tc.tool, tc.input, got, err)
		}
	}
}

func BenchmarkVerifyLargeTaskList(b *testing.B) {
	row := `{"id":"1","name":"n","description":"d","goal":"g","status":"running","run_seconds":1,"created_at":"t","company_ids":[1],"findings":{"total":0,"critical":0,"high":0,"medium":0,"low":0}}`
	body := `{"total":500,"truncated":false,"tasks":[` + strings.Repeat(row+",", 499) + row + `]}`
	for b.Loop() {
		if err := VerifyResult("MCP", "list_tasks", body); err != nil {
			b.Fatal(err)
		}
	}
}
