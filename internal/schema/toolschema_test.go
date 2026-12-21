package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustToolSchema(t *testing.T, prefix, tool string) (schema map[string]any, text string) {
	t.Helper()
	schema, err := ToolSchema(prefix, tool)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	return schema, string(raw)
}

func TestToolSchemaHasTheTextOfTheContract(t *testing.T) {
	_, raw := mustToolSchema(t, "", "goal_met")
	if !strings.Contains(raw, `"description":"Why the goals are met`) || !strings.Contains(raw, `"required":["reason"]`) {
		t.Fatalf("schema = %s", raw)
	}
}

func TestToolSchemaOfAliasKeepsItsFields(t *testing.T) {
	_, raw := mustToolSchema(t, "MCP", "get_task")
	if !strings.Contains(raw, `"task_id"`) || !strings.Contains(raw, `"required":["task_id"]`) {
		t.Fatalf("schema = %s", raw)
	}
	_, raw = mustToolSchema(t, "", "list_goals")
	if raw != `{"properties":{},"type":"object"}` {
		t.Fatalf("schema of a tool with no input = %s", raw)
	}
}

func TestToolSchemaDoesNotRequireConditionalFields(t *testing.T) {
	for _, tool := range []string{"set_goals", "add_intent", "record_fact", "set_constraints"} {
		if schema, raw := mustToolSchema(t, "", tool); schema["required"] != nil {
			t.Errorf("%s requires a field that a batch call does not have: %s", tool, raw)
		}
	}
}

func TestToolSchemaCallersDoNotShareData(t *testing.T) {
	first, _ := mustToolSchema(t, "", "set_goals")
	delete(first, "properties")
	if second, _ := mustToolSchema(t, "", "set_goals"); second["properties"] == nil {
		t.Fatal("a caller changed the schema of a different caller")
	}
}

func TestToolSchemaRefusesUnknownTool(t *testing.T) {
	if _, err := ToolSchema("", "not_a_tool"); err == nil {
		t.Fatal("a tool with no contract got a schema")
	}
}

func TestSimplifySchemaRefusesBadReferences(t *testing.T) {
	for _, raw := range []string{
		`{"properties":{"a":{"$ref":"#/$defs/missing"}}}`,
		`{"$defs":{"a":{"$ref":"#/$defs/a"}},"properties":{"a":{"$ref":"#/$defs/a"}}}`,
		`{"$defs":{"a":{"properties":{"a":{"$ref":"#/$defs/a"}}}},"properties":{"a":{"$ref":"#/$defs/a"}}}`,
		`{"properties":{"a":{"anyOf":[]}}}`,
		`[]`,
	} {
		if out, err := simplifySchema([]byte(raw), nil); err == nil {
			t.Errorf("%s gave %s", raw, out)
		}
	}
}
