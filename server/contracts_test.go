package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	cueschema "github.com/infrashift/lantern/internal/schema"
	"github.com/infrashift/lantern/oast"
	"github.com/infrashift/lantern/traffic"
)

func readSources(t *testing.T, pattern string) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(pattern)
	if err != nil || len(paths) == 0 {
		t.Fatalf("no files for %s: %v", pattern, err)
	}
	out := make(map[string]string, len(paths))
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Clean(path))
		if rerr != nil {
			t.Fatal(rerr)
		}
		out[path] = string(raw)
	}
	return out
}

// TestHandlersUseContracts refuses a handler that reads a JSON body without a
// CUE definition.
func TestHandlersUseContracts(t *testing.T) {
	validator, err := cueschema.Shared()
	if err != nil {
		t.Fatal(err)
	}
	raw := regexp.MustCompile(`json\.NewDecoder\([^)\n]*r\.Body|io\.ReadAll\(r\.Body\)`)
	call := regexp.MustCompile(`decode(?:Optional)?Body\(w, r, [^,]+, ("#\w+"|definition),`)
	name := regexp.MustCompile(`"(#[A-Z]\w+)"[,)]`)
	for path, text := range readSources(t, "*.go") {
		if match := raw.FindString(text); match != "" && path != "traffic_har.go" {
			t.Errorf("%s reads a body without a contract: %s", path, match)
		}
		if path != "validate.go" && strings.Count(text, "Body(w, r, ") != len(call.FindAllString(text, -1)) {
			t.Errorf("%s: a decodeBody call has no literal definition", path)
		}
		for _, match := range name.FindAllStringSubmatch(text, -1) {
			if !validator.HasDefinition(match[1]) {
				t.Errorf("%s uses the unknown definition %s", path, match[1])
			}
		}
	}
}

// TestEachDefinitionHasAUser refuses a contract that no code applies.
func TestEachDefinitionHasAUser(t *testing.T) {
	var code strings.Builder
	for _, dir := range []string{".", "../agent", "../guard", "../report", "../intercept", "../config", "../cmd/*", "../db"} {
		for _, text := range readSources(t, filepath.Join(dir, "*.go")) {
			code.WriteString(text)
		}
	}
	// Only this test compares the /api responses with their contracts.
	responses, err := os.ReadFile("responses_test.go")
	if err != nil {
		t.Fatal(err)
	}
	code.Write(responses)
	var contracts strings.Builder
	for _, text := range readSources(t, "../schema/*.cue") {
		contracts.WriteString(text)
	}
	for _, tool := range (&Server{}).mcpTools() {
		code.WriteString(`"` + cueschema.ToolDefinition("MCP", tool.Name) + `"`)
		if !tool.NoResultContract {
			code.WriteString(`"` + cueschema.ResultDefinition("MCP", tool.Name) + `"`)
		}
	}
	for _, tool := range contractTools() {
		code.WriteString(`"` + cueschema.ToolDefinition("", tool.Name()) + `"`)
	}
	defined := regexp.MustCompile(`(?m)^(#\w+):`)
	for _, match := range defined.FindAllStringSubmatch(contracts.String(), -1) {
		used := regexp.MustCompile(regexp.QuoteMeta(match[1]) + `\b`)
		// A tool with a definition for the model alone has the suffix Schema.
		if base, ok := strings.CutSuffix(match[1], "Schema"); ok && strings.Contains(code.String(), `"`+base+`Input"`) {
			continue
		}
		if !strings.Contains(code.String(), `"`+match[1]+`"`) && len(used.FindAllString(contracts.String(), 2)) < 2 {
			t.Errorf("no code uses %s", match[1])
		}
	}
}

// TestRequestContractsAreClosed sends an unknown field to each request
// contract. The error must name the field.
func TestRequestContractsAreClosed(t *testing.T) {
	validator, err := cueschema.Shared()
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`"(#\w+(?:Request|Policy))"`)
	seen := map[string]bool{}
	for _, text := range readSources(t, "*.go") {
		for _, match := range call.FindAllStringSubmatch(text, -1) {
			seen[match[1]] = true
		}
	}
	if len(seen) < 80 {
		t.Fatalf("found only %d request contracts", len(seen))
	}
	for definition := range seen {
		verr := validator.Verify(definition, []byte(`{"not_a_field":1}`), nil)
		if verr == nil || !strings.Contains(verr.Error(), "not_a_field") {
			t.Errorf("%s accepts an unknown field: %v", definition, verr)
		}
	}
}

// contractTools returns each built-in tool that an agent can use.
func contractTools() []actool.CoreTool {
	s := &Server{m: &Manager{}}
	tools := agent.NewToolSet(nil, "").AllDomainTools()
	tools = append(tools, agent.NewToolSet(nil, "").PlannerTools()...)
	tools = append(tools, s.orchestrationTools()...)
	tools = append(tools, s.platformTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, traffic.SeedToolMetas()...)
	tools = append(tools, oast.SeedToolMetas()...)
	return append(tools, s.toolCompleteFindingCaseReview())
}

// TestToolSchemasComeFromContracts keeps the text that the models and the MCP
// clients see. When you change a contract, run this test with
// UPDATE_TOOL_SCHEMAS=1 and read the difference.
func TestToolSchemasComeFromContracts(t *testing.T) {
	schemas := map[string]any{}
	for _, tool := range contractTools() {
		schemas[tool.Name()] = tool.InputSchema()
	}
	for _, tool := range (&Server{}).mcpTools() {
		schema, err := cueschema.ToolSchema("MCP", tool.Name)
		if err != nil {
			t.Fatal(err)
		}
		schemas["mcp/"+tool.Name] = schema
	}
	got, err := json.MarshalIndent(schemas, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"$ref", "$defs", "$schema", "anyOf", "oneOf", "allOf", "prefixItems"} {
		if strings.Contains(string(got), `"`+key+`":`) {
			t.Errorf("a tool schema has %s, which some model providers refuse", key)
		}
	}
	const golden = "testdata/tool_schemas.json"
	if os.Getenv("UPDATE_TOOL_SCHEMAS") == "1" {
		if writeErr := os.WriteFile(golden, append(got, '\n'), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(got)+"\n" {
		t.Errorf("the tool schemas differ from %s", golden)
	}
}
