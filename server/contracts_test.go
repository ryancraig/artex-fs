package server

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	cueschema "github.com/infrashift/lantern/internal/schema"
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
		raw, rerr := os.ReadFile(path)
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
	var contracts strings.Builder
	for _, text := range readSources(t, "../schema/*.cue") {
		contracts.WriteString(text)
	}
	for _, tool := range (&Server{}).mcpTools() {
		code.WriteString(`"` + cueschema.ToolDefinition("MCP", tool.Name) + `"`)
	}
	for _, tool := range contractTools() {
		code.WriteString(`"` + cueschema.ToolDefinition("", tool.Name()) + `"`)
	}
	defined := regexp.MustCompile(`(?m)^(#\w+):`)
	for _, match := range defined.FindAllStringSubmatch(contracts.String(), -1) {
		used := regexp.MustCompile(regexp.QuoteMeta(match[1]) + `\b`)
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

// TestMCPToolSchemasAgreeWithContracts compares each schema that a client sees
// with the CUE contract that the server applies.
func TestMCPToolSchemasAgreeWithContracts(t *testing.T) {
	validator, err := cueschema.Shared()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	for _, tool := range s.mcpTools() {
		definition := cueschema.ToolDefinition("MCP", tool.Name)
		fields, ferr := validator.Fields(definition)
		if ferr != nil {
			t.Errorf("%s: %v", tool.Name, ferr)
			continue
		}
		compareToolSchema(t, tool.Name, tool.Schema, fields)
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
	return append(tools, s.toolCompleteFindingCaseReview())
}

// TestAgentToolSchemasAgreeWithContracts compares each schema that the model
// sees with the CUE contract that the tool applies.
func TestAgentToolSchemasAgreeWithContracts(t *testing.T) {
	validator, err := cueschema.Shared()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range contractTools() {
		fields, ferr := validator.Fields(cueschema.ToolDefinition("", tool.Name()))
		if ferr != nil {
			t.Errorf("%s: %v", tool.Name(), ferr)
			continue
		}
		if tool.Name() == "record_fact" {
			// The host adds this field to the schema when the setting is on.
			delete(fields, "intelligence")
		}
		compareToolSchema(t, tool.Name(), tool.InputSchema(), fields)
	}
}

func compareToolSchema(t *testing.T, name string, schema map[string]any, fields map[string]bool) {
	t.Helper()
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Errorf("%s: the schema has no properties", name)
		return
	}
	required := map[string]bool{}
	switch list := schema["required"].(type) {
	case []string:
		for _, field := range list {
			required[field] = true
		}
	case []any:
		for _, field := range list {
			required[fmt.Sprint(field)] = true
		}
	}
	for field := range properties {
		if _, exists := fields[field]; !exists {
			t.Errorf("%s: the contract has no field %q", name, field)
		}
	}
	for field, need := range fields {
		if _, exists := properties[field]; !exists {
			t.Errorf("%s: the tool schema has no field %q", name, field)
		}
		// A batch tool needs this field only when the list is absent. A tool
		// schema cannot tell that to the model, but its description does.
		conditional := need && (properties["goals"] != nil || properties["intents"] != nil ||
			properties["facts"] != nil || properties["constraints"] != nil)
		if need != required[field] && !conditional {
			t.Errorf("%s: field %q is required in only one of the two", name, field)
		}
	}
}
