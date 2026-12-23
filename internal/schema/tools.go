package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// ToolDefinition returns the name of the CUE contract for the input of a tool.
// For the tool list_tasks and the prefix MCP, it is #MCPListTasksInput.
func ToolDefinition(prefix, tool string) string {
	return definitionName(prefix, tool, "Input")
}

// ResultDefinition returns the name of the CUE contract for the result of a tool.
func ResultDefinition(prefix, tool string) string {
	return definitionName(prefix, tool, "Result")
}

// VerifyResult compares the JSON result of a tool with its closed contract.
func VerifyResult(prefix, tool, result string) error {
	assert.That(tool != "", "tool name must not be empty")
	v, err := Shared()
	if err != nil {
		return err
	}
	assert.That(v != nil, "validator must not be nil")
	return v.Verify(ResultDefinition(prefix, tool), []byte(result), nil)
}

func definitionName(prefix, tool, suffix string) string {
	assert.That(tool != "", "tool name must not be empty")
	assert.That(!strings.HasPrefix(prefix, "#"), "prefix must not have the number sign")
	var name strings.Builder
	for _, word := range strings.Split(tool, "_") {
		if word != "" {
			name.WriteString(strings.ToUpper(word[:1]) + word[1:])
		}
	}
	return "#" + prefix + name.String() + suffix
}

// VerifyTool compares the input of a tool with its closed contract and returns
// the input for the tool. An empty input is an empty object. A top-level null
// is the same as an absent field, because models send null for optional fields.
func VerifyTool(prefix, tool string, input json.RawMessage) (json.RawMessage, error) {
	assert.That(tool != "", "tool name must not be empty")
	body := bytes.TrimSpace(input)
	if len(body) == 0 || bytes.Equal(body, []byte("null")) {
		body = []byte("{}")
	}
	body, err := dropNulls(body)
	if err != nil {
		return nil, err
	}
	v, err := Shared()
	if err != nil {
		return nil, err
	}
	assert.That(v != nil, "validator must not be nil")
	return body, v.Verify(ToolDefinition(prefix, tool), body, nil)
}

func dropNulls(body []byte) ([]byte, error) {
	assert.That(len(body) > 0, "body must not be empty")
	if !bytes.Contains(body, []byte("null")) {
		return body, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, fmt.Errorf("the input must be a JSON object: %w", err)
	}
	for name, value := range fields {
		if bytes.Equal(value, []byte("null")) {
			delete(fields, name)
		}
	}
	out, err := json.Marshal(fields)
	assert.That(err != nil || len(out) > 0, "an object must have text")
	return out, err
}
