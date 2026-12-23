package schema

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"cuelang.org/go/cue"
	"cuelang.org/go/encoding/jsonschema"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxSchemaNodes = 4096
	refPrefix      = "#/$defs/"
)

// ToolSchema returns the JSON Schema that a model or an MCP client gets for the
// input of a tool. It comes from the CUE contract of the tool, and each
// description comes from a CUE comment. A definition with the suffix Schema
// has priority, for a tool that checks the items of a list one by one.
func ToolSchema(prefix, tool string) (map[string]any, error) {
	assert.That(tool != "", "tool name must not be empty")
	v, err := Shared()
	if err != nil {
		return nil, err
	}
	raw, err := v.toolSchema(ToolDefinition(prefix, tool))
	if err != nil {
		return nil, fmt.Errorf("schema of tool %s: %w", tool, err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("schema of tool %s: %w", tool, err)
	}
	assert.That(out["type"] == "object", "a tool schema must be an object")
	return out, nil
}

// toolSchema makes the schema of a definition one time and then keeps its text.
func (v *Validator) toolSchema(definition string) ([]byte, error) {
	assert.That(v != nil && v.ctx != nil, "validator must be initialized")
	v.mu.Lock()
	defer v.mu.Unlock()
	if raw, ok := v.tools[definition]; ok {
		return raw, nil
	}
	def := v.schema.LookupPath(cue.ParsePath(strings.TrimSuffix(definition, "Input") + "Schema"))
	if !def.Exists() {
		def = v.schema.LookupPath(cue.ParsePath(definition))
	}
	if !def.Exists() {
		return nil, fmt.Errorf("schema has no definition %q", definition)
	}
	expr, err := jsonschema.Generate(def, nil)
	if err != nil {
		return nil, err
	}
	raw, err := v.ctx.BuildExpr(expr).MarshalJSON()
	if err != nil {
		return nil, err
	}
	required, err := v.alwaysRequired(def)
	if err != nil {
		return nil, err
	}
	raw, err = simplifySchema(raw, required)
	if err != nil {
		return nil, err
	}
	if v.tools == nil {
		v.tools = make(map[string][]byte)
	}
	v.tools[definition] = raw
	assert.That(len(raw) > 0, "a tool schema must have text")
	return raw, nil
}

// alwaysRequired returns the fields that each input must have. A batch tool
// needs some fields only when its list is absent. JSON Schema can not tell that
// at the top level, so the schema must not show those fields as required.
func (v *Validator) alwaysRequired(def cue.Value) ([]string, error) {
	assert.That(def.Exists(), "definition must exist")
	required, lists, err := requiredFields(def)
	if err != nil {
		return nil, err
	}
	for _, list := range lists {
		filled := def.FillPath(cue.MakePath(cue.Str(list)), v.ctx.CompileString("[_, ...]"))
		withList, _, ferr := requiredFields(filled)
		if ferr != nil {
			return nil, ferr
		}
		required = slices.DeleteFunc(required, func(name string) bool {
			return !slices.Contains(withList, name)
		})
	}
	assert.That(len(required) <= maxDefinitionFields, "a definition has too many required fields")
	return required, nil
}

// requiredFields returns the names of the required fields and of the optional
// lists.
func requiredFields(def cue.Value) (required, lists []string, err error) {
	assert.That(def.Exists(), "definition must exist")
	iter, err := def.Fields(cue.Optional(true))
	if err != nil {
		return nil, nil, fmt.Errorf("read the fields: %w", err)
	}
	for iter.Next() {
		name := iter.Selector().Unquoted()
		if iter.FieldType()&cue.OptionalConstraint == 0 {
			required = append(required, name)
		} else if iter.Value().IncompleteKind() == cue.ListKind {
			lists = append(lists, name)
		}
	}
	assert.That(len(lists) <= maxDefinitionFields, "a definition has too many lists")
	return required, lists, nil
}

// simplifySchema changes the generated schema to the small part of JSON Schema
// that each model provider reads. It puts each reference in line and removes
// the rules that only the CUE contract applies.
func simplifySchema(raw []byte, required []string) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("read the generated schema: %w", err)
	}
	defs, ok := root["$defs"].(map[string]any)
	assert.That(ok || root["$defs"] == nil, "schema definitions must be an object")
	delete(root, "$defs")
	delete(root, "$schema")
	pending := []map[string]any{root}
	for count := 0; len(pending) > 0; count++ {
		if count >= maxSchemaNodes {
			return nil, fmt.Errorf("the schema has more than %d parts, or it refers to itself", maxSchemaNodes)
		}
		node := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if err := simplifyNode(node, defs); err != nil {
			return nil, err
		}
		pending = append(pending, childSchemas(node)...)
	}
	delete(root, "required")
	if len(required) > 0 {
		root["required"] = required
	}
	// CUE gives a constant for a contract that has no fields.
	delete(root, "const")
	root["type"] = "object"
	if root["properties"] == nil {
		root["properties"] = map[string]any{}
	}
	if err := dropRepeatedText(root); err != nil {
		return nil, err
	}
	assert.That(root["$defs"] == nil, "definitions must be in line")
	return json.Marshal(root)
}

func simplifyNode(node, defs map[string]any) error {
	assert.That(node != nil, "schema node must not be nil")
	for depth := 0; node["$ref"] != nil || node["anyOf"] != nil; depth++ {
		if depth >= 16 {
			return fmt.Errorf("a schema reference is too deep")
		}
		source, err := nextSource(node, defs)
		if err != nil {
			return err
		}
		if err := mergeSchema(node, source); err != nil {
			return err
		}
	}
	for _, key := range []string{"not", "pattern", "exclusiveMinimum", "minItems", "prefixItems"} {
		delete(node, key)
	}
	if _, ok := node["additionalProperties"].(bool); ok {
		delete(node, "additionalProperties")
	}
	if types, ok := node["type"].([]any); ok && len(types) > 0 {
		node["type"] = types[0]
	}
	if values, ok := node["enum"].([]any); ok {
		node["enum"], node["type"] = nonEmptyValues(values), "string"
	}
	assert.That(node["$ref"] == nil, "a reference must be in line")
	return nil
}

// nextSource returns the target of a reference, or the first choice that is not
// an empty string.
// The contract accepts each choice, but the model needs only one.
func nextSource(node, defs map[string]any) (map[string]any, error) {
	assert.That(node != nil, "schema node must not be nil")
	if ref, ok := node["$ref"].(string); ok {
		delete(node, "$ref")
		source, found := defs[strings.TrimPrefix(ref, refPrefix)].(map[string]any)
		if !found {
			return nil, fmt.Errorf("schema has no definition for %s", ref)
		}
		return source, nil
	}
	choices, ok := node["anyOf"].([]any)
	delete(node, "anyOf")
	if !ok || len(choices) == 0 {
		return nil, fmt.Errorf("a schema choice has no items")
	}
	assert.That(node["$ref"] == nil, "a choice must not have a reference")
	for _, choice := range choices {
		source, isSchema := choice.(map[string]any)
		if isSchema && source["const"] != "" {
			return source, nil
		}
	}
	return nil, fmt.Errorf("a schema choice has no usable item")
}

// mergeSchema copies the keys that node does not have. The description of the
// field has priority over the description of the definition.
func mergeSchema(node, source map[string]any) error {
	assert.That(node != nil && source != nil, "schemas must not be nil")
	raw, err := json.Marshal(source)
	if err != nil {
		return fmt.Errorf("copy a schema: %w", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("copy a schema: %w", err)
	}
	for key, value := range fields {
		if _, exists := node[key]; !exists {
			node[key] = value
		}
	}
	assert.That(len(node) >= len(fields), "a merge must keep each key")
	return nil
}

func childSchemas(node map[string]any) []map[string]any {
	assert.That(node != nil, "schema node must not be nil")
	var out []map[string]any
	if properties, ok := node["properties"].(map[string]any); ok {
		for _, value := range properties {
			if child, isSchema := value.(map[string]any); isSchema {
				out = append(out, child)
			}
		}
	}
	for _, key := range []string{"items", "additionalProperties"} {
		if child, ok := node[key].(map[string]any); ok {
			out = append(out, child)
		}
	}
	assert.That(len(out) <= maxDefinitionFields, "a schema has too many fields")
	return out
}

func nonEmptyValues(values []any) []any {
	assert.That(len(values) > 0, "a value list must not be empty")
	out := make([]any, 0, len(values))
	for _, value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	assert.That(len(out) <= len(values), "a filter must not add values")
	return out
}

// dropRepeatedText removes the descriptions from a field of a list item when
// the tool has the same field at its top level. The model reads each schema on
// each turn, so repeated text uses tokens and gives no new information.
func dropRepeatedText(root map[string]any) error {
	fields, ok := root["properties"].(map[string]any)
	assert.That(ok, "a tool schema must have properties")
	for _, value := range fields {
		list, isSchema := value.(map[string]any)
		if !isSchema {
			continue
		}
		items, isSchema := list["items"].(map[string]any)
		if !isSchema {
			continue
		}
		for _, item := range childSchemas(map[string]any{"properties": repeatedFields(items, fields)}) {
			if err := dropText(item); err != nil {
				return err
			}
		}
	}
	assert.That(len(fields) <= maxDefinitionFields, "a schema has too many fields")
	return nil
}

func repeatedFields(items, fields map[string]any) map[string]any {
	assert.That(items != nil && fields != nil, "schemas must not be nil")
	out := map[string]any{}
	properties, ok := items["properties"].(map[string]any)
	if !ok {
		return out
	}
	for name, value := range properties {
		if fields[name] != nil {
			out[name] = value
		}
	}
	assert.That(len(out) <= len(properties), "a filter must not add fields")
	return out
}

func dropText(schema map[string]any) error {
	assert.That(schema != nil, "schema must not be nil")
	pending := []map[string]any{schema}
	for count := 0; len(pending) > 0; count++ {
		if count >= maxSchemaNodes {
			return fmt.Errorf("the schema has more than %d parts", maxSchemaNodes)
		}
		node := pending[len(pending)-1]
		pending = append(pending[:len(pending)-1], childSchemas(node)...)
		delete(node, "description")
	}
	assert.That(schema["description"] == nil, "the text must not stay in the schema")
	return nil
}
