package agent

import (
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const maxGeminiSchemaNodes = 4096

// sanitizeGeminiTopSchema prepares a tool schema for Gemini FunctionDeclaration.
// It returns nil for object schemas without properties because Gemini rejects them.
func sanitizeGeminiTopSchema(schema map[string]any) map[string]any {
	if len(schema) == 0 {
		return nil
	}
	clean := sanitizeGeminiSchema(schema)
	if len(clean) == 0 {
		return nil
	}
	if typ, ok := clean["type"].(string); ok && strings.EqualFold(typ, "object") {
		props, propOK := clean["properties"].(map[string]any)
		if !propOK || len(props) == 0 {
			return nil
		}
	}
	assert.That(clean != nil, "sanitized top schema must not be nil")
	return clean
}

type schemaWorkItem struct {
	src        map[string]any
	parentMap  map[string]any
	parentKey  string
	parentList *[]any
}

type schemaFinalizeTask struct {
	out         map[string]any
	rawRequired any
	schemaType  string
	isRoot      bool
}

// sanitizeGeminiSchema converts a JSON Schema tree into Gemini's OpenAPI 3.0 subset
// iteratively with an explicit work stack.
func sanitizeGeminiSchema(root map[string]any) map[string]any {
	if len(root) == 0 {
		return nil
	}
	holder := map[string]any{}
	stack := []schemaWorkItem{{src: root, parentMap: holder, parentKey: "root"}}
	var finalizers []*schemaFinalizeTask

	for steps := 0; len(stack) > 0 && steps < maxGeminiSchemaNodes; steps++ {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		out, fin, children := sanitizeGeminiNode(item.src, item.parentKey == "root" && item.parentMap != nil)
		if out == nil {
			continue
		}
		attachSanitizedNode(item, out)
		if fin != nil {
			finalizers = append(finalizers, fin)
		}
		for i := len(children) - 1; i >= 0; i-- {
			stack = append(stack, children[i])
		}
	}
	for i := len(finalizers) - 1; i >= 0; i-- {
		finalizeGeminiNode(finalizers[i])
	}
	res, ok := holder["root"].(map[string]any)
	if !ok || len(res) == 0 {
		return map[string]any{"type": "string"}
	}
	assert.That(len(res) > 0, "sanitized schema must not be empty")
	return res
}

func attachSanitizedNode(item schemaWorkItem, out map[string]any) {
	assert.That(out != nil, "sanitized node output must not be nil")
	if item.parentMap != nil {
		item.parentMap[item.parentKey] = out
		assert.That(item.parentMap[item.parentKey] != nil, "attached node must be stored in parent map")
		return
	}
	if item.parentList != nil {
		*item.parentList = append(*item.parentList, out)
		assert.That(len(*item.parentList) > 0, "attached node must extend parent list")
	}
}

func sanitizeGeminiNode(schema map[string]any, isRoot bool) (map[string]any, *schemaFinalizeTask, []schemaWorkItem) {
	if len(schema) == 0 {
		return nil, nil, nil
	}
	schema = collapseNullableUnion(schema)
	out := make(map[string]any, len(schema))
	schemaType := applyGeminiSchemaType(schema, out)
	applyGeminiScalarFields(schema, out, &schemaType)
	children := enqueueGeminiChildSchemas(schema, out, &schemaType)
	fin := &schemaFinalizeTask{
		out:         out,
		rawRequired: schema["required"],
		schemaType:  schemaType,
		isRoot:      isRoot,
	}
	assert.That(out != nil, "sanitized node output map must not be nil")
	return out, fin, children
}

func collapseNullableUnion(schema map[string]any) map[string]any {
	assert.That(schema != nil, "schema map must not be nil")
	for step := 0; step < 8; step++ {
		merged, ok := collapseOneNullableUnion(schema)
		if !ok {
			return schema
		}
		schema = merged
	}
	assert.That(schema != nil, "collapsed schema map must not be nil")
	return schema
}

func collapseOneNullableUnion(schema map[string]any) (map[string]any, bool) {
	assert.That(schema != nil, "schema map must not be nil")
	for _, unionKey := range []string{"anyOf", "oneOf"} {
		rawList, ok := schema[unionKey].([]any)
		if !ok || len(rawList) == 0 {
			continue
		}
		if merged, matched := mergeSingleNullableBranch(schema, rawList); matched {
			assert.That(merged != nil, "merged nullable schema must not be nil")
			return merged, true
		}
	}
	return schema, false
}

func mergeSingleNullableBranch(schema map[string]any, rawList []any) (map[string]any, bool) {
	assert.That(schema != nil, "schema map must not be nil")
	var nonNull []map[string]any
	hasNull := false
	for _, item := range rawList {
		sub, subOK := item.(map[string]any)
		if !subOK {
			continue
		}
		if t, tOK := sub["type"].(string); tOK && strings.EqualFold(t, "null") {
			hasNull = true
			continue
		}
		nonNull = append(nonNull, sub)
	}
	if !hasNull || len(nonNull) != 1 {
		return nil, false
	}
	merged := make(map[string]any, len(nonNull[0])+2)
	for k, v := range nonNull[0] {
		merged[k] = v
	}
	if desc, dOK := schema["description"]; dOK && merged["description"] == nil {
		merged["description"] = desc
	}
	merged["nullable"] = true
	assert.That(merged["nullable"] == true, "merged nullable branch must set nullable")
	return merged, true
}

func applyGeminiSchemaType(schema, out map[string]any) string {
	assert.That(schema != nil, "schema map must not be nil")
	assert.That(out != nil, "output map must not be nil")
	var schemaType string
	switch t := schema["type"].(type) {
	case string:
		schemaType = strings.ToLower(strings.TrimSpace(t))
		if schemaType != "" && schemaType != "null" {
			out["type"] = schemaType
		}
	case []any:
		schemaType = applyGeminiTypeSlice(toStringSlice(t), out)
	case []string:
		schemaType = applyGeminiTypeSlice(t, out)
	}
	return schemaType
}

func applyGeminiTypeSlice(types []string, out map[string]any) string {
	assert.That(out != nil, "output map must not be nil")
	var schemaType string
	for _, raw := range types {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "null" {
			out["nullable"] = true
		} else if schemaType == "" && s != "" {
			schemaType = s
			out["type"] = s
		}
	}
	assert.That(schemaType == "" || out["type"] == schemaType, "resolved slice schema type mismatch")
	return schemaType
}

func applyGeminiScalarFields(schema, out map[string]any, schemaType *string) {
	assert.That(schema != nil, "schema map must not be nil")
	assert.That(out != nil, "output map must not be nil")
	assert.That(schemaType != nil, "schema type pointer must not be nil")
	if desc, ok := schema["description"].(string); ok && desc != "" {
		out["description"] = desc
	}
	if nullable, ok := schema["nullable"].(bool); ok && nullable {
		out["nullable"] = true
	}
	applyGeminiEnumField(schema, out, schemaType)
	if format, ok := schema["format"].(string); ok && isGeminiAllowedFormat(*schemaType, format) {
		out["format"] = format
	}
	for _, k := range []string{"minimum", "maximum", "minItems", "maxItems", "minLength", "maxLength", "minProperties", "maxProperties"} {
		if v, ok := schema[k]; ok {
			out[k] = v
		}
	}
}

func applyGeminiEnumField(schema, out map[string]any, schemaType *string) {
	assert.That(schema != nil, "schema map must not be nil")
	assert.That(out != nil, "output map must not be nil")
	assert.That(schemaType != nil, "schema type pointer must not be nil")
	if constVal, ok := schema["const"]; ok {
		if s, sOK := constVal.(string); sOK {
			out["enum"] = []string{s}
			ensureStringSchemaType(out, schemaType)
		}
		return
	}
	rawEnum, ok := schema["enum"]
	if !ok {
		return
	}
	if enumStrs := toStringSlice(rawEnum); len(enumStrs) > 0 {
		out["enum"] = enumStrs
		ensureStringSchemaType(out, schemaType)
	}
}

func ensureStringSchemaType(out map[string]any, schemaType *string) {
	assert.That(out != nil, "output map must not be nil")
	assert.That(schemaType != nil, "schema type pointer must not be nil")
	if *schemaType == "" {
		*schemaType = "string"
		out["type"] = "string"
	}
	assert.That(*schemaType != "", "schema type must not be empty after ensureStringSchemaType")
}

func enqueueGeminiChildSchemas(schema, out map[string]any, schemaType *string) []schemaWorkItem {
	assert.That(schema != nil, "schema map must not be nil")
	assert.That(out != nil, "output map must not be nil")
	assert.That(schemaType != nil, "schema type pointer must not be nil")
	var children []schemaWorkItem
	if rawProps, ok := schema["properties"].(map[string]any); ok && len(rawProps) > 0 {
		props := make(map[string]any, len(rawProps))
		out["properties"] = props
		for k, v := range rawProps {
			if sub, subOK := v.(map[string]any); subOK {
				children = append(children, schemaWorkItem{src: sub, parentMap: props, parentKey: k})
			}
		}
	}
	if rawItems, ok := schema["items"].(map[string]any); ok {
		children = append(children, schemaWorkItem{src: rawItems, parentMap: out, parentKey: "items"})
	}
	for _, unionKey := range []string{"anyOf", "oneOf"} {
		rawList, ok := schema[unionKey].([]any)
		if !ok || len(rawList) == 0 || out["type"] != nil {
			continue
		}
		listPtr := new([]any)
		out["_pendingAnyOf"] = listPtr
		for _, item := range rawList {
			if sub, subOK := item.(map[string]any); subOK {
				children = append(children, schemaWorkItem{src: sub, parentList: listPtr})
			}
		}
		break
	}
	return children
}

func finalizeGeminiNode(fin *schemaFinalizeTask) {
	assert.That(fin != nil && fin.out != nil, "finalize task and output map required")
	out := fin.out
	schemaType := finalizeGeminiProperties(out, fin.schemaType, fin.rawRequired)
	if items, ok := out["items"].(map[string]any); ok && len(items) > 0 && schemaType == "" {
		schemaType = "array"
		out["type"] = "array"
	}
	if schemaType == "array" && out["items"] == nil {
		out["items"] = map[string]any{"type": "string"}
	}
	finalizeGeminiAnyOf(out)
	if len(out) == 0 {
		out["type"] = "string"
	}
	assert.That(len(out) > 0, "finalized schema node must not be empty")
}

func finalizeGeminiProperties(out map[string]any, schemaType string, rawRequired any) string {
	assert.That(out != nil, "output map must not be nil")
	props, ok := out["properties"].(map[string]any)
	if !ok {
		return schemaType
	}
	if len(props) == 0 {
		delete(out, "properties")
		return schemaType
	}
	if schemaType == "" {
		schemaType = "object"
		out["type"] = "object"
	}
	if rawRequired != nil {
		applyGeminiRequired(out, props, rawRequired)
	}
	assert.That(schemaType != "", "schema with properties must have a type")
	return schemaType
}

func applyGeminiRequired(out, props map[string]any, rawRequired any) {
	assert.That(out != nil && props != nil, "output and properties maps required")
	reqList := toStringSlice(rawRequired)
	kept := make([]string, 0, len(reqList))
	for _, name := range reqList {
		if _, exists := props[name]; exists {
			kept = append(kept, name)
		}
	}
	if len(kept) > 0 {
		out["required"] = kept
	}
	assert.That(len(kept) <= len(reqList), "kept required fields cannot exceed input")
}

func finalizeGeminiAnyOf(out map[string]any) {
	assert.That(out != nil, "output map must not be nil")
	ptr, ok := out["_pendingAnyOf"].(*[]any)
	if !ok {
		return
	}
	delete(out, "_pendingAnyOf")
	if len(*ptr) > 0 && out["type"] == nil {
		out["anyOf"] = *ptr
	}
	assert.That(out["_pendingAnyOf"] == nil, "pending anyOf marker must be cleared")
}

func isGeminiAllowedFormat(schemaType, format string) bool {
	switch schemaType {
	case "string":
		return format == "enum" || format == "date-time"
	case "number":
		return format == "float" || format == "double"
	case "integer":
		return format == "int32" || format == "int64"
	}
	assert.That(schemaType != "string" && schemaType != "number" && schemaType != "integer", "handled format types return above")
	return false
}

func toStringSlice(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, elem := range list {
			if s, ok := elem.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
