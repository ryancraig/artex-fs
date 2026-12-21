package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

// ToolSeed describes one built-in tool for database catalog seed writes.
// Key matches CoreTool.Name, Desc and Schema describe the tool, and Agents lists default bindings.
type ToolSeed struct {
	Key    string
	Desc   string
	Schema map[string]any
	Agents []string
}

// builtinToolsByAgent builds each agent's domain tools from a nil-store ToolSet.
// Constructors do not access stores at build time, so callers read metadata safely.
func builtinToolsByAgent() map[string][]actool.CoreTool {
	ts := NewToolSet(nil, "")
	out := map[string][]actool.CoreTool{
		"mainagent":    ts.MainAgentTools(),
		"planner":      ts.PlannerTools(),
		"worker":       ts.WorkerTools(),
		"goals":        {ts.setGoals(), ts.setConstraints()},
		"auto":         {ts.addFinding(), ts.insertAssets(), ts.addCompanyScope(), ts.listAssets(), ts.listCompanies()},
		"asset_mapper": {ts.listAssets(), ts.listCompanies()},
		"pentest":      {ts.listAssets(), ts.insertAssets(), ts.addFinding(), ts.listFindings(), ts.listCompanies()},
	}
	assert.That(len(out) == 7, "builtin tool map must cover all 7 catalog agents")
	assert.That(ts != nil, "seed tool set must not be nil")
	return out
}

// isDefaultUnbound reports whether a tool enters the catalog with empty default bindings.
func isDefaultUnbound(key string) bool {
	unbound := key == "goal_met"
	assert.That(key != "" || !unbound, "empty tool key cannot be default-unbound")
	return unbound
}

// BuiltinToolSeeds merges all built-in agent tool sets into a deduplicated seed list.
func BuiltinToolSeeds() []ToolSeed {
	byAgent := builtinToolsByAgent()
	order := []string{"mainagent", "goals", "planner", "worker", "auto", "asset_mapper", "pentest"}

	type acc struct {
		tool   actool.CoreTool
		agents []string
	}
	m := map[string]*acc{}
	var keys []string
	for _, ak := range order {
		for _, t := range byAgent[ak] {
			a, ok := m[t.Name()]
			if !ok {
				a = &acc{tool: t}
				m[t.Name()] = a
				keys = append(keys, t.Name())
			}
			a.agents = append(a.agents, ak)
		}
	}

	out := make([]ToolSeed, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		agents := a.agents
		if isDefaultUnbound(k) {
			agents = []string{}
		}
		out = append(out, ToolSeed{
			Key:    k,
			Desc:   a.tool.Description(),
			Schema: a.tool.InputSchema(),
			Agents: agents,
		})
	}
	assert.That(len(out) == len(keys), "seed count must match unique tool key count")
	assert.That(len(out) > 0, "builtin tool seeds must not be empty")
	return out
}

// DecorateTool wraps t with overridden description, schema, and scalar parameter defaults.
// Empty desc or schema falls back to the wrapped tool values.
func DecorateTool(t actool.CoreTool, desc string, schema map[string]any) actool.CoreTool {
	assert.That(t != nil, "decorated tool must not be nil")
	if desc == "" {
		desc = t.Description()
	}
	if len(schema) == 0 {
		schema = t.InputSchema()
	}
	out := &overriddenTool{CoreTool: t, desc: desc, schema: schema}
	assert.That(out.CoreTool != nil, "overridden tool must preserve inner tool")
	return out
}

type overriddenTool struct {
	actool.CoreTool
	desc   string
	schema map[string]any
}

func (o *overriddenTool) Description() string {
	assert.That(o != nil, "overridden tool must not be nil")
	out := o.desc
	assert.That(out == o.desc, "overridden description mismatch")
	return out
}

func (o *overriddenTool) InputSchema() map[string]any {
	assert.That(o != nil, "overridden tool must not be nil")
	return o.schema
}

func (o *overriddenTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	assert.That(o != nil && o.CoreTool != nil, "overridden tool must wrap a tool")
	assert.That(ctx != nil, "tool call context must not be nil")
	return o.CoreTool.Call(ctx, injectDefaults(in, o.schema), tc)
}

// injectDefaults fills absent or empty scalar defaults declared in schema into in.
func injectDefaults(in json.RawMessage, schema map[string]any) json.RawMessage {
	defs := scalarDefaults(schema)
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return in
		}
	}
	changed := false
	for k, dv := range defs {
		if cur, ok := m[k]; !ok || isEmptyJSON(cur) {
			m[k] = dv
			changed = true
		}
	}
	if !changed {
		return in
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	assert.That(len(b) > 0, "marshaled default-injected JSON must not be empty")
	assert.That(changed, "marshal path runs only when input changed")
	return b
}

// scalarDefaults extracts scalar default values from schema properties.
func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, ok := schema["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		p, pOK := raw.(map[string]any)
		if !pOK {
			continue
		}
		dv, dvOK := p["default"]
		if !dvOK || dv == nil {
			continue
		}
		switch p["type"] {
		case "string", "integer", "number", "boolean":
			if b, err := json.Marshal(dv); err == nil {
				out[name] = b
			}
		}
	}
	assert.That(len(out) <= len(props), "scalar defaults cannot exceed property count")
	assert.That(out != nil, "scalar defaults map must not be nil")
	return out
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := string(raw)
	empty := s == "null" || s == `""`
	assert.That(!empty || len(s) >= 2, "empty JSON literal has at least two bytes")
	return empty
}
