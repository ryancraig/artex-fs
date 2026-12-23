package server

import (
	"bytes"
	"text/template"
	"text/template/parse"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// maxTemplateWalkNodes limits the parse nodes that templateFields visits.
const maxTemplateWalkNodes = 1 << 20

// globalPromptVars returns the runtime variables that each agent (built-in and
// custom) can use, whatever its own catalog holds. Each agent's render path
// fills them (see agent.nowStr, which it renders again each turn). So a
// prompt can always use {{.Now}}, for example to find the time since a fixed
// start stamp.
func globalPromptVars() []db.PromptVar {
	return []db.PromptVar{
		{Name: "Now", Description: "Current time in UTC, rounded down to the hour. A prompt that uses it changes one time each hour, and the next call then pays the full input price for that prompt, because the prompt cache does not match", Example: "2026-08-11 14:00 UTC", Source: "runtime"},
		{Name: "DataDir", Description: "Server data root directory (the root of all task/session artifacts; each agent actually writes to a subdirectory under it, e.g. <DataDir>/<taskID>)", Example: "/app/data", Source: "runtime"},
	}
}

// withGlobalVars adds the global runtime vars to the catalog of an agent, so
// the template check, the UI variable list and the preview know {{.Now}}.
// The function drops a stored catalog entry that has the name of a global var.
// The global var wins, because the render path uses it. So the list keeps
// unique names, and the UI never gets two entries with one key.
func withGlobalVars(vars []db.PromptVar) []db.PromptVar {
	globals := globalPromptVars()
	globalNames := make(map[string]bool, len(globals))
	for _, g := range globals {
		globalNames[g.Name] = true
	}
	out := make([]db.PromptVar, 0, len(vars)+len(globals))
	for _, v := range vars {
		if globalNames[v.Name] {
			continue // the global runtime var replaces it
		}
		out = append(out, v)
	}
	out = append(out, globals...)
	assert.That(len(out) >= len(globals), "the result must hold each global var")
	return out
}

// validateTemplate parses the template and refuses each {{.Var}} that is not in
// the catalog. It returns "" for a good template, and an error message if not.
func validateTemplate(tmpl string, catalog []db.PromptVar) string {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "template syntax error: " + err.Error()
	}
	allowed := map[string]bool{}
	for _, v := range catalog {
		allowed[v.Name] = true
	}
	for _, name := range templateFields(t) {
		if !allowed[name] {
			return "variable {{." + name + "}} is not in this agent's allowed list"
		}
	}
	return ""
}

// renderPrompt renders with example values (catalog example overridden by sample).
func renderPrompt(tmpl string, catalog []db.PromptVar, sample map[string]string) (string, error) {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	data := map[string]any{}
	for _, v := range catalog {
		data[v.Name] = v.Example
	}
	for k, val := range sample {
		data[k] = val
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// templateFields returns the distinct top-level {{.X}} field names that the
// template uses. The template check compares them with the catalog.
func templateFields(t *template.Template) []string {
	assert.That(t != nil, "template must not be nil")
	seen := map[string]bool{}
	var out []string
	if t.Tree == nil {
		return out
	}
	stack := []parse.Node{t.Root}
	for steps := 0; len(stack) > 0 && steps < maxTemplateWalkNodes; steps++ {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		pipe, children := templateNodeParts(n)
		out = appendPipeFields(out, seen, pipe)
		for i := len(children) - 1; i >= 0; i-- {
			stack = append(stack, children[i])
		}
	}
	assert.That(len(out) == len(seen), "each field name must occur one time")
	return out
}

// templateNodeParts returns the pipeline of a template node and its child
// nodes in their source order.
func templateNodeParts(n parse.Node) (*parse.PipeNode, []parse.Node) {
	switch x := n.(type) {
	case *parse.ListNode:
		if x == nil {
			return nil, nil
		}
		return nil, x.Nodes
	case *parse.ActionNode:
		return x.Pipe, nil
	case *parse.IfNode:
		return x.Pipe, []parse.Node{x.List, x.ElseList}
	case *parse.RangeNode:
		return x.Pipe, []parse.Node{x.List, x.ElseList}
	case *parse.WithNode:
		return x.Pipe, []parse.Node{x.List, x.ElseList}
	}
	return nil, nil
}

// appendPipeFields adds the new top-level field names of one pipeline to out.
func appendPipeFields(out []string, seen map[string]bool, p *parse.PipeNode) []string {
	assert.That(seen != nil, "seen set must not be nil")
	if p == nil {
		return out
	}
	for _, cmd := range p.Cmds {
		for _, arg := range cmd.Args {
			if f, ok := arg.(*parse.FieldNode); ok && len(f.Ident) > 0 && !seen[f.Ident[0]] {
				seen[f.Ident[0]] = true
				out = append(out, f.Ident[0])
			}
		}
	}
	return out
}
