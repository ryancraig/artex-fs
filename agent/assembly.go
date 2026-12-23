package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/toolguard"
	"github.com/infrashift/lantern/internal/untrusted"
)

// DeferredInfo carries deferred MCP tool metadata and prompt strings.
// UnlockSkill unlocks MCP tools for a named skill on session resume.
type DeferredInfo struct {
	IntelligenceGuidance string
	CaseGuidance         string
	FindingGuidance      string
	Deferred             []string
	GlobalNames          []string
	Unlock               *actool.UnlockSet
	UnlockSkill          SkillUnlocker
}

// AugmentTools merges base tools with skill and MCP tools from RuntimeHooks.
// Callers must defer the returned ToolCleanup to close spawned MCP clients.
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, ToolCleanup) {
	assert.That(ctx != nil, "context must not be nil")
	hooks := RuntimeHooksFrom(ctx)
	var cleanup ToolCleanup = NoopCleanup{}
	out := base
	extra, def, cl := hooks.AugmentTools(ctx, agentKey)
	if cl != nil {
		cleanup = cl
	}
	if len(extra) > 0 {
		out = append(append([]actool.CoreTool{}, base...), extra...)
	}
	// Apply tool table overrides after extra tools so MCP and skill entries pass through.
	out = hooks.ResolveTools(ctx, agentKey, out)
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		out = historicalFindingCaseTools(out)
	}
	out, def.FindingGuidance = findingWorkflowTools(ctx, agentKey, out)
	out, def.CaseGuidance = findingCaseWorkflow(agentKey, out)
	out, def.IntelligenceGuidance = intelligenceWorkflow(ctx, out)
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		def.FindingGuidance = ""
		def.CaseGuidance += historicalFindingReviewGuidance
	}
	for i, t := range out {
		out[i] = guardPanic(t)
	}
	assert.That(cleanup != nil, "tool cleanup must not be nil")
	return out, def, cleanup
}

// guardedDefaultTools replaces Bash with toolguard.NewBash before hook wrappers.
func guardedDefaultTools() []actool.CoreTool {
	tools := actool.DefaultTools()
	for i, t := range tools {
		if t.Name() == "Bash" {
			tools[i] = toolguard.NewBash()
		}
	}
	assert.That(tools != nil, "default tools slice must not be nil")
	assert.That(len(tools) > 0, "default tools slice must not be empty")
	return tools
}

// guardPanic wraps a tool so a panic becomes an ordinary tool error.
// The harness runs each tool on its own goroutine, so an unrecovered panic ends the process.
func guardPanic(t actool.CoreTool) actool.CoreTool {
	assert.That(t != nil, "tool must not be nil")
	if _, already := t.(*guardedTool); already {
		return t
	}
	wrapped := &guardedTool{CoreTool: t}
	assert.That(wrapped.CoreTool != nil, "wrapped tool must not be nil")
	return wrapped
}

type guardedTool struct{ actool.CoreTool }

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	assert.That(g != nil && g.CoreTool != nil, "guarded tool must wrap a valid tool")
	assert.That(ctx != nil, "tool call context must not be nil")
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			res, err = actool.Errorf(fmt.Sprintf("tool %s internal error: %v (this call has failed; try different arguments or use another tool)", g.Name(), r)), nil
		}
	}()
	res, err = g.CoreTool.Call(ctx, in, tc)
	if err != nil {
		return res, err
	}
	return untrusted.WrapResult(g.Name(), res), nil
}
