package agent

import (
	"encoding/json"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

// deferredSystem builds system prompt segments and the cache boundary from def.
// It places globally visible MCP tool names in the final cached segment.
//
// The boundary is never 0, because 0 sends no cache breakpoint. Then the API
// writes a cache entry only at the end of the request. A new request with a
// different last message then cannot read the tools and the system prompt from
// the cache. Each planner round and each new worker paid the full write price
// for them (baseline run, 2026-12-22).
func deferredSystem(sysText string, def DeferredInfo) (system []string, boundary int) {
	sysText += def.FindingGuidance + def.CaseGuidance + def.IntelligenceGuidance
	block := actool.RenderDeferredToolsBlock(def.GlobalNames)
	if block == "" {
		system = []string{sysText}
		assert.That(len(system) == 1, "plain deferred system must have one segment")
		return system, len(system)
	}
	system = []string{sysText, block}
	boundary = len(system)
	assert.That(boundary == 2, "deferred block system must cache both segments")
	return system, boundary
}

func deferredSystemWithTail(sysText, tail string, def DeferredInfo) (system []string, boundary int) {
	system, boundary = deferredSystem(sysText, def)
	if tail != "" {
		system = append(system, tail)
	}
	assert.That(len(system) >= 1, "system prompt segments must not be empty")
	assert.That(boundary >= 0 && boundary <= len(system), "cache boundary must stay within segments")
	return system, boundary
}

// seedUnlockFromHistory replays past Skill calls from msgs so resumed sessions
// keep their skill-gated MCP tools unlocked.
func seedUnlockFromHistory(msgs []llm.Message, unlocker SkillUnlocker) {
	if unlocker == nil {
		return
	}
	for _, m := range msgs {
		for _, b := range m.ToolUses() {
			if b.Name != "Skill" {
				continue
			}
			var in struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(b.Input, &in) == nil && in.Name != "" {
				unlocker.UnlockSkill(in.Name)
			}
		}
	}
	assert.That(unlocker != nil, "unlocker remained non-nil after replay")
}
