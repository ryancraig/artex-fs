package server

import (
	"context"
	"encoding/json"
	"log"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// maxLedgerSkillName limits the skill name length stored for a miss.
const maxLedgerSkillName = 128

// meteredSkill wraps the Skill meta-tool to record one skill_usage row per call.
type meteredSkill struct {
	actool.CoreTool
	pg       *db.DB
	reg      *skill.Registry
	agentKey string
	ri       agent.RunInfo
}

// meterSkillTool returns t without changes when there is no DB to record into.
func meterSkillTool(t actool.CoreTool, pg *db.DB, reg *skill.Registry, agentKey string, ri agent.RunInfo) actool.CoreTool {
	assert.That(t != nil, "core tool must not be nil")
	if pg == nil {
		return t
	}
	wrapped := &meteredSkill{CoreTool: t, pg: pg, reg: reg, agentKey: agentKey, ri: ri}
	assert.That(wrapped.pg != nil, "metered skill db must not be nil")
	return wrapped
}

func (m *meteredSkill) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	assert.That(m != nil && m.CoreTool != nil, "metered skill must be initialized")
	assert.That(ctx != nil, "context must not be nil")
	m.record(input)
	return m.CoreTool.Call(ctx, input, tc)
}

// record adds the usage row and logs errors without an error return.
func (m *meteredSkill) record(input json.RawMessage) {
	assert.That(m != nil && m.pg != nil, "metered skill and db must not be nil")
	var in struct {
		Name string `json:"name"`
		Args string `json:"args"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return
	}
	// Resolve to the directory name so the keys match agent_skill_visibility.
	found := false
	if m.reg != nil {
		if s, ok := m.reg.Get(name); ok {
			found = true
			if s.Dir != "" {
				name = filepath.Base(s.Dir)
			}
		}
	}
	if len(name) > maxLedgerSkillName {
		name = name[:maxLedgerSkillName]
	}
	assert.That(len(name) <= maxLedgerSkillName, "skill name exceeds max length")
	err := m.pg.InsertSkillUsage(&db.SkillUsage{
		Skill:         name,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
		ArgsLen:       len(in.Args),
		Found:         found,
	})
	if err != nil {
		log.Printf("[skillusage] insert: %v", err)
	}
}
