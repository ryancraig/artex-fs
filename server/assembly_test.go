package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

// hasSkillTool reports whether the packed tool set contains the Skill meta-tool.
func hasSkillTool(tools []actool.CoreTool) bool {
	for _, t := range tools {
		if t.Name() == "Skill" {
			return true
		}
	}
	return false
}

// TestAssembleVisibleSkill verifies a filesystem skill made visible to an agent is
// packed into that agent's tool set (as the single Skill meta-tool) via the wired
// ToolAugment hook. Skills live on disk under skillDir; visibility is a per-agent
// (agent × skill_name) row keyed by the skill's directory name.
func TestAssembleVisibleSkill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Register the close first, so that it runs after the cleanups below that use pg.
	t.Cleanup(func() { checkCleanup(t, "close database", pg.Close()) })

	// Filesystem skill fixture: <skillDir>/t-assemble/SKILL.md. The directory name
	// (t-assemble) is the visibility key matched against AgentSkillNames.
	skillDir := t.TempDir()
	const skillName = "t-assemble"
	if mkdirErr := os.MkdirAll(filepath.Join(skillDir, skillName), 0o750); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	md := "---\nname: t-assemble\ndescription: do the thing\n---\ndo the thing"
	if writeErr := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	hooks := newServerRuntimeHooks(pg, skillDir, "", nil, nil, nil)
	ctx := agent.WithRuntimeHooks(context.Background(), hooks)

	ag, err := pg.GetAgentByKey("planner")
	if err != nil {
		t.Fatal(err)
	}
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	// Isolate this test from whatever skill visibility the planner already has in the
	// shared DB: clear it now, restore it on cleanup.
	orig, err := pg.AgentSkillNames(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "restore skill visibility", pg.SetAgentSkillVisibility(ag.ID, orig)) })

	// before: skill not visible → no Skill meta-tool
	extra, _, cleanup := hooks.AugmentTools(ctx, "planner")
	cleanup.Cleanup()
	if hasSkillTool(extra) {
		t.Fatalf("expected no Skill meta-tool before the skill is made visible")
	}

	// make the skill visible to planner
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "hide skill", pg.ToggleSkillVisibility(ag.ID, skillName, false)) })

	// after: the Skill meta-tool is packed in
	extra, _, cleanup = hooks.AugmentTools(ctx, "planner")
	defer cleanup.Cleanup()
	if !hasSkillTool(extra) {
		t.Fatalf("expected the Skill meta-tool after making the skill visible")
	}

	// AugmentTools appends extra to base without filtering base
	combined, _, c2 := agent.AugmentTools(ctx, "planner", nil)
	defer c2.Cleanup()
	if !hasSkillTool(combined) {
		t.Fatalf("AugmentTools should surface the Skill meta-tool")
	}
}
