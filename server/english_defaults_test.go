package server

import (
	"encoding/json"
	"testing"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

// After one start, a database from a Chinese-language build must show English text.
// The start must not change text that the operator already rewrote in English.
func TestLocalizeSeededDefaults(t *testing.T) {
	s, _ := newRetestServer(t)
	pg := s.m.pg
	const flag = "seeded_defaults_english_v1"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pg.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}

	seeds := agent.BuiltinToolSeeds()
	legacyTool, editedTool := seeds[0], seeds[1]
	legacySchema := mustMarshal(t, legacyTool.Schema)
	editedSchema := mustMarshal(t, editedTool.Schema)
	if err := pg.UpsertToolForce(legacyTool.Key, "旧的中文工具描述", legacySchema, json.RawMessage(`["worker"]`)); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertToolForce(editedTool.Key, "operator-edited description", editedSchema, nil); err != nil {
		t.Fatal(err)
	}
	planner, err := pg.GetAgentByKey("planner")
	if err != nil || planner == nil {
		t.Fatalf("planner agent: %+v %v", planner, err)
	}
	worker, err := pg.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker agent: %+v %v", worker, err)
	}
	if _, saveErr := pg.SavePrompt(planner.ID, "你是规划者。", "legacy", "test"); saveErr != nil {
		t.Fatal(saveErr)
	}
	if _, saveErr := pg.SavePrompt(worker.ID, "Operator-written worker prompt.", "custom", "test"); saveErr != nil {
		t.Fatal(saveErr)
	}
	exec(`UPDATE intercept_rules SET name='[内置] 删除类接口路径', message='禁止调用删除类接口' WHERE name='[Built-in] Delete endpoint paths'`)
	exec(`UPDATE asset_intercept_rules SET note='[内置] 政府网站 (.gov)' WHERE pattern='.gov' AND builtin`)
	exec(`UPDATE agents SET name='漏洞复测' WHERE key=$1`, db.FindingRetestAgentKey)
	exec(`DELETE FROM settings WHERE key=$1`, flag)
	legacyAgents := mustMarshal(t, legacyTool.Agents)
	editedAgents := mustMarshal(t, editedTool.Agents)
	t.Cleanup(func() {
		checkCleanup(t, "restore tool "+legacyTool.Key, pg.UpsertToolForce(legacyTool.Key, legacyTool.Desc, legacySchema, legacyAgents))
		checkCleanup(t, "restore tool "+editedTool.Key, pg.UpsertToolForce(editedTool.Key, editedTool.Desc, editedSchema, editedAgents))
		_, resetErr := pg.ResetPromptToDefault(worker.ID, agent.BuiltinPromptSeeds()["worker"])
		checkCleanup(t, "reset worker prompt", resetErr)
	})

	s.localizeSeededDefaults()

	if v, _, getErr := pg.GetSetting(flag); getErr != nil || v != "true" {
		t.Fatalf("flag not set: %q %v", v, getErr)
	}
	g2CheckLocalizedTools(t, pg, legacyTool.Key, legacyTool.Desc, editedTool.Key)
	g2CheckLocalizedPrompts(t, pg, planner.ID, worker.ID)
	versions, err := pg.ListPromptVersions(planner.ID)
	if err != nil {
		t.Fatal(err)
	}
	kept := false
	for _, v := range versions {
		kept = kept || v.Template == "你是规划者。"
	}
	if !kept {
		t.Fatal("previous prompt version missing from the history")
	}
	g2CheckLocalizedRules(t, pg)

	// One-shot: a second start appends nothing.
	s.localizeSeededDefaults()
	again, err := pg.ListPromptVersions(planner.ID)
	if err != nil || len(again) != len(versions) {
		t.Fatalf("second run appended prompt versions: %d -> %d (%v)", len(versions), len(again), err)
	}
}

// g2CheckLocalizedTools checks that the legacy tool has the English default
// and its binding, and that the tool the operator edited keeps its text.
func g2CheckLocalizedTools(t *testing.T, pg *db.DB, legacyKey, legacyDesc, editedKey string) {
	t.Helper()
	tool, err := pg.GetTool(legacyKey)
	if err != nil || tool == nil || tool.Description != legacyDesc || len(tool.Agents) != 1 || tool.Agents[0] != "worker" {
		t.Fatalf("legacy tool not refreshed, or its binding was lost: %+v %v", tool, err)
	}
	if tool, err = pg.GetTool(editedKey); err != nil || tool == nil || tool.Description != "operator-edited description" {
		t.Fatalf("English-edited tool was overwritten: %+v %v", tool, err)
	}
}

// g2CheckLocalizedPrompts checks that the planner prompt is the English
// default and that the custom worker prompt stays the same.
func g2CheckLocalizedPrompts(t *testing.T, pg *db.DB, plannerID, workerID int64) {
	t.Helper()
	if cur, err := pg.CurrentPrompt(plannerID); err != nil || cur != agent.BuiltinPromptSeeds()["planner"] {
		t.Fatalf("planner prompt not switched to the English default: %v", err)
	}
	if cur, err := pg.CurrentPrompt(workerID); err != nil || cur != "Operator-written worker prompt." {
		t.Fatalf("English custom prompt was replaced: %q %v", cur, err)
	}
}

// g2CheckLocalizedRules checks that no seeded rule keeps Chinese text and that
// the retester agent has its English name.
func g2CheckLocalizedRules(t *testing.T, pg *db.DB) {
	t.Helper()
	var legacyRules, legacyNotes int
	if err := pg.QueryRowContext(t.Context(), `SELECT count(*) FROM intercept_rules WHERE name ~ $1 OR message ~ $1`, "[一-鿿]").Scan(&legacyRules); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRowContext(t.Context(), `SELECT count(*) FROM asset_intercept_rules WHERE note ~ $1`, "[一-鿿]").Scan(&legacyNotes); err != nil {
		t.Fatal(err)
	}
	if legacyRules != 0 || legacyNotes != 0 {
		t.Fatalf("seeded rules still Chinese: rules=%d notes=%d", legacyRules, legacyNotes)
	}
	if a, err := pg.GetAgentByKey(db.FindingRetestAgentKey); err != nil || a == nil || a.Name != retesterAgentName {
		t.Fatalf("retester agent not renamed: %+v %v", a, err)
	}
}
