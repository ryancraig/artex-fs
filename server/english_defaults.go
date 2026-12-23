package server

import (
	"encoding/json"
	"log"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

// reporterToolCallMessageZH matches the legacy Chinese trigger message saved
// by older builds so startup updates only unedited defaults.
const reporterToolCallMessageZH = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_id（独立漏洞记录 ID）与 finding_node_id（探索节点 ID），" +
	"先用 get_finding_traffic(finding_id) 读取当前证据清单及其 version（空清单是正常情况，照常写报告）；" +
	"若运行指引启用自动绑定，在读取前先核实并关联本次漏洞的流量。节点详情使用 finding_node_id。" +
	"最后调用 update_finding_report(finding_id=finding_node_id, report, evidence_version=实际读取版本) 保存，" +
	"evidence_version 必须传，否则报告会被永久标记为待更新。不要混用两种编号。"

// containsHan reports if s holds any Han character.
func containsHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func localizeAgentPrompts(pg *db.DB) bool {
	assert.That(pg != nil, "database must not be nil")
	ok := true
	prompts := agent.BuiltinPromptSeeds()
	prompts["reporter"] = agent.ReporterDefaultPrompt
	prompts[db.FindingRetestAgentKey] = agent.RetesterDefaultPrompt
	for key, tmpl := range prompts {
		a, err := pg.GetAgentByKey(key)
		if err != nil {
			ok = false
			log.Printf("[i18n] load agent %s failed: %v", key, err)
			continue
		}
		if a == nil {
			continue
		}
		cur, curErr := pg.CurrentPrompt(a.ID)
		if curErr != nil {
			ok = false
			log.Printf("[i18n] read prompt of %s failed: %v", key, curErr)
			continue
		}
		if cur == tmpl || !containsHan(cur) {
			continue
		}
		if _, resetErr := pg.ResetPromptToDefault(a.ID, tmpl); resetErr != nil {
			ok = false
			log.Printf("[i18n] reset prompt of %s failed: %v", key, resetErr)
			continue
		}
		log.Printf("[i18n] added English default prompt for agent %s", key)
	}
	assert.That(len(prompts) > 0, "builtin prompts must not be empty")
	return ok
}

type localizedToolDefault struct {
	desc   string
	schema json.RawMessage
}

func (s *Server) collectLocalizedToolDefaults() (map[string]localizedToolDefault, bool) {
	assert.That(s != nil, "server must not be nil")
	ok := true
	defaults := map[string]localizedToolDefault{}
	for _, sd := range agent.BuiltinToolSeeds() {
		schema, err := json.Marshal(sd.Schema)
		if err != nil {
			ok = false
			log.Printf("[i18n] marshal tool %s schema failed: %v", sd.Key, err)
			continue
		}
		defaults[sd.Key] = localizedToolDefault{sd.Desc, schema}
	}
	var coreTools []actool.CoreTool
	coreTools = append(coreTools, traffic.SeedToolMetas()...)
	coreTools = append(coreTools, s.orchestrationTools()...)
	coreTools = append(coreTools, s.platformTools()...)
	coreTools = append(coreTools, s.findingRetestTools()...)
	for _, t := range coreTools {
		schema, err := json.Marshal(t.InputSchema())
		if err != nil {
			ok = false
			log.Printf("[i18n] marshal core tool %s schema failed: %v", t.Name(), err)
			continue
		}
		defaults[t.Name()] = localizedToolDefault{t.Description(), schema}
	}
	assert.That(len(defaults) > 0, "default tool map must not be empty")
	return defaults, ok
}

func (s *Server) localizeToolDefaults(pg *db.DB) bool {
	assert.That(s != nil && pg != nil, "server and database must not be nil")
	defaults, ok := s.collectLocalizedToolDefaults()
	tools, err := pg.ListTools()
	if err != nil {
		log.Printf("[i18n] list tools failed: %v", err)
		return false
	}
	refreshed := 0
	for _, row := range tools {
		if !row.System || (!containsHan(row.Description) && !containsHan(string(row.Schema))) {
			continue
		}
		def, known := defaults[row.Key]
		if !known {
			log.Printf("[i18n] tool %s still has a Chinese description with no code default", row.Key)
			continue
		}
		if refErr := pg.RefreshToolDefaults(row.Key, def.desc, def.schema); refErr != nil {
			ok = false
			log.Printf("[i18n] refresh tool %s failed: %v", row.Key, refErr)
			continue
		}
		refreshed++
	}
	if refreshed > 0 {
		log.Printf("[i18n] refreshed %d built-in tool descriptions to English defaults", refreshed)
	}
	assert.That(refreshed >= 0, "refreshed count must be non-negative")
	return ok
}

func localizeReporterTriggers(pg *db.DB) bool {
	assert.That(pg != nil, "database must not be nil")
	triggers, err := pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[i18n] list reporter triggers failed: %v", err)
		return false
	}
	ok := true
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageZH {
			continue
		}
		t.ToolCallMessage = reporterToolCallMessage
		if upErr := pg.UpdateTrigger(t); upErr != nil {
			ok = false
			log.Printf("[i18n] update reporter trigger failed: %v", upErr)
		}
	}
	assert.That(pg != nil, "reporter trigger localization finished")
	return ok
}

func localizeSeededAgents(pg *db.DB) bool {
	assert.That(pg != nil, "database must not be nil")
	ok := true
	for key, meta := range map[string][2]string{
		"reporter":               {reporterAgentName, reporterAgentDescription},
		db.FindingRetestAgentKey: {retesterAgentName, retesterAgentDescription},
	} {
		a, err := pg.GetAgentByKey(key)
		if err != nil {
			ok = false
			log.Printf("[i18n] load agent %s failed: %v", key, err)
			continue
		}
		if a == nil || a.Builtin {
			continue
		}
		name, desc := a.Name, a.Description
		if containsHan(name) {
			name = meta[0]
		}
		if containsHan(desc) {
			desc = meta[1]
		}
		if name == a.Name && desc == a.Description {
			continue
		}
		if upErr := pg.UpdateAgentMeta(key, name, desc); upErr != nil {
			ok = false
			log.Printf("[i18n] rename agent %s failed: %v", key, upErr)
		}
	}
	assert.That(pg != nil, "seeded agent localization finished")
	return ok
}

// localizeSeededDefaults updates legacy Chinese database defaults to English
// defaults one time and skips rows already written in English.
func (s *Server) localizeSeededDefaults() {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	const flag = "seeded_defaults_english_v1"
	pg := s.m.pg
	v, _, err := pg.GetSetting(flag)
	if err != nil {
		log.Printf("[i18n] read migration flag failed: %v", err)
		return
	}
	if v == "true" {
		return
	}
	ok := localizeAgentPrompts(pg)
	ok = s.localizeToolDefaults(pg) && ok
	ok = localizeReporterTriggers(pg) && ok
	ok = localizeSeededAgents(pg) && ok
	if ruleErr := pg.LocalizeBuiltinRules(); ruleErr != nil {
		ok = false
		log.Printf("[i18n] localize built-in rules failed: %v", ruleErr)
	}
	assert.That(flag != "", "localization flag must not be empty")
	if ok {
		if setErr := pg.SetSetting(flag, "true"); setErr != nil {
			log.Printf("[i18n] set migration flag failed: %v", setErr)
		}
	}
}
