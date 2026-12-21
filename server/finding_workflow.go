package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

func (s *Server) upgradeTrafficSearchDescription() {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	const hostSearchDescriptionFlag = "finding_workflow_tools_v3_host_search_description"
	value, _, err := s.m.pg.GetSetting(hostSearchDescriptionFlag)
	if err != nil {
		log.Printf("[evidence] read traffic_search migration flag: %v", err)
		return
	}
	if value == "true" {
		return
	}
	// Replace only the original built-in text so operator edits survive upgrades.
	legacy := "查询记录代理已抓取的目标流量（必须指定 host，可再按 URL 子串或正文关键词过滤）。body_contains 会在已抓取的请求/响应头与正文中做全文搜索，支持任意子串和中文（至少 3 个字符），可用来找响应里的密码、密钥、报错、内网地址等。仅返回极轻量索引(id/method/url/status/resp_len)，不含任何响应内容。默认只返回 3 条、每页最多 10 条；结果多时用 page 翻页（page=0 起）；要看某条的请求/响应原文用 traffic_get(id)。回看已访问资源、找端点先用它，避免重复 curl 同一 URL。"
	if _, execErr := s.m.pg.ExecContext(context.WithoutCancel(s.ctx), `UPDATE tools SET description=$1,updated_at=now() WHERE key='traffic_search' AND system AND description=$2`, traffic.TrafficSearchDescription, legacy); execErr != nil {
		log.Printf("[evidence] upgrade traffic_search description: %v", execErr)
		return
	}
	assert.That(hostSearchDescriptionFlag != "", "migration flag key must not be empty")
	if setErr := s.m.pg.SetSetting(hostSearchDescriptionFlag, "true"); setErr != nil {
		log.Printf("[evidence] set traffic_search migration flag: %v", setErr)
	}
}

func applyFindingWorkflowSchemaPatch(key string, schema map[string]any) {
	assert.That(key != "" && schema != nil, "tool key and schema must be valid")
	props := objectProperty(schema, "properties")
	if key == "report_finding" {
		if _, exists := props["evidence_hint_id"]; !exists {
			props["evidence_hint_id"] = map[string]any{"type": "integer", "description": "Optional: the hint ID in this task that corresponds to this finding; the traffic_refs saved on that hint are read and bound together. Omit when there is no hint"}
		}
		return
	}
	if _, exists := props["traffic_refs"]; !exists {
		props["traffic_refs"] = agent.HintTrafficSchema()
	}
	hints := objectProperty(props, "hints")
	if _, exists := hints["type"]; !exists {
		hints["type"] = "array"
	}
	items := objectProperty(hints, "items")
	if _, ok := items["type"]; !ok {
		items["type"] = "object"
	}
	itemProps := objectProperty(items, "properties")
	for name, value := range map[string]any{"text": strParam("Hint text"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()} {
		if _, exists := itemProps[name]; !exists {
			itemProps[name] = value
		}
	}
	assert.That(props != nil, "schema properties must remain non-nil")
}

func (s *Server) upgradeFindingWorkflowSchemas() bool {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	for _, key := range []string{"report_finding", "add_hint", "add_task_hint"} {
		row, err := s.m.pg.GetTool(key)
		if err != nil {
			log.Printf("[evidence] load %s: %v", key, err)
			return false
		}
		if row == nil || !row.System {
			continue
		}
		var schema map[string]any
		if unmarshalErr := json.Unmarshal(row.Schema, &schema); unmarshalErr != nil || schema == nil {
			log.Printf("[evidence] invalid schema for %s: %v", key, unmarshalErr)
			return false
		}
		applyFindingWorkflowSchemaPatch(key, schema)
		raw, marshalErr := json.Marshal(schema)
		if marshalErr != nil {
			log.Printf("[evidence] marshal schema %s: %v", key, marshalErr)
			return false
		}
		result, execErr := s.m.pg.ExecContext(context.WithoutCancel(s.ctx), `UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, key, string(raw), string(row.Schema))
		if execErr != nil {
			log.Printf("[evidence] upgrade %s: %v", key, execErr)
			return false
		}
		if n, rowsErr := result.RowsAffected(); rowsErr != nil || n != 1 {
			return false
		}
	}
	assert.That(s.ctx != nil, "server context must not be nil")
	return true
}

func (s *Server) upgradeFindingWorkflowBindings() bool {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	readers := `["worker","reporter"]`
	for _, key := range []string{"traffic_search", "traffic_get", "traffic_blob"} {
		if _, err := s.m.pg.ExecContext(context.WithoutCancel(s.ctx), `UPDATE tools SET agents=$2::jsonb WHERE key=$1 AND system AND (agents='["worker"]'::jsonb OR (agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5))`, key, readers); err != nil {
			return false
		}
	}
	if _, err := s.m.pg.ExecContext(context.WithoutCancel(s.ctx), `UPDATE tools SET agents=$1::jsonb WHERE key='get_finding_traffic' AND system AND agents @> '["auto","reporter"]'::jsonb AND jsonb_array_length(agents)=2`, `["auto","reporter","worker","planner","mainagent","pentest"]`); err != nil {
		return false
	}
	if _, err := s.m.pg.ExecContext(context.WithoutCancel(s.ctx), `UPDATE tools SET agents='["reporter"]'::jsonb WHERE key='bind_finding_traffic' AND system AND agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5`); err != nil {
		return false
	}
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{"bind_finding_traffic"}); err != nil {
		return false
	}
	assert.That(s.ctx != nil, "server context must not be nil")
	return true
}

func (s *Server) seedFindingWorkflowTools() {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	s.upgradeTrafficSearchDescription()
	const flag = "finding_workflow_tools_v2_reporter"
	value, _, err := s.m.pg.GetSetting(flag)
	if err != nil {
		log.Printf("[evidence] read reporter migration flag: %v", err)
		return
	}
	if value == "true" {
		return
	}
	if !s.upgradeFindingWorkflowSchemas() {
		return
	}
	if !s.upgradeFindingWorkflowBindings() {
		return
	}
	assert.That(flag != "", "reporter migration flag must not be empty")
	if setErr := s.m.pg.SetSetting(flag, "true"); setErr != nil {
		log.Printf("[evidence] set reporter migration flag: %v", setErr)
	}
}

func objectProperty(parent map[string]any, key string) map[string]any {
	assert.That(parent != nil && key != "", "parent map and key must be valid")
	value, ok := parent[key].(map[string]any)
	if !ok {
		value = map[string]any{}
		parent[key] = value
	}
	assert.That(value != nil, "object property map must not be nil")
	return value
}

func (s *Server) agentFindingTrafficAccess(ctx context.Context, id int64, write bool) error {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	if write {
		if err := s.checkCaseReviewScope(ctx, "bind_finding_traffic", findingCaseRequest{}); err != nil {
			return err
		}
	}
	if id <= 0 {
		return errors.New("finding_id must be a standalone finding record ID, not an exploration node ID")
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("%w: finding_id=%d. Evidence tools use the standalone finding record ID; read it from the finding_id field of list_task_findings / get_task_node_detail; do not pass id / finding_node_id", db.ErrFindingNotFound, id)
	}
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		task := s.m.ResolveTask(strconv.FormatInt(ri.TaskID, 10))
		if task == nil {
			return errors.New("task not found")
		}
		_, inherited, allowed := findingProvenanceInTask(task, f.TaskID)
		if !allowed {
			return errors.New("the current task cannot read this finding")
		}
		if write && inherited {
			return errors.New("traffic evidence of an inherited finding is read-only; modify it in the source task")
		}
	}
	assert.That(f.ID == id, "loaded finding id mismatch")
	return nil
}

func (s *Server) toolBindFindingTraffic() actool.CoreTool {
	assert.That(s != nil, "server must not be nil")
	return wrTool("bind_finding_traffic", "Bind verified real HTTP traffic to an already recorded finding. finding_id uses the standalone finding record ID; do not pass the exploration node ID. References in one batch all succeed or all fail, and duplicate references do not overwrite existing notes. Binding marks an existing report as pending update; do not re-probe the target or create duplicate findings just to add traffic.",
		objSchema(map[string]any{"finding_id": strParam("Standalone finding record ID, read from the finding_id field of list_task_findings / get_task_node_detail"), "traffic_refs": agent.HintTrafficSchema()}, "finding_id", "traffic_refs"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if !s.m.pg.GetBool(settingAgentTrafficBinding, defaultAgentTrafficBinding) {
				return actool.Errorf("Automatic agent traffic binding is disabled; enable it in system settings, or bind manually from the page."), nil
			}
			var args struct {
				FindingID json.RawMessage `json:"finding_id"`
				Refs      []db.TrafficRef `json:"traffic_refs"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(args.FindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(args.Refs) == 0 {
				return actool.Errorf("Binding requires at least one verified traffic_refs entry; do not call this tool when there is no traffic"), nil
			}
			list, err := s.evidenceStore().Bind(ctx, id, args.Refs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(trafficSummary(list))
		})
}
