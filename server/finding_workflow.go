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
	cueschema "github.com/infrashift/lantern/internal/schema"
	"github.com/infrashift/lantern/traffic"
)

func (s *Server) upgradeTrafficSearchDescription(ctx context.Context) {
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
	if _, execErr := s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE tools SET description=$1,updated_at=now() WHERE key='traffic_search' AND system AND description=$2`, traffic.TrafficSearchDescription, legacy); execErr != nil {
		log.Printf("[evidence] upgrade traffic_search description: %v", execErr)
		return
	}
	assert.That(hostSearchDescriptionFlag != "", "migration flag key must not be empty")
	if setErr := s.m.pg.SetSetting(hostSearchDescriptionFlag, "true"); setErr != nil {
		log.Printf("[evidence] set traffic_search migration flag: %v", setErr)
	}
}

// applyFindingWorkflowSchemaPatch adds the traffic fields of the contract to a
// schema from an older database. It does not change a field that exists.
func applyFindingWorkflowSchemaPatch(key string, schema map[string]any) error {
	assert.That(key != "" && schema != nil, "tool key and schema must be valid")
	contract, err := cueschema.ToolSchema("", key)
	if err != nil {
		return err
	}
	current := objectProperty(contract, "properties")
	props := objectProperty(schema, "properties")
	if key == "report_finding" {
		addMissingFields(props, current, "evidence_hint_id", "location")
		return nil
	}
	addMissingFields(props, current, "traffic_refs")
	hints, want := objectProperty(props, "hints"), objectProperty(current, "hints")
	addMissingFields(hints, want, "type")
	items, wantItems := objectProperty(hints, "items"), objectProperty(want, "items")
	addMissingFields(items, wantItems, "type")
	addMissingFields(objectProperty(items, "properties"), objectProperty(wantItems, "properties"), "text", "asset_ids", "traffic_refs")
	assert.That(props["traffic_refs"] != nil, "the patch must add the traffic field")
	return nil
}

func addMissingFields(target, source map[string]any, names ...string) {
	assert.That(target != nil && source != nil, "schemas must not be nil")
	for _, name := range names {
		assert.That(source[name] != nil, "the contract must have the field "+name)
		if _, exists := target[name]; !exists {
			target[name] = source[name]
		}
	}
}

func (s *Server) upgradeFindingWorkflowSchemas(ctx context.Context) bool {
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
		if patchErr := applyFindingWorkflowSchemaPatch(key, schema); patchErr != nil {
			log.Printf("[evidence] patch schema %s: %v", key, patchErr)
			return false
		}
		raw, marshalErr := json.Marshal(schema)
		if marshalErr != nil {
			log.Printf("[evidence] marshal schema %s: %v", key, marshalErr)
			return false
		}
		result, execErr := s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, key, string(raw), string(row.Schema))
		if execErr != nil {
			log.Printf("[evidence] upgrade %s: %v", key, execErr)
			return false
		}
		if n, rowsErr := result.RowsAffected(); rowsErr != nil || n != 1 {
			return false
		}
	}
	assert.That(ctx != nil, "context must not be nil")
	return true
}

func (s *Server) upgradeFindingWorkflowBindings(ctx context.Context) bool {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	readers := `["worker","reporter"]`
	for _, key := range []string{"traffic_search", "traffic_get", "traffic_blob"} {
		if _, err := s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE tools SET agents=$2::jsonb WHERE key=$1 AND system AND (agents='["worker"]'::jsonb OR (agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5))`, key, readers); err != nil {
			return false
		}
	}
	if _, err := s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE tools SET agents=$1::jsonb WHERE key='get_finding_traffic' AND system AND agents @> '["auto","reporter"]'::jsonb AND jsonb_array_length(agents)=2`, `["auto","reporter","worker","planner","mainagent","pentest"]`); err != nil {
		return false
	}
	if _, err := s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE tools SET agents='["reporter"]'::jsonb WHERE key='bind_finding_traffic' AND system AND agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5`); err != nil {
		return false
	}
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{"bind_finding_traffic"}); err != nil {
		return false
	}
	assert.That(ctx != nil, "context must not be nil")
	return true
}

func (s *Server) seedFindingWorkflowTools(ctx context.Context) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	s.upgradeTrafficSearchDescription(ctx)
	s.upgradeFindingLocation(ctx)
	const flag = "finding_workflow_tools_v2_reporter"
	value, _, err := s.m.pg.GetSetting(flag)
	if err != nil {
		log.Printf("[evidence] read reporter migration flag: %v", err)
		return
	}
	if value == "true" {
		return
	}
	if !s.upgradeFindingWorkflowSchemas(ctx) {
		return
	}
	if !s.upgradeFindingWorkflowBindings(ctx) {
		return
	}
	assert.That(flag != "", "reporter migration flag must not be empty")
	if setErr := s.m.pg.SetSetting(flag, "true"); setErr != nil {
		log.Printf("[evidence] set reporter migration flag: %v", setErr)
	}
}

// upgradeFindingLocation adds the location field to the tool schemas of an older
// database. Its flag is separate, so that agent bindings do not change again.
func (s *Server) upgradeFindingLocation(ctx context.Context) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	const flag = "finding_workflow_tools_v4_location"
	value, _, err := s.m.pg.GetSetting(flag)
	if err != nil {
		log.Printf("[evidence] read finding location flag: %v", err)
		return
	}
	if value == "true" || !s.upgradeFindingWorkflowSchemas(ctx) {
		return
	}
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[evidence] set finding location flag: %v", err)
	}
	assert.That(ctx != nil, "context must not be nil")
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
