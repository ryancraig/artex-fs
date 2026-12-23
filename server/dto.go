package server

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/fingerprint"
	"github.com/infrashift/lantern/traffic"
)

// DTO layer: each handler writes EXACTLY the shapes of the frontend spec
// (lantern/web/src/lib/types.ts). These reshape db package structs so the
// internal DB model never leaks over the API. The db structs and the frontend are
// the canonical contracts; this file maps one onto the other.

func i64s(v int64) string { return strconv.FormatInt(v, 10) }

func rfc3339(t time.Time) string { return t.Format(time.RFC3339) }

// rawString gives a json.RawMessage as a string. It gives "" for an empty or nil
// value, so omitempty fields drop out.
func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	return string(raw)
}

// TaskDTO is the frontend "Task": created_at as RFC3339, plus a derived status.
type TaskDTO struct {
	DistinctFindings *db.FindingDistinctStats `json:"distinct_findings,omitempty"`

	ID                 string             `json:"id"`
	ExplorationID      int64              `json:"exploration_id"`
	Name               string             `json:"name"` // optional task name; empty = unnamed
	Remark             string             `json:"remark"`
	CategoryID         *int64             `json:"category_id,omitempty"`
	CategoryName       string             `json:"category_name,omitempty"`
	Pinned             bool               `json:"pinned"`
	PinnedAt           string             `json:"pinned_at,omitempty"`
	Description        string             `json:"description"`
	Goal               string             `json:"goal"`
	Status             string             `json:"status"` // created | running | paused | done | failed
	CreatedAt          string             `json:"created_at"`
	CreatedUnix        int64              `json:"created_unix"`
	CompletedAt        string             `json:"completed_at"`       // RFC3339 finish time (done/failed); "" if unfinished
	CompletedUnix      int64              `json:"completed_unix"`     // completed_at as unix seconds (0 if unfinished)
	LastActivity       int64              `json:"last_activity_unix"` // unix seconds of the last activity (0 if none)
	RunSeconds         int64              `json:"run_seconds"`
	ActiveRunSeconds   int64              `json:"active_run_seconds"`
	RunSegmentStarted  int64              `json:"run_segment_started_unix"`
	Paused             bool               `json:"paused"`
	PauseReason        string             `json:"pause_reason,omitempty"`
	Reconnect          *ProxyReconnectDTO `json:"reconnect,omitempty"`
	Queued             bool               `json:"queued"`
	Tokens             TokenTotalDTO      `json:"tokens"` // tokens that the whole task used
	GoalsTotal         int                `json:"goals_total"`
	GoalsMet           int                `json:"goals_met"`
	InFlight           int                `json:"in_flight"`                // number of running Workers (intents with state=running)
	Findings           FindingSeverityDTO `json:"findings"`                 // number of findings recorded for this task (findings table, bucketed by severity)
	LLMProfileID       *int64             `json:"llm_profile_id,omitempty"` // LLM profile used for this task; nil = default
	LLMProfileIDs      []int64            `json:"llm_profile_ids"`
	ActiveLLMProfileID *int64             `json:"active_llm_profile_id,omitempty"`
	LLMFailoverState   string             `json:"llm_failover_state"`
	LLMFailoverReason  string             `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []string           `json:"source_task_ids"`
	ArchiveBlockedBy   string             `json:"archive_blocked_by_task_id,omitempty"`
	CompanyIDs         []int64            `json:"company_ids"`
	CoverageEnabled    bool               `json:"coverage_enabled"` // asset-coverage feature switch (the task create sets it)
	ShareGlobalAssets  bool               `json:"share_global_assets"`
	WorkerCount        int                `json:"worker_count"`        // Worker count for this task; 0 = use the global default
	WorkerActualCount  int                `json:"worker_actual_count"` // live pool loops, with the workers that drain
	WorkerTargetCount  int                `json:"worker_target_count"` // desired worker slots

	NoResultSeconds     int    `json:"no_result_seconds"`
	NoResultMinFindings int    `json:"no_result_min_findings"`
	NoResultMinSeverity string `json:"no_result_min_severity"`
	StopReason          string `json:"stop_reason"`
	// Scope is the scope policy of the task. The policy file also applies.
	Scope json.RawMessage `json:"scope,omitempty"`
}

// ProxyReconnectDTO is the proxy reconnect state of a task.
type ProxyReconnectDTO struct {
	Attempt   int    `json:"attempt"`
	Max       int    `json:"max"`
	NextAt    int64  `json:"next_at,omitempty"`
	Exhausted bool   `json:"exhausted"`
	LastError string `json:"last_error,omitempty"`
}

// FindingSeverityDTO is the per-severity finding count shown in the task list (Critical/High/Medium/Low).
type FindingSeverityDTO struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

func applyTaskArchiveBlocker(dto *TaskDTO, blockers map[int64]int64) {
	if dto == nil || len(blockers) == 0 {
		return
	}
	taskID, err := strconv.ParseInt(dto.ID, 10, 64)
	if err != nil {
		return
	}
	if dependentID := blockers[taskID]; dependentID > 0 {
		dto.ArchiveBlockedBy = strconv.FormatInt(dependentID, 10)
	}
}

// TokenTotalDTO is a whole-task (all agents) token aggregate.
type TokenTotalDTO struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

func tokenTotalDTO(u db.TokenUsage) TokenTotalDTO {
	out := TokenTotalDTO{
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
	}
	assert.That(out.InputTokens == u.InputTokens && out.OutputTokens == u.OutputTokens, "token totals must copy the usage")
	return out
}

func taskDTO(t *Task, status string) TaskDTO {
	assert.That(t != nil, "task must not be nil")
	lifecycle := t.lifecycleSnapshot()
	runSeconds := taskRunSeconds(lifecycle.ActiveRunSeconds, lifecycle.RunSegmentStartedAt, time.Now().Unix(), status, lifecycle.Paused, lifecycle.Queued)
	llmState := t.llmStateSnapshot()
	sourceIDs := make([]string, 0, len(lifecycle.SourceTaskIDs))
	for _, id := range lifecycle.SourceTaskIDs {
		sourceIDs = append(sourceIDs, i64s(id))
	}
	profileIDs := append(make([]int64, 0, len(llmState.ProfileIDs)), llmState.ProfileIDs...)
	out := TaskDTO{
		ID:                t.ID,
		ExplorationID:     t.ExpID,
		Name:              lifecycle.Name,
		Remark:            lifecycle.Remark,
		CategoryID:        lifecycle.CategoryID,
		CategoryName:      lifecycle.CategoryName,
		Pinned:            lifecycle.PinnedAt > 0,
		PinnedAt:          completedRFC(lifecycle.PinnedAt),
		Description:       t.Description,
		Goal:              t.Goal,
		Status:            status,
		CreatedAt:         rfc3339(time.Unix(t.CreatedAt, 0)),
		CreatedUnix:       t.CreatedAt,
		RunSeconds:        runSeconds,
		ActiveRunSeconds:  lifecycle.ActiveRunSeconds,
		RunSegmentStarted: lifecycle.RunSegmentStartedAt,
		CompletedAt:       completedRFC(lifecycle.CompletedAt),
		CompletedUnix:     lifecycle.CompletedAt,
		Paused:            lifecycle.Paused,
		PauseReason:       lifecycle.PauseReason,
		Reconnect: func() *ProxyReconnectDTO {
			if lifecycle.PauseReason != "paused_by_proxy" && lifecycle.ReconnectAttempt == 0 && !lifecycle.ReconnectExhausted {
				return nil
			}
			return &ProxyReconnectDTO{Attempt: lifecycle.ReconnectAttempt, Max: lifecycle.ReconnectMax, NextAt: lifecycle.ReconnectNextAt, Exhausted: lifecycle.ReconnectExhausted, LastError: lifecycle.ReconnectLastError}
		}(),
		Queued:             lifecycle.Queued,
		LLMProfileID:       llmState.ProfileID,
		LLMProfileIDs:      profileIDs,
		ActiveLLMProfileID: llmState.ActiveID,
		LLMFailoverState:   llmState.FailoverState,
		LLMFailoverReason:  llmState.FailoverReason,
		SourceTaskIDs:      sourceIDs,
		CompanyIDs:         lifecycle.CompanyIDs,
		CoverageEnabled:    t.CoverageEnabled,
		ShareGlobalAssets:  lifecycle.ShareGlobalAssets,
		WorkerCount:        lifecycle.WorkerCount,
		Scope:              taskScopeJSON(t),

		NoResultSeconds:     t.NoResultSeconds,
		NoResultMinFindings: t.NoResultMinFindings,
		NoResultMinSeverity: t.NoResultMinSeverity,
		StopReason:          lifecycle.StopReason,
	}
	assert.That(out.ID == t.ID && out.SourceTaskIDs != nil, "task DTO must keep the task id and a source list")
	return out
}

// completedRFC gives a unix finish time as RFC3339, or "" when it is not set (0).
func completedRFC(unix int64) string {
	if unix == 0 {
		return ""
	}
	return rfc3339(time.Unix(unix, 0))
}

// TrafficExchangeDTO is the frontend "TrafficExchange", with ts as RFC3339.
type TrafficExchangeDTO struct {
	ID          string `json:"id"`
	TS          string `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
}

func trafficDTOs(ex []traffic.ExchangeMeta) []TrafficExchangeDTO {
	out := make([]TrafficExchangeDTO, 0, len(ex))
	for _, e := range ex {
		out = append(out, TrafficExchangeDTO{
			ID:          e.ID,
			TS:          rfc3339(time.Unix(e.TS, 0)),
			Host:        e.Host,
			Method:      e.Method,
			URL:         e.URL,
			Status:      e.Status,
			ContentType: e.ContentType,
			RespLen:     e.RespLen,
		})
	}
	assert.That(len(out) == len(ex), "each input must have one output")
	return out
}

// TaskNodeDTO is the frontend "TaskNode": frontier, intents, and exploration graph nodes.
type TaskNodeDTO struct {
	ID           string `json:"id"`
	Type         string `json:"type"` // db Node.Kind
	Payload      string `json:"payload,omitempty"`
	Priority     int    `json:"priority"`
	State        string `json:"state"`
	Origin       string `json:"origin"`
	TS           string `json:"ts"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
	DeleteReason string `json:"delete_reason,omitempty"` // delete reason when the intent is soft-deleted (state='deleted')
}

func taskNodeDTO(n *db.Node) TaskNodeDTO {
	assert.That(n != nil, "node must not be nil")
	d := TaskNodeDTO{
		ID:           i64s(n.ID),
		Type:         n.Kind,
		Payload:      rawString(n.Payload),
		DeleteReason: n.DeleteReason,
		Priority:     n.Priority,
		State:        n.State,
		Origin:       n.Origin,
		TS:           rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	assert.That(d.ID != "", "task node DTO must have an id")
	return d
}

// GoalDTO is a goal node with its payload unpacked into text/vulnclass. The goal panel
// of the Overview UI uses this shape. TaskNodeDTO has the raw payload JSON.
type GoalDTO struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
	State     string `json:"state"`
	Origin    string `json:"origin,omitempty"`
	TS        string `json:"ts"`
}

func goalDTO(n *db.Node) GoalDTO {
	assert.That(n != nil, "goal node must not be nil")
	var p struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		log.Printf("[dto] goal %d payload: %v", n.ID, err)
	}
	out := GoalDTO{
		ID:        i64s(n.ID),
		Text:      p.Text,
		VulnClass: p.VulnClass,
		State:     n.State,
		Origin:    n.Origin,
		TS:        rfc3339(n.CreatedAt),
	}
	assert.That(out.ID != "", "goal DTO must have an id")
	return out
}

func goalDTOs(in []*db.Node) []GoalDTO {
	out := make([]GoalDTO, 0, len(in))
	for _, n := range in {
		out = append(out, goalDTO(n))
	}
	assert.That(len(out) == len(in), "each input must have one output")
	return out
}

// ConstraintDTO is one operation constraint (allow/deny) for the constraint panel of the Overview UI.
type ConstraintDTO struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // allow | deny
	Text   string `json:"text"`
	Origin string `json:"origin,omitempty"`
	TS     string `json:"ts,omitempty"`
}

func taskNodeDTOs(in []*db.Node) []TaskNodeDTO {
	out := make([]TaskNodeDTO, 0, len(in))
	for _, n := range in {
		out = append(out, taskNodeDTO(n))
	}
	assert.That(len(out) == len(in), "each input must have one output")
	return out
}

// EdgeDTO is the frontend "Edge": exploration edges and asset edges.
type EdgeDTO struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}

func edgeDTO(e db.Edge) EdgeDTO {
	out := EdgeDTO{Src: i64s(e.From), Dst: i64s(e.To), Rel: e.Rel}
	assert.That(out.Src != "" && out.Dst != "", "edge DTO must have both ends")
	return out
}

func edgeDTOs(in []db.Edge) []EdgeDTO {
	out := make([]EdgeDTO, 0, len(in))
	for _, e := range in {
		out = append(out, edgeDTO(e))
	}
	assert.That(len(out) == len(in), "each input must have one output")
	return out
}

// CoverageAssetRefDTO is one asset reference of the coverage view.
type CoverageAssetRefDTO struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

func coverageAssetRefDTO(ref db.AssetRef) CoverageAssetRefDTO {
	out := CoverageAssetRefDTO{
		ID: ref.ID, Kind: ref.Kind, State: ref.State, Summary: ref.Summary, Inherited: ref.Inherited,
	}
	if ref.SourceTaskID > 0 {
		out.SourceTaskID = i64s(ref.SourceTaskID)
	}
	assert.That(out.ID == ref.ID, "coverage ref DTO must keep the asset id")
	return out
}

// FindingDTO is the frontend "Finding".
type FindingDTO struct {
	CaseID    string  `json:"case_id,omitempty"`
	MemberIDs []int64 `json:"member_ids,omitempty"`

	TrafficCount          int                        `json:"traffic_count"`
	EvidenceVersion       int64                      `json:"evidence_version"`
	ReportEvidenceVersion int64                      `json:"report_evidence_version"`
	ReportStale           bool                       `json:"report_stale"`
	TrafficBindings       []db.FindingTrafficBinding `json:"traffic_bindings,omitempty"`

	ID                   string `json:"id"`
	FindingID            string `json:"finding_id,omitempty"` // standalone findings-table id — the handle for status updates
	VulnClass            string `json:"vulnclass"`
	Name                 string `json:"name,omitempty"` // finding name; when empty, the frontend shows vulnclass
	Severity             string `json:"severity"`       // critical | high | medium | low
	Status               string `json:"status"`         // pending | in_progress | confirmed | resolved | fixed | false_positive | ignored | duplicate | risk_accepted
	Summary              string `json:"summary"`
	Evidence             string `json:"evidence"`
	Remark               string `json:"remark,omitempty"` // manual remark
	Report               string `json:"report,omitempty"` // detailed report (Markdown); returned only by the detail endpoint, empty in lists
	ReportConversationID *int64 `json:"report_conversation_id,omitempty"`

	IntentID        string            `json:"intent_id,omitempty"`
	ParamID         string            `json:"param_id,omitempty"`
	TaskID          string            `json:"task_id,omitempty"`
	TaskDescription string            `json:"task_description,omitempty"`
	SourceTaskID    string            `json:"source_task_id,omitempty"`
	Inherited       bool              `json:"inherited,omitempty"`
	Assets          []FindingAssetDTO `json:"assets,omitempty"`
	// Location is absent for a finding from an older version.
	Location fingerprint.Location `json:"location,omitzero"`
	TS       string               `json:"ts"`
}

// FindingAssetDTO is one anchor asset of a finding, with a label for display.
type FindingAssetDTO struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// assetLabel gives the field that best names an asset, for a compact display.
func assetLabel(a *db.Asset) string {
	assert.That(a != nil, "asset must not be nil")
	switch {
	case a.URL != "":
		if a.Method != "" {
			return a.Method + " " + a.URL
		}
		return a.URL
	case a.Domain != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		return a.Domain
	case a.IP != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.IP, *a.Port)
		}
		return a.IP
	case a.AppName != "":
		return a.AppName
	case a.BundleID != "":
		return a.BundleID
	case a.ServiceName != "":
		return a.ServiceName
	case a.RootDomain != "":
		return a.RootDomain
	default:
		return "#" + i64s(a.ID)
	}
}

// findingPayload mirrors the JSON written by the worker's report_finding tool
// (agent/tools.go addFinding): {vulnclass, severity, summary, evidence:{by,poc}}.
type findingPayload struct {
	VulnClass string               `json:"vulnclass"`
	Name      string               `json:"name"`
	Severity  string               `json:"severity"`
	Summary   string               `json:"summary"`
	Evidence  json.RawMessage      `json:"evidence"`
	Location  fingerprint.Location `json:"location"`
}

func findingDTO(n *db.Node) FindingDTO {
	assert.That(n != nil, "finding node must not be nil")
	var p findingPayload
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		log.Printf("[dto] finding %s payload: %s", strconv.FormatInt(n.ID, 10), strconv.Quote(err.Error()))
	}
	d := FindingDTO{
		ID:        i64s(n.ID),
		VulnClass: p.VulnClass,
		Name:      p.Name,
		Severity:  p.Severity,
		Status:    db.FindingPending,
		Summary:   p.Summary,
		Evidence:  rawString(p.Evidence),
		Location:  p.Location,
		TS:        rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	assert.That(d.ID != "" && d.Status != "", "finding DTO must have an id and a status")
	return d
}

// findingDTOsForTask converts the finding nodes of a task to DTOs. It puts the id and
// description of the task on each DTO, so the global Findings page can group across tasks.
// meta maps a node id to the standalone findings row (id + status + asset ids).
// So the task view shows the same triage state and anchor assets as the global page.
// Nodes with no row keep the 'pending' default and no finding_id (not editable).
// assets holds the anchor asset rows for the labels.
func findingDTOsForTask(t *Task, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	assert.That(t != nil, "task must not be nil")
	assert.That(t.ID != "", "task id must not be empty")
	return findingDTOsForOwner(t.ID, t.Description, in, meta, assets)
}

func findingDTOsForOwner(taskID, description string, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	out := make([]FindingDTO, 0, len(in))
	for _, n := range in {
		d := findingDTO(n)
		d.TaskID = taskID
		d.TaskDescription = description
		if m, ok := meta[n.ID]; ok {
			d.FindingID = i64s(m.ID)
			d.Status = m.Status
			d.Remark = m.Remark
			d.Evidence = m.Evidence
			d.TrafficCount = m.TrafficCount
			d.Assets = findingAssetDTOs(m.AssetIDs, assets)
		}
		out = append(out, d)
	}
	assert.That(len(out) == len(in), "each input must have one output")
	return out
}

// findingAssetDTOs maps anchor asset ids to display DTOs. It skips an id when its
// asset row is not there (for example, deleted).
func findingAssetDTOs(ids []int64, assets map[int64]*db.Asset) []FindingAssetDTO {
	var out []FindingAssetDTO
	for _, aid := range ids {
		if a := assets[aid]; a != nil {
			out = append(out, FindingAssetDTO{ID: i64s(a.ID), Type: a.Type, Label: assetLabel(a)})
		}
	}
	assert.That(len(out) <= len(ids), "asset DTOs must not exceed asset ids")
	return out
}

// findingFromDB converts a standalone DBFinding row to a FindingDTO. task_id and
// task_description are empty when the source task is gone (NULL).
func findingFromDB(f *db.Finding, assets map[int64]*db.Asset) FindingDTO {
	assert.That(f != nil, "finding must not be nil")
	status := f.Status
	if status == "" {
		status = db.FindingPending
	}
	d := FindingDTO{
		ID:           i64s(f.ID),
		FindingID:    i64s(f.ID),
		TrafficCount: f.TrafficCount, EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion,
		ReportStale: f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion, TrafficBindings: f.TrafficBindings,
		VulnClass:            f.VulnClass,
		Name:                 f.Name,
		Severity:             f.Severity,
		Status:               status,
		Summary:              f.Summary,
		Evidence:             f.Evidence,
		Location:             f.Location,
		Remark:               f.Remark,
		Report:               f.Report,
		ReportConversationID: f.ReportConversationID,
		TS:                   rfc3339(f.CreatedAt),
	}
	if f.ExportCaseID > 0 {
		d.ID = "case:" + i64s(f.ExportCaseID)
		d.FindingID = ""
		d.CaseID = i64s(f.ExportCaseID)
		d.MemberIDs = f.ExportMemberIDs
	}
	d.Assets = findingAssetDTOs(f.AssetIDs, assets)
	if f.TaskID != nil {
		d.TaskID = i64s(*f.TaskID)
		d.TaskDescription = f.TaskDescription
	}
	if f.NodeID != nil {
		d.IntentID = "" // node_id is the finding node, not the intent; keep IntentID empty
	}
	assert.That(d.Status != "", "finding DTO must have a status")
	return d
}

// ActivityDTO is the frontend "Activity".
type ActivityDTO struct {
	Seq          int64           `json:"seq"`                 // db Activity.ID
	IntentID     string          `json:"intent_id,omitempty"` // db NodeID
	Worker       string          `json:"worker"`
	TS           string          `json:"ts"` // db CreatedAt
	Kind         string          `json:"kind"`
	Tool         string          `json:"tool,omitempty"`
	ToolUseID    string          `json:"tool_use_id,omitempty"`
	IsError      bool            `json:"is_error"`
	Summary      string          `json:"summary"`
	Detail       string          `json:"detail,omitempty"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
	SourceTaskID string          `json:"source_task_id,omitempty"`
	Inherited    bool            `json:"inherited,omitempty"`
	MainSeg      *int            `json:"main_seg,omitempty"` // main-agent conversation segment (nil for non-mainagent rows)
	// token usage (set only on kind='result'); used for per-session token totals.
	InputTokens      *int `json:"input_tokens,omitempty"`
	OutputTokens     *int `json:"output_tokens,omitempty"`
	CacheReadTokens  *int `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int `json:"cache_write_tokens,omitempty"`
}

func activityDTO(a db.Activity) ActivityDTO {
	intent := ""
	if a.NodeID != nil {
		intent = i64s(*a.NodeID)
	}
	d := ActivityDTO{
		Seq:              a.ID,
		IntentID:         intent,
		Worker:           a.Worker,
		TS:               rfc3339(a.CreatedAt),
		Kind:             a.Kind,
		Tool:             a.Tool,
		ToolUseID:        a.ToolUseID,
		IsError:          a.IsError,
		Summary:          a.Summary,
		Detail:           a.Detail, // list endpoint leaves this empty (lazy)
		Metadata:         a.Metadata,
		InputTokens:      a.InputTokens,
		OutputTokens:     a.OutputTokens,
		CacheReadTokens:  a.CacheReadTokens,
		CacheWriteTokens: a.CacheWriteTokens,
		MainSeg:          a.MainSeg,
	}
	if a.SourceTaskID > 0 {
		d.SourceTaskID = i64s(a.SourceTaskID)
	}
	d.Inherited = a.Inherited
	assert.That(d.Seq == a.ID, "activity DTO must keep the activity id")
	return d
}

func activityDTOs(in []db.Activity) []ActivityDTO {
	out := make([]ActivityDTO, 0, len(in))
	for _, a := range in {
		out = append(out, activityDTO(a))
	}
	assert.That(len(out) == len(in), "each input must have one output")
	return out
}

// AgentDTO is the frontend "Agent", with a string id.
type AgentDTO struct {
	ID               string `json:"id"`
	Key              string `json:"key"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Role             string `json:"role"`
	Builtin          bool   `json:"builtin"`
	Enabled          bool   `json:"enabled"`
	MaxTurns         int    `json:"max_turns"`
	RunSecs          int    `json:"run_seconds"`
	WebSearch        bool   `json:"web_search"`
	InteractiveShell bool   `json:"interactive_shell"`
	LLMProfileID     *int64 `json:"llm_profile_id"` // bound LLM profile; null = follow the task/global setting
	// P3 trigger policy after the run (only custom agents use it).
	TriggerRunMode     string `json:"trigger_run_mode"`
	TriggerMergeMode   string `json:"trigger_merge_mode"`
	TriggerMaxParallel int    `json:"trigger_max_parallel"`
	// binding counts (populated only by the list endpoint) — shown on agent cards.
	McpCount   int `json:"mcp_count"`
	SkillCount int `json:"skill_count"`
	ToolCount  int `json:"tool_count"`
}

func agentDTO(a *db.Agent) AgentDTO {
	assert.That(a != nil, "agent must not be nil")
	out := AgentDTO{
		ID:                 i64s(a.ID),
		Key:                a.Key,
		Name:               a.Name,
		Description:        a.Description,
		Role:               a.Role,
		Builtin:            a.Builtin,
		Enabled:            a.Enabled,
		MaxTurns:           a.MaxTurns,
		RunSecs:            a.RunSecs,
		WebSearch:          a.WebSearch,
		InteractiveShell:   a.InteractiveShell,
		LLMProfileID:       a.LLMProfileID,
		TriggerRunMode:     a.TriggerRunMode,
		TriggerMergeMode:   a.TriggerMergeMode,
		TriggerMaxParallel: a.TriggerMaxParallel,
	}
	assert.That(out.ID != "", "agent DTO must have an id")
	return out
}

func agentDTOs(in []*db.Agent) []AgentDTO {
	out := make([]AgentDTO, 0, len(in))
	for _, a := range in {
		out = append(out, agentDTO(a))
	}
	assert.That(len(out) == len(in), "each input must have one output")
	return out
}

// LLMProfileDTO is the frontend "LLMProfile", with a string id.
type LLMProfileDTO struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Format          string  `json:"format"`
	BaseURL         string  `json:"base_url,omitempty"`
	Proxy           string  `json:"proxy,omitempty"`
	Model           string  `json:"model"`
	APIKeyHint      string  `json:"api_key_hint,omitempty"`
	RatePerSecond   float64 `json:"rate_per_second"`
	RatePerMinute   float64 `json:"rate_per_minute"`
	ContextWindowK  int     `json:"context_window_k"`
	ThinkingType    string  `json:"thinking_type"`
	ReasoningEffort string  `json:"reasoning_effort"`
	IsDefault       bool    `json:"is_default"`
	// Failover parameters: the chain tries a larger priority first, and the active
	// profile is always the head of the chain. pool_exclude=true keeps the profile out
	// of the failover targets, but an agent or task can still bind it explicitly.
	Priority    int  `json:"priority"`
	PoolExclude bool `json:"pool_exclude"`
	// Transport mode: true = SSE stream | false = no stream. No omitempty: false
	// must be in the response. If not, the frontend cannot read "no stream", and
	// the switch goes back to the stream default.
	Streaming bool `json:"streaming"`
	// Output cap for a single reply (0 = not sent, the provider default applies), and
	// the request field name that carries it ('' = max_tokens | 'max_completion_tokens').
	// Only the openai format uses the field name.
	MaxTokens      int    `json:"max_tokens"`
	MaxTokensField string `json:"max_tokens_field"`
	// Custom session header name: when non-empty every request carries this HTTP header,
	// whose value is the session id of the current conversation/intent. '' = not sent.
	// Gateways use it as the key of a prompt cache or of sticky routes.
	SessionHeaderKey string `json:"session_header_key"`
	// The retry overrides of this profile (connect / empty response / same-provider safety
	// window). For each item, attempts: 0 = use the global policy | -1 = no retries
	// at that layer | >0 = number of tries. interval_ms: 0 = default exponential backoff |
	// >0 = use that fixed interval in milliseconds. All 0 = use only the global policy,
	// as in the old behaviour.
	Retry db.RetryOverride `json:"retry"`
}

func llmProfileDTO(p *db.LLMProfile) LLMProfileDTO {
	assert.That(p != nil, "LLM profile must not be nil")
	out := LLMProfileDTO{
		ID:               i64s(p.ID),
		Name:             p.Name,
		Format:           p.Format,
		BaseURL:          p.BaseURL,
		Proxy:            p.Proxy,
		Model:            p.Model,
		APIKeyHint:       p.APIKeyHint,
		RatePerSecond:    p.RatePerSecond,
		RatePerMinute:    p.RatePerMinute,
		ContextWindowK:   p.ContextWindowK,
		ThinkingType:     p.ThinkingType,
		ReasoningEffort:  p.ReasoningEffort,
		IsDefault:        p.IsDefault,
		Priority:         p.Priority,
		PoolExclude:      p.PoolExclude,
		Streaming:        p.Streaming,
		MaxTokens:        p.MaxTokens,
		MaxTokensField:   p.MaxTokensField,
		SessionHeaderKey: p.SessionHeaderKey,
		Retry:            p.Retry,
	}
	assert.That(out.ID != "", "LLM profile DTO must have an id")
	return out
}

func llmProfileDTOs(in []*db.LLMProfile) []LLMProfileDTO {
	out := make([]LLMProfileDTO, 0, len(in))
	for _, p := range in {
		out = append(out, llmProfileDTO(p))
	}
	assert.That(len(out) == len(in), "each input must have one output")
	return out
}

// idStrings formats a slice of int64 ids as strings (for visibility agent ids).
func idStrings(in []int64) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, i64s(v))
	}
	assert.That(len(out) == len(in), "each input must have one output")
	return out
}
