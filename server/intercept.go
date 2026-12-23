package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/guard"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/intercept/jev"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/modelanswer"
	"github.com/infrashift/lantern/llmrec"
)

// judgeWorkerLane is the usage-ledger "worker" label for intercept fallback-judge
// calls, so a query can find the judge spend apart from the worker/planner/main lanes.
const judgeWorkerLane = "judge"

// chatGuard returns a guard wired with the manager's interceptor, used for chat
// conversations. Called once per applyLLM so a new LLM config always gets a fresh guard.
func (s *Server) chatGuard() *guard.Guard {
	assert.That(s != nil && s.m != nil, "server and manager must not be nil")
	g := guard.NewWithInterceptor(s.m.interceptor)
	assert.That(g != nil, "chat guard must not be nil")
	g.SetScopeSource(s.m)
	return g
}

// wireInterceptReviewer installs the LLM fallback judge into the interceptor. The
// judge runs only on tool calls that matched no rule (see intercept.Judge). It
// resolves the configured judge profile (0 → active/default), builds a provider,
// and runs one JSON verdict call that tells the reason for each verdict.
func (s *Server) wireInterceptReviewer() {
	assert.That(s != nil && s.m != nil, "server and manager must not be nil")
	assert.That(s.m.interceptor != nil, "interceptor must not be nil")
	s.m.interceptor.SetReviewer(serverInterceptReviewer{server: s})
}

type serverInterceptReviewer struct {
	server *Server
}

func (r serverInterceptReviewer) Review(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
	assert.That(r.server != nil && r.server.m != nil, "reviewer must have a server")
	s := r.server
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	if profileID == 0 {
		return intercept.Decision{}, fmt.Errorf("no usable judge model configured")
	}
	assert.That(profileID != 0, "judge profile id must be set")
	profile, err := s.m.pg.ProfileByID(profileID)
	if err != nil || profile == nil {
		return intercept.Decision{ProfileID: profileID}, fmt.Errorf("judge model profile %d is unavailable", profileID)
	}
	if profile.Format == "jev" {
		if strings.TrimSpace(profile.APIKey) == "" {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("no API key is set for the Jev judge model")
		}
		ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
		started := time.Now()
		decision, usage, reviewErr := (jev.Config{
			BaseURL: profile.BaseURL, APIKey: profile.APIKey, Model: profile.Model, Proxy: profile.Proxy,
		}).ReviewWithUsage(ctx, input, prompt, s.m.interceptor.GetJudgeConfig().ConfidenceThreshold, profileID)
		s.recordJevJudgeUsage(ctx, profile, usage, started, reviewErr)
		return decision, reviewErr
	}
	prov, _, ok := s.providerForProfile(profileID)
	if !ok {
		return intercept.Decision{ProfileID: profileID}, fmt.Errorf("judge model profile %d is unavailable", profileID)
	}
	// Tag this call's usage as the "judge" lane so the config page can report
	// how much the fallback approval has spent, separate from model profiles.
	ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
	v, err := reviewCompletion(ctx, prov, prompt, input)
	if err != nil {
		return intercept.Decision{ProfileID: profileID}, err
	}
	return intercept.Decision{Action: v.Action, Message: v.Reason, ProfileID: profileID}, nil
}

func (s *Server) recordJevJudgeUsage(ctx context.Context, profile *db.LLMProfile, usage jev.Usage, started time.Time, callErr error) {
	assert.That(ctx != nil, "context must not be nil")
	if s == nil || s.m == nil || s.m.PG() == nil || profile == nil {
		return
	}
	status := "ok"
	if callErr != nil {
		status = "error"
	}
	model := strings.TrimSpace(profile.Model)
	if model == "" {
		model = jev.DefaultModel
	}
	assert.That(model != "", "judge usage must name a model")
	if err := s.m.PG().InsertLLMUsage(&db.LLMUsage{
		TaskID:       llmrec.TaskIDFrom(ctx),
		Worker:       judgeWorkerLane,
		Model:        model,
		ProfileName:  profile.Name,
		LatencyMs:    int(time.Since(started).Milliseconds()),
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		Status:       status,
	}); err != nil {
		log.Printf("[llmusage] Jev judge insert: %v", err)
	}
}

// reviewCompletion asks the judge for a verdict. The answer must agree with the
// CUE contract, and the judge gets the exact error to correct it.
func reviewCompletion(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput) (intercept.Verdict, error) {
	assert.That(ctx != nil && prov != nil, "context and provider must not be nil")
	user, err := json.Marshal(input)
	if err != nil {
		return intercept.Verdict{}, fmt.Errorf("encode the review input: %w", err)
	}
	var answer intercept.VerdictAnswer
	model := judgeModel{prov: prov, system: prompt}
	if _, err := modelanswer.Ask(ctx, model, llm.UserText(string(user)), intercept.VerdictContract, &answer); err != nil {
		return intercept.Verdict{}, err
	}
	return answer.Verdict(), nil
}

// judgeModel makes one short call: no thinking and a low temperature.
// Its token limit has space for the reason and the end of the JSON object.
type judgeModel struct {
	prov   llm.Provider
	system string
}

// Answer returns the full text of one judge call.
func (m judgeModel) Answer(ctx context.Context, messages []llm.Message, repair bool) (string, llm.Usage, error) {
	assert.That(m.prov != nil && len(messages) > 0, "judge must have a provider and a question")
	if repair {
		ctx = llmrec.WithRepair(ctx)
	}
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{m.system},
		Messages:    messages,
		MaxTokens:   1024,
		Temperature: &temp,
		Thinking:    "disabled",
	}
	var sb strings.Builder
	for ev, err := range m.prov.Stream(ctx, req) {
		if err != nil {
			return "", llm.Usage{}, err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	assert.That(ctx != nil, "judge context must not be nil")
	// The recorder of the provider stores the usage of each call.
	return sb.String(), llm.Usage{}, nil
}

// --- intercept rule CRUD ---

func (s *Server) interceptListRules(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.InterceptRule{}
	}
	assert.That(rules != nil, "rule list must not be nil")
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) interceptCreateRule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req interceptRuleReq
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#InterceptRuleRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateInterceptRule(req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(s.m.interceptor != nil, "interceptor must not be nil")
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req interceptRuleReq
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#InterceptRuleRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateInterceptRule(id, req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(s.m.interceptor != nil, "interceptor must not be nil")
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	if err := pg.DeleteInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(s.m.interceptor != nil, "interceptor must not be nil")
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) interceptToggleRule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ToggleRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if err := pg.ToggleInterceptRule(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(s.m.interceptor != nil, "interceptor must not be nil")
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// --- pending (ask) ---

func (s *Server) interceptListPending(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	var (
		pending []db.InterceptPending
		err     error
	)
	if taskID != "" {
		pending, err = pg.ListPendingInterceptsByTask(taskID)
	} else {
		pending, err = pg.ListPendingIntercepts()
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	assert.That(pending != nil, "pending list must not be nil")
	writeJSON(w, 200, map[string]any{"pending": pending})
}

func (s *Server) interceptPendingSummary(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskID == "" {
		count, err := pg.CountPendingIntercepts()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"count": count})
		return
	}
	summary, err := pg.TaskPendingInterceptSummary(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if summary.AgentNames == nil {
		summary.AgentNames = []string{}
	}
	assert.That(summary.AgentNames != nil, "agent name list must not be nil")
	writeJSON(w, 200, summary)
}

func (s *Server) interceptGetOne(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	p, err := pg.GetInterceptPending(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) interceptListTaskItems(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, listErr := pg.ListTaskInterceptsLimit(taskID, 200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	res, err := pg.ListTaskInterceptsPage(taskID, page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeInterceptPage(w, res, page, size)
}

func (s *Server) interceptHistory(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, listErr := pg.ListAllIntercepts(200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	res, err := pg.ListAllInterceptsPage(page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeInterceptPage(w, res, page, size)
}

func writeInterceptPage(w http.ResponseWriter, res db.InterceptApprovalPage, page, size int) {
	assert.That(w != nil, "writer must not be nil")
	assert.That(page >= 1 && size >= 1 && size <= 100, "page params must be normalized")
	items := res.Items
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	payload := map[string]any{
		"items":     items,
		"total":     res.Total,
		"has_more":  res.HasMore,
		"page":      page,
		"page_size": size,
	}
	if res.TotalApproximate {
		payload["total_approximate"] = true
	}
	if res.TotalCapped {
		payload["total_capped"] = true
	}
	writeJSON(w, 200, payload)
}

func interceptFilterParams(q url.Values) (db.InterceptApprovalFilter, error) {
	assert.That(q != nil, "query values must not be nil")
	filter := db.InterceptApprovalFilter{
		Status:         q.Get("status"),
		DecisionSource: q.Get("decision_source"),
		Search:         strings.TrimSpace(q.Get("q")),
		CreatedFrom:    q.Get("from"),
		CreatedTo:      q.Get("to"),
	}
	if utf8.RuneCountInString(filter.Search) > 200 {
		return filter, fmt.Errorf("q must not exceed 200 characters")
	}
	if strings.HasPrefix(filter.Search, "#") {
		id, err := strconv.ParseInt(strings.TrimPrefix(filter.Search, "#"), 10, 64)
		if err != nil || id <= 0 {
			return filter, fmt.Errorf("approval number must be # followed by a positive integer")
		}
	}
	for name, value := range map[string]string{"from": filter.CreatedFrom, "to": filter.CreatedTo} {
		if value == "" {
			continue
		}
		if _, err := time.Parse("2006-01-02", value); err != nil {
			return filter, fmt.Errorf("%s must be a YYYY-MM-DD date", name)
		}
	}
	if filter.CreatedFrom != "" && filter.CreatedTo != "" && filter.CreatedFrom > filter.CreatedTo {
		return filter, fmt.Errorf("from must not be later than to")
	}
	switch filter.Status {
	case "", "pending", "allowed", "denied", "timeout":
	default:
		return filter, fmt.Errorf("status must be pending, allowed, denied or timeout")
	}
	switch filter.DecisionSource {
	case "", "model", "rule", "manual", "unknown":
	default:
		return filter, fmt.Errorf("decision_source must be model, rule, manual or unknown")
	}
	return filter, nil
}

func interceptPageParams(q url.Values) (page, size int) {
	page = atoiDefault(q.Get("page"), 1)
	size = atoiDefault(q.Get("size"), 20)
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	assert.That(page >= 1 && size >= 1 && size <= 100, "page params must be in range")
	return page, size
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	var req struct {
		Decision string `json:"decision"` // "allowed" | "denied"
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#InterceptDecisionRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if req.Decision != "allowed" && req.Decision != "denied" {
		writeErr(w, 400, "decision must be allowed or denied")
		return
	}
	assert.That(s.m.interceptor != nil, "interceptor must not be nil")
	if err := s.m.interceptor.Decide(id, req.Decision == "allowed"); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- tool-config (global tool intercept scope) ---

// interceptGetToolConfig returns the list of tool names that are currently
// configured to enter the intercept rule system.
func (s *Server) interceptGetToolConfig(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	assert.That(s.m != nil && s.m.interceptor != nil, "interceptor must not be nil")
	tools, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enabled_tools": tools})
}

// interceptSetToolConfig replaces the list of tool names that go into
// the intercept rule system.
func (s *Server) interceptSetToolConfig(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var req struct {
		EnabledTools []string `json:"enabled_tools"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#InterceptToolsRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if req.EnabledTools == nil {
		req.EnabledTools = []string{}
	}
	assert.That(req.EnabledTools != nil, "enabled tool list must not be nil")
	if err := s.m.interceptor.SetEnabledTools(req.EnabledTools); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- LLM fallback judge config (global model fallback) ---

// interceptGetJudgeConfig returns the resolved judge configuration. Prompt is the
// effective prompt (built-in template when unset), so the UI can prefill it.
func (s *Server) interceptGetJudgeConfig(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	assert.That(s.m != nil && s.m.interceptor != nil, "interceptor must not be nil")
	writeJSON(w, 200, s.m.interceptor.GetJudgeConfig())
}

// interceptSetJudgeConfig persists the judge configuration.
func (s *Server) interceptSetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var raw json.RawMessage
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#JudgeConfigRequest", &raw); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	var req intercept.JudgeConfig
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, present := fields["confidence_threshold"]; !present {
		req.ConfidenceThreshold = 0.55
	} else if req.ConfidenceThreshold < 0 || req.ConfidenceThreshold > 1 {
		writeErr(w, 400, "confidence_threshold must be between 0 and 1")
		return
	}
	switch req.FailAction {
	case "allow", "ask", "deny":
	default:
		writeErr(w, 400, "fail_action must be allow, ask or deny")
		return
	}
	switch req.AskTimeoutAction {
	case "allow", "deny":
	default:
		writeErr(w, 400, "ask_timeout_action must be allow or deny")
		return
	}
	switch req.IncompleteScriptAction {
	case "":
		req.IncompleteScriptAction = intercept.DefaultIncompleteScriptAction
	case "ask", "model":
	default:
		writeErr(w, 400, "incomplete_script_action must be ask or model")
		return
	}
	assert.That(req.ConfidenceThreshold >= 0 && req.ConfidenceThreshold <= 1, "confidence threshold must be in range")
	if err := req.ValidateRetry(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.m.interceptor.SetJudgeConfig(req); err != nil {
		if strings.Contains(err.Error(), "confidence_threshold") {
			writeErr(w, 400, err.Error())
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// interceptJudgeUsage returns the fallback judge's cumulative token spend plus a
// recent daily series, for the config page. ?days bounds the daily series (default 30).
func (s *Server) interceptJudgeUsage(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, db.JudgeUsage{Daily: []db.JudgeDayUsage{}})
		return
	}
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	assert.That(pg != nil, "database must not be nil")
	usage, err := pg.JudgeUsageStats(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, usage)
}

// --- helpers ---

type interceptRuleReq struct {
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"`
	MatchType      string `json:"match_type"`
	Pattern        string `json:"pattern"`
	Action         string `json:"action"`
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
}

func validateInterceptRuleReq(req interceptRuleReq) error {
	if req.Name == "" {
		return fmt.Errorf("name must not be empty")
	}
	switch req.MatchTarget {
	case "tool_name", "tool_input":
	default:
		return fmt.Errorf("match_target must be tool_name or tool_input")
	}
	switch req.MatchType {
	case "string", "regex":
	default:
		return fmt.Errorf("match_type must be string or regex")
	}
	if req.Pattern == "" {
		return fmt.Errorf("pattern must not be empty")
	}
	switch req.Action {
	case "allow", "deny", "ask":
	default:
		return fmt.Errorf("action must be allow, deny or ask")
	}
	if req.MatchType == "regex" {
		if _, err := regexp.Compile(req.Pattern); err != nil {
			return fmt.Errorf("pattern is not a valid regex: %w", err)
		}
	}
	assert.That(req.Name != "" && req.Pattern != "", "a valid rule must have a name and a pattern")
	return nil
}

func (s *Server) interceptDetail(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	detail, err := pg.GetInterceptDetail(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if detail == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, detail)
}

// The jump endpoint returns only the original call and its paired result.
func (s *Server) interceptExecution(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	target, err := pg.GetInterceptExecution(id)
	if errors.Is(err, db.ErrInterceptTaskDeleted) || errors.Is(err, db.ErrInterceptSessionDeleted) {
		writeErr(w, http.StatusGone, err.Error())
		return
	}
	if errors.Is(err, db.ErrInterceptExecutionUnavailable) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if target == nil {
		writeMissingInterceptExecution(w, r, pg)
		return
	}
	writeJSON(w, 200, map[string]any{"conversation_id": target.ConversationID, "task_id": target.TaskID, "session": target.Session, "seq": target.Seq, "items": activityDTOs(target.Items)})
}

// writeMissingInterceptExecution writes the error for an approval row that is gone.
// A conversation delete cascades to the approval rows. An old source link still
// has its conversation ID. So the message can be precise, and the server need not
// keep deleted conversations or change how a delete works.
func writeMissingInterceptExecution(w http.ResponseWriter, r *http.Request, pg *db.DB) {
	assert.That(w != nil && r != nil && pg != nil, "writer, request, and database must not be nil")
	if convID, parseErr := strconv.ParseInt(r.URL.Query().Get("conversation"), 10, 64); parseErr == nil && convID > 0 {
		conv, getErr := pg.GetConversation(convID)
		if getErr != nil {
			writeErr(w, 500, getErr.Error())
			return
		}
		if conv == nil {
			writeErr(w, http.StatusGone, "conversation has been deleted")
			return
		}
	}
	writeErr(w, 404, "approval record has been deleted or not found")
}
