package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/modelanswer"
	"github.com/infrashift/lantern/llmrec"
)

type credentialServerProvider struct {
	calls   int
	invalid bool
}

func (p *credentialServerProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.invalid {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("invalid fixture JSON")}}, "end_turn", llm.Usage{}, nil
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"accounts":[{"username":"qa-user","password":"qa-pass-321"}]}`)}}, "end_turn", llm.Usage{InputTokens: 88, OutputTokens: 22}, nil
}
func (*credentialServerProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) { panic("unexpected stream") }
}

// credentialRequest sends a request to the test server of a credential test.
type credentialRequest = func(method, path, body string) *httptest.ResponseRecorder

// saveCredentialSettings returns a function that restores the credential
// settings of the database. Call it with defer.
func saveCredentialSettings(t *testing.T, s *Server) func() {
	t.Helper()
	oldRecording := s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence)
	oldOn, oldBind := s.m.pg.GetBool(db.SettingCredentialAgent, false), s.m.pg.GetBool(db.SettingCredentialTraffic, false)
	return func() {
		checkCleanup(t, "restore intelligence setting", s.m.pg.SetBool(db.SettingTaskIntelligence, oldRecording))
		checkCleanup(t, "restore credential agent setting", s.m.pg.SetCredentialAgentSettings(t.Context(), &oldOn, nil))
		if oldOn {
			checkCleanup(t, "restore credential binding setting", s.m.pg.SetCredentialAgentSettings(t.Context(), nil, &oldBind))
		}
	}
}

// mustProcessCredentialJob claims the next credential job of the task and
// processes it. The test stops if no job is ready.
func mustProcessCredentialJob(t *testing.T, s *Server, binding bool, taskID int64, what string) {
	t.Helper()
	job, err := s.m.pg.ClaimCredentialJob(t.Context(), binding, taskID)
	if err != nil || job == nil {
		t.Fatal(what, err)
	}
	s.processCredentialJob(t.Context(), job)
}

// checkCredentialSwitchGates checks that the credential switches need the
// recording switch, and turns recording and the credential Agent on.
func checkCredentialSwitchGates(t *testing.T, s *Server, request credentialRequest) {
	t.Helper()
	g1MustSetBool(t, s.m.pg, db.SettingTaskIntelligence, false)
	g1MustSetBool(t, s.m.pg, db.SettingCredentialAgent, false)
	g1MustSetBool(t, s.m.pg, db.SettingCredentialTraffic, false)
	if r := request("PUT", "/api/settings", `{"credential_traffic_binding":true}`); r.Code != 400 {
		t.Fatal("ungated binding", r.Code, r.Body)
	}
	if r := request("PUT", "/api/settings", `{"credential_agent_enabled":true}`); r.Code != 400 {
		t.Fatal("agent enabled without recording", r.Code)
	}
	if r := request("PUT", "/api/settings", `{"task_intelligence_enabled":true}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if r := request("PUT", "/api/settings", `{"credential_agent_enabled":true}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if s.settingsPayload()[db.SettingCredentialTraffic] != false {
		t.Fatal("binding default must be off")
	}
}

// seedCredentialTrafficFlows adds three recorded flows: one that matches the
// credential, one with a different user and one on a different host.
func seedCredentialTrafficFlows(t *testing.T, s *Server) {
	t.Helper()
	seedServerEvidenceFlow(t, s, "credential-proof", []byte(`{"username":"qa-user","password":"qa-pass-321"}`))
	seedServerEvidenceFlow(t, s, "credential-wrong", []byte(`{"username":"other-user","password":"qa-pass-321"}`))
	seedServerEvidenceFlow(t, s, "credential-other-host", []byte(`{"username":"qa-user","password":"qa-pass-321"}`))
	// Direct fixture inserts bypass the full-text index of the capture writer.
	for _, id := range []string{"credential-proof", "credential-wrong", "credential-other-host"} {
		if _, err := s.m.traffic.DB().ExecContext(t.Context(), `INSERT INTO ex_fts(rowid,content) SELECT rowid,? FROM exchanges WHERE id=?`, `{"username":"qa-user","password":"qa-pass-321"}`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.m.traffic.DB().ExecContext(t.Context(), `UPDATE exchanges SET host='other.local',url='http://other.local/' WHERE id='credential-other-host'`); err != nil {
		t.Fatal(err)
	}
}

// checkCredentialFlowScopes checks who can read the bound flow: the task, a
// task that inherits from it, and the asset. An unrelated task cannot.
func checkCredentialFlowScopes(t *testing.T, s *Server, request credentialRequest, taskID, assetID, itemID int64) {
	t.Helper()
	other, err := s.m.pg.CreateTask("credential scope", "local", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { checkCleanup(t, "delete task", s.m.pg.DeleteTask(other.ID)) }()
	if r := request("GET", fmt.Sprintf("/api/tasks/%d/intelligence/%d/traffic/credential-proof", other.ID, itemID), ""); r.Code != 404 {
		t.Fatal("unrelated task reads flow", r.Code)
	}
	if _, err = s.m.pg.ExecContext(t.Context(), `INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, other.ID, taskID); err != nil {
		t.Fatal(err)
	}
	if r := request("GET", fmt.Sprintf("/api/tasks/%d/intelligence/%d/traffic/credential-proof", other.ID, itemID), ""); r.Code != 200 {
		t.Fatal("inherited read failed", r.Code)
	}
	if r := request("POST", fmt.Sprintf("/api/tasks/%d/intelligence/%d/credentials/retry", other.ID, itemID), ""); r.Code != 404 {
		t.Fatal("inherited write accepted", r.Code)
	}
	if r := request("GET", fmt.Sprintf("/api/assets/%d/intelligence/%d/traffic/credential-proof", assetID, itemID), ""); r.Code != 200 {
		t.Fatal("asset read failed", r.Code, r.Body)
	}
}

// checkCredentialProseUsesModel checks that a prose credential calls the
// isolated model once, and that the usage goes to the dedicated lane.
func checkCredentialProseUsesModel(t *testing.T, s *Server, mock *credentialServerProvider, taskID int64, in db.IntelligenceInput) {
	t.Helper()
	in.Title = "prose fixture"
	in.Content = "the password for qa-user is qa-pass-321"
	prose, err := s.m.pg.RecordIntelligence(t.Context(), taskID, 0, "fixture", in)
	if err != nil {
		t.Fatal(err)
	}
	mustProcessCredentialJob(t, s, true, taskID, "no prose job")
	got := g1MustGetIntelligence(t, s.m.pg, prose.ID)
	if got.Credentials.Method != "agent" || mock.calls != 1 || got.Credentials.InputTokens != 88 {
		t.Fatalf("model: %+v calls=%d", got.Credentials, mock.calls)
	}
	var count int
	err = s.m.pg.QueryRowContext(t.Context(), `SELECT count(*) FROM llm_usage WHERE task_id=$1 AND worker=$2 AND input_tokens=88`, fmt.Sprint(taskID), db.CredentialAgentKey).Scan(&count)
	if err != nil || count != 1 {
		t.Fatal("usage not attributed", count, err)
	}
}

// checkCredentialAgentOff checks that the off switch clears the binding
// switch, refuses a retry and still shows the derived credentials.
func checkCredentialAgentOff(t *testing.T, s *Server, request credentialRequest, taskID, itemID int64) {
	t.Helper()
	if r := request("PUT", "/api/settings", `{"credential_agent_enabled":false}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	if s.m.pg.GetBool(db.SettingCredentialTraffic, true) {
		t.Fatal("dependent switch not cleared")
	}
	if r := request("POST", fmt.Sprintf("/api/tasks/%d/intelligence/%d/credentials/retry", taskID, itemID), ""); r.Code != 409 {
		t.Fatal("off retry accepted", r.Code)
	}
	list := request("GET", fmt.Sprintf("/api/tasks/%d/intelligence", taskID), "")
	var page db.IntelligencePage
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil || len(page.Items) != 2 || page.CredentialAgentEnabled || page.Items[0].Credentials == nil {
		t.Fatal("off hid derived credentials", err)
	}
}

func TestCredentialProcessingFlowBindingAndScopes(t *testing.T) {
	s, initial, request := trafficEvidenceServer(t)
	f, err := s.m.pg.GetFinding(initial.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	taskID := *f.TaskID
	defer saveCredentialSettings(t, s)()
	checkCredentialSwitchGates(t, s, request)
	assetID, err := s.m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://evidence.local", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	defer g1CleanupExec(t, s.m.pg, `DELETE FROM assets WHERE id=$1`, assetID)
	in := db.IntelligenceInput{Kind: "credential", Title: "structured fixture", Content: `{"username":"qa-user","password":"qa-pass-321"}`, Evidence: "http://evidence.local local fixture", Confidence: "observed", AssetIDs: []int64{assetID}}
	item, err := s.m.pg.RecordIntelligence(t.Context(), taskID, 0, "fixture", in)
	if err != nil {
		t.Fatal(err)
	}
	mock := &credentialServerProvider{}
	s.llmOn = true
	s.llmProv = llmrec.Wrap(mock, s.m.pg, "fixture", "fixture", "", "", llmrec.StaticToggle(false))
	s.llmCfg.Model = "fixture"
	mustProcessCredentialJob(t, s, false, taskID, "no rules job")
	got, err := s.m.pg.GetIntelligence(t.Context(), item.ID)
	if err != nil || got.Credentials.State != "ready" || len(got.Credentials.Accounts) != 1 || mock.calls != 0 || got.Credentials.TrafficState != "off" {
		t.Fatalf("rules: %+v %v calls=%d", got.Credentials, err, mock.calls)
	}
	seedCredentialTrafficFlows(t, s)
	if r := request("PUT", "/api/settings", `{"credential_traffic_binding":true}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	mustProcessCredentialJob(t, s, true, taskID, "no late binding job")
	got = g1MustGetIntelligence(t, s.m.pg, item.ID)
	if got.Credentials.TrafficState != "ready" || len(got.Credentials.Traffic) != 1 || got.Credentials.Traffic[0].ID != "credential-proof" || mock.calls != 0 || got.Status != "unverified" {
		t.Fatalf("binding: %+v calls=%d", got.Credentials, mock.calls)
	}
	base := fmt.Sprintf("/api/tasks/%d/intelligence/%d/traffic/credential-proof", taskID, item.ID)
	r := request("GET", base, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), "qa-pass-321") {
		t.Fatal("flow detail", r.Code, r.Body)
	}
	checkCredentialFlowScopes(t, s, request, taskID, assetID, item.ID)
	for _, q := range []string{`DELETE FROM exchange_bodies WHERE id='credential-proof'`, `DELETE FROM exchanges WHERE id='credential-proof'`} {
		if _, delErr := s.m.traffic.DB().ExecContext(t.Context(), q); delErr != nil {
			t.Fatal(delErr)
		}
	}
	if r = request("GET", base, ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"unavailable":true`) || !strings.Contains(r.Body.String(), "qa-pass-321") {
		t.Fatal("saved excerpt lost", r.Code, r.Body)
	}
	// A retry must keep bindings and excerpts after the test deletes the live traffic.
	if r = request("POST", fmt.Sprintf("/api/tasks/%d/intelligence/%d/credentials/retry", taskID, item.ID), ""); r.Code != 202 {
		t.Fatal(r.Code, r.Body)
	}
	mustProcessCredentialJob(t, s, true, taskID, "no retry job")
	preserved := g1MustGetIntelligence(t, s.m.pg, item.ID)
	if len(preserved.Credentials.Traffic) != 1 || preserved.Credentials.Traffic[0].ID != "credential-proof" {
		t.Fatal("retry lost saved evidence")
	}
	// A prose credential invokes the isolated model exactly once, with usage
	// attributed to the dedicated lane, also when body recording is off.
	checkCredentialProseUsesModel(t, s, mock, taskID, in)
	checkCredentialAgentOff(t, s, request, taskID, item.ID)
}

type blockingCredentialProvider struct{ entered chan struct{} }

func (p *blockingCredentialProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	close(p.entered)
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, errors.New("cancelled fixture")
}
func (*blockingCredentialProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) { panic("unexpected streaming") }
}
func TestCredentialDisableCancelsInFlightModel(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	taskID := *finding.TaskID
	defer saveCredentialSettings(t, s)()
	on := true
	if err = s.m.pg.SetIntelligenceSettings(t.Context(), &on, &on, nil); err != nil {
		t.Fatal(err)
	}
	item, err := s.m.pg.RecordIntelligence(t.Context(), taskID, 0, "fixture", db.IntelligenceInput{Kind: "credential", Title: "cancel fixture", Content: "the password for qa-user is qa-pass-321", Evidence: "local fixture", Confidence: "observed"})
	if err != nil {
		t.Fatal(err)
	}
	mock := &blockingCredentialProvider{entered: make(chan struct{})}
	s.llmOn = true
	s.llmProv = mock
	job, err := s.m.pg.ClaimCredentialJob(t.Context(), false, taskID)
	if err != nil || job == nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { s.processCredentialJob(t.Context(), job); close(done) }()
	select {
	case <-mock.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("model never started")
	}
	if r := request("PUT", "/api/settings", `{"credential_agent_enabled":false}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("switch did not cancel model")
	}
	got, err := s.m.pg.GetIntelligence(t.Context(), item.ID)
	if err != nil || got.Credentials.State != "queued" || len(got.Credentials.Accounts) != 0 || got.Content != item.Content {
		t.Fatal("off published result or lost raw input", err)
	}
	if next, claimErr := s.m.pg.ClaimCredentialJob(t.Context(), false, taskID); claimErr != nil || next != nil {
		t.Fatal("off admitted a new run")
	}
}
func TestCredentialTokenMatchesWithoutUsername(t *testing.T) {
	a := db.CredentialAccount{Username: "qa-user", Password: "qa-pass-321", Token: "qa-token-123456"}
	if !credentialMatches(`{"token":"qa-token-123456"}`, a) {
		t.Fatal("token-only response not matched")
	}
	if !credentialMatches(`{"username":"qa-user","password":"qa-pass-321"}`, a) {
		t.Fatal("password request not matched when a token is also known")
	}
	if credentialMatches(`{"username":"other","password":"qa-pass-321"}`, a) {
		t.Fatal("other account incorrectly matched")
	}
}

func TestCredentialFailedModelCanRetry(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	taskID := *finding.TaskID
	oldRecord, oldAgent, oldBind := s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence), s.m.pg.GetBool(db.SettingCredentialAgent, false), s.m.pg.GetBool(db.SettingCredentialTraffic, false)
	defer func() {
		checkCleanup(t, "restore intelligence settings", s.m.pg.SetIntelligenceSettings(t.Context(), &oldRecord, &oldAgent, &oldBind))
	}()
	on, off := true, false
	if err = s.m.pg.SetIntelligenceSettings(t.Context(), &on, &on, &off); err != nil {
		t.Fatal(err)
	}
	item, err := s.m.pg.RecordIntelligence(t.Context(), taskID, 0, "fixture", db.IntelligenceInput{Kind: "credential", Title: "retry fixture", Content: "the password for qa-user is qa-pass-321", Evidence: "local fixture", Confidence: "observed"})
	if err != nil {
		t.Fatal(err)
	}
	mock := &credentialServerProvider{invalid: true}
	s.llmOn = true
	s.llmProv = mock
	job, err := s.m.pg.ClaimCredentialJob(t.Context(), false, taskID)
	if err != nil || job == nil {
		t.Fatal(err)
	}
	s.processCredentialJob(t.Context(), job)
	got := g1MustGetIntelligence(t, s.m.pg, item.ID)
	if got.Credentials.State != "error" || mock.calls != 1+modelanswer.MaxRepairs {
		t.Fatal("failure not recorded")
	}
	if again, claimErr := s.m.pg.ClaimCredentialJob(t.Context(), false, taskID); claimErr != nil || again != nil {
		t.Fatal("failed model automatically retried")
	}
	mock.invalid = false
	if r := request("POST", fmt.Sprintf("/api/tasks/%d/intelligence/%d/credentials/retry", taskID, item.ID), ""); r.Code != 202 {
		t.Fatal(r.Code, r.Body)
	}
	job, err = s.m.pg.ClaimCredentialJob(t.Context(), false, taskID)
	if err != nil || job == nil {
		t.Fatal(err)
	}
	s.processCredentialJob(t.Context(), job)
	got = g1MustGetIntelligence(t, s.m.pg, item.ID)
	if got.Credentials.State != "ready" || len(got.Credentials.Accounts) != 1 || mock.calls != 2+modelanswer.MaxRepairs {
		t.Fatal("explicit retry did not call model again")
	}
}
