package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
)

func TestChatMentionParsing(t *testing.T) {
	refs, err := parseChatMentions("analyze@[Finding#12 same name] and @[Endpoint#34 GET /api] @[finding#12 duplicate] user@example.com @finding")
	if err != nil || len(refs) != 2 || refs[0].Kind != "finding" || refs[1].ID != 34 {
		t.Fatalf("refs=%+v err=%v", refs, err)
	}
	// Legacy Chinese tokens from older drafts and history still resolve.
	legacy, err := parseChatMentions("@[漏洞#12 旧标题] @[域名#7] @[子域名#8]")
	if err != nil || len(legacy) != 3 || legacy[0].Kind != "finding" || legacy[0].Name != "Finding" || legacy[1].Kind != "root_domain" || legacy[2].Kind != "subdomain" {
		t.Fatalf("legacy refs=%+v err=%v", legacy, err)
	}
	for _, msg := range []string{"@[Finding#0]", "@[Finding#999999999999999999999999]"} {
		if _, err := parseChatMentions(msg); err == nil {
			t.Fatalf("accepted %q", msg)
		}
	}
	var msg strings.Builder
	for i := 1; i <= 11; i++ {
		fmt.Fprintf(&msg, "@[Asset#%d] ", i)
	}
	if _, err := parseChatMentions(msg.String()); err == nil {
		t.Fatal("accepted more than 10 references")
	}
	if actual, err := composeChatMentionMessage(nil, "plain message user@example.com @finding"); err != nil || actual != "plain message user@example.com @finding" {
		t.Fatalf("plain chat changed: %s %v", actual, err)
	}
}

func TestChatMentionPagination(t *testing.T) {
	s, fid := newRetestServer(t)
	pg := s.m.pg
	query := fmt.Sprintf("mention-pages-%d", fid)
	for i := 0; i < 43; i++ {
		id, err := pg.AddFinding(0, 0, "xss", query, "low", query, "proof", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { g1CleanupDeleteFinding(t, pg, id) })
	}
	var companyID, assetID int64
	if err := pg.QueryRowContext(t.Context(), `INSERT INTO companies(name,nkey) VALUES($1,$1) RETURNING id`, query).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g1CleanupExec(t, pg, `DELETE FROM companies WHERE id=$1`, companyID) })
	if err := pg.QueryRowContext(t.Context(), `INSERT INTO assets(type,app_name,bundle_id) VALUES('app',$1,$1) RETURNING id`, query).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g1CleanupExec(t, pg, `DELETE FROM assets WHERE id=$1`, assetID) })
	seen := walkChatMentionPages(t, pg, query)
	if len(seen) != 45 {
		t.Fatalf("lost records: %d", len(seen))
	}
	checkChatMentionExactIDFirst(t, pg, fid)
	w := httptest.NewRecorder()
	s.searchChatMentions(w, newTestRequest(t, "GET", "/api/chat/mentions?cursor=invalid", http.NoBody))
	if w.Code != 400 {
		t.Fatalf("bad cursor: %d", w.Code)
	}
}

// walkChatMentionPages reads all pages of a mention search. It checks the
// page size, duplicates and the stale cursor, and returns the keys it saw.
func walkChatMentionPages(t *testing.T, pg *db.DB, query string) map[string]bool {
	t.Helper()
	cursor := ""
	seen := map[string]bool{}
	for pageNum := 0; ; pageNum++ {
		if pageNum > 3 {
			t.Fatal("pagination did not terminate")
		}
		page, err := pg.SearchChatMentionsPage(t.Context(), "", query, cursor)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Items) > 20 {
			t.Fatal("page exceeded limit")
		}
		for _, item := range page.Items {
			key := fmt.Sprintf("%s:%d", item.Kind, item.ID)
			if seen[key] {
				t.Fatalf("duplicate %s", key)
			}
			seen[key] = true
		}
		if pageNum == 0 {
			checkStaleChatMentionCursor(t, pg, page.NextCursor)
		}
		cursor = page.NextCursor
		if cursor == "" {
			return seen
		}
	}
}

// checkStaleChatMentionCursor checks that the first page has a next cursor,
// and that the cursor does not work for a different query.
func checkStaleChatMentionCursor(t *testing.T, pg *db.DB, next string) {
	t.Helper()
	if next == "" {
		t.Fatal("missing next page")
	}
	if _, err := pg.SearchChatMentionsPage(t.Context(), "", "changed", next); !errors.Is(err, db.ErrInvalidChatMentionCursor) {
		t.Fatalf("accepted stale cursor: %v", err)
	}
}

// checkChatMentionExactIDFirst checks that an exact finding ID comes first
// and that the next page does not show it again.
func checkChatMentionExactIDFirst(t *testing.T, pg *db.DB, fid int64) {
	t.Helper()
	page, err := pg.SearchChatMentionsPage(t.Context(), "finding", fmt.Sprint(fid), "")
	if err != nil || len(page.Items) == 0 || page.Items[0].ID != fid {
		t.Fatalf("exact id not first: %+v %v", page, err)
	}
	next, err := pg.SearchChatMentionsPage(t.Context(), "finding", fmt.Sprint(fid), page.NextCursor)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range next.Items {
		if item.ID == fid {
			t.Fatal("exact id repeated on second page")
		}
	}
}

func TestChatMentionWorkerReceivesServerDetails(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeManagerForTest(t, m)
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m)}
	task, err := m.CreateTask("Worker mention test", "Read referenced records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		checkCleanup(t, "wait task quiescent", s.waitTaskQuiescent(drain, task.ID))
		deleteTaskForTest(t, m, task.ID)
	}()
	iid, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "Read referenced records only"}, 1, "paused", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := m.pg.AddFinding(0, 0, "xss", "Worker mention", "low", "summary", "worker-hidden-proof", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g1CleanupDeleteFinding(t, m.pg, fid)
	requests := make(chan llm.CompletionRequest, 10)
	worker := agent.NewWorker(retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		requests <- req
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("references read")}}, "end_turn", llm.Usage{}, nil
	}}, "test", m.dir, nil, 10000, 1)
	worker.SetNonStreaming(agent.StaticBool(true))
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return nil, worker
	})
	send := func(message string) *httptest.ResponseRecorder {
		body := mustMarshal(t, map[string]string{"message": message, "request_id": "worker-mention-test"})
		r := newTestRequest(t, "POST", "/", strings.NewReader(string(body)))
		r.SetPathValue("id", task.ID)
		r.SetPathValue("iid", fmt.Sprint(iid))
		w := httptest.NewRecorder()
		s.sendWorkerMessage(w, r)
		return w
	}
	if w := send("@[Finding#9223372036854775807]"); w.Code != 400 {
		t.Fatalf("invalid ref accepted: %d %s", w.Code, w.Body)
	}
	checkMentionIntentUntouched(t, task, iid)
	message := fmt.Sprintf("please verify @[Finding#%d test]", fid)
	if w := send(message); w.Code != 200 {
		t.Fatalf("send: %d %s", w.Code, w.Body)
	}
	select {
	case req := <-requests:
		blob := mustMarshal(t, req.Messages)
		if !strings.Contains(string(blob), "worker-hidden-proof") || !strings.Contains(string(blob), "Snapshot of records referenced by the user") {
			t.Fatalf("worker missing reference details: %s", blob)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not receive a model request")
	}
	drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if waitErr := s.waitTaskQuiescent(drain, task.ID); waitErr != nil {
		t.Fatal(waitErr)
	}
	items, _, err := task.Store.ActivityList(&iid, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	userCount := 0
	for _, item := range items {
		if item.Kind == "user" {
			userCount++
			if item.Summary != message {
				t.Fatalf("UI history contains expanded details: %s", item.Summary)
			}
		}
	}
	if userCount != 1 {
		t.Fatalf("human turns=%d", userCount)
	}
}

// checkMentionIntentUntouched checks that a rejected mention did not start
// the worker of the intent and did not store a turn.
func checkMentionIntentUntouched(t *testing.T, task *Task, iid int64) {
	t.Helper()
	node, err := task.Store.GetNode(iid)
	if err != nil {
		t.Fatal(err)
	}
	items, _, err := task.Store.ActivityList(&iid, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if node.State != "paused" || len(items) != 0 {
		t.Fatal("invalid reference started worker or persisted a turn")
	}
}

func TestChatMentionBoundedJSON(t *testing.T) {
	long := strings.Repeat("中文", 10000)
	items := make([]any, 102)
	for i := range items {
		items[i] = long
	}
	v, ok := boundChatMentionValue(map[string]any{"report": long, "scope": items}).(map[string]any)
	if !ok {
		t.Fatal("bounded value is not a map")
	}
	report, reportOK := v["report"].(string)
	scope, scopeOK := v["scope"].([]any)
	if !reportOK || !scopeOK || !strings.Contains(report, "truncated") || len(scope) != 101 {
		t.Fatal("missing truncation markers")
	}
	encoded, err := json.Marshal(v)
	if err != nil || !utf8.Valid(encoded) || !json.Valid(encoded) {
		t.Fatalf("invalid bounded JSON: %v", err)
	}
}

func TestChatMentionCatalogAndContext(t *testing.T) {
	s, fid := newRetestServer(t)
	pg := s.m.pg
	var cid int64
	if err := pg.QueryRowContext(t.Context(), `INSERT INTO companies(name,nkey) VALUES('Mention Test Company','mention-test-company') RETURNING id`).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g1CleanupExec(t, pg, `DELETE FROM companies WHERE id=$1`, cid) })
	if _, err := pg.ExecContext(t.Context(), `INSERT INTO company_scope(company_id,kind,domain,raw) VALUES($1,'domain','mention.example','mention.example')`, cid); err != nil {
		t.Fatal(err)
	}
	var refs strings.Builder
	fmt.Fprintf(&refs, "analyze @[Finding#%d client-forged title] @[Company#%d company] ", fid, cid)
	for _, kind := range []string{"root_domain", "subdomain", "ip", "app", "service", "endpoint"} {
		id := addChatMentionAsset(t, pg, kind, cid)
		fmt.Fprintf(&refs, "@[%s#%d entry] ", chatMentionLabel(kind), id)
	}
	if _, err := pg.ExecContext(t.Context(), `UPDATE findings SET report='full report content',summary='latest summary' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	msg, err := composeChatMentionMessage(pg, refs.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"full report content", "latest summary", "original proof", "mention.example", "Mention Test Company", "parameters and extra info"} {
		if !strings.Contains(msg, want) {
			t.Errorf("context missing %s", want)
		}
	}
	if _, composeErr := composeChatMentionMessage(pg, "@[Finding#9223372036854775807]"); composeErr == nil {
		t.Fatal("accepted missing record")
	}
	for _, kind := range []string{"finding", "company", "asset", ""} {
		r := newTestRequest(t, "GET", "/api/chat/mentions?kind="+kind+"&q="+url.QueryEscape("Mention"), http.NoBody)
		w := httptest.NewRecorder()
		s.searchChatMentions(w, r)
		if w.Code != 200 {
			t.Fatalf("search %s: %d %s", kind, w.Code, w.Body)
		}
	}
	for _, query := range []string{"kind=unsupported", "q=" + url.QueryEscape(strings.Repeat("字", 201))} {
		w := httptest.NewRecorder()
		s.searchChatMentions(w, newTestRequest(t, "GET", "/api/chat/mentions?"+query, http.NoBody))
		if w.Code != 400 {
			t.Fatalf("invalid search: %d", w.Code)
		}
	}
	// Wildcards are literal input; no whole-table match for a '%' query.
	items, err := pg.SearchChatMentions(t.Context(), "company", "%")
	if err != nil || len(items) != 0 {
		t.Fatalf("literal wildcard: %+v %v", items, err)
	}
}

// addChatMentionAsset adds an asset of the kind for the company. It checks
// that a mention search finds the asset, and returns its ID.
func addChatMentionAsset(t *testing.T, pg *db.DB, kind string, cid int64) int64 {
	t.Helper()
	var id int64
	if err := pg.QueryRowContext(t.Context(), `INSERT INTO assets(type,company_id,domain,ip,app_name,url,method,extra)
          VALUES($1,$2,$3,'192.0.2.81','Mention Test App',$4,'GET','{"note":"parameters and extra info"}') RETURNING id`,
		kind, cid, kind+".mention.example", "https://"+kind+".mention.example/path").Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g1CleanupExec(t, pg, `DELETE FROM assets WHERE id=$1`, id) })
	items, err := pg.SearchChatMentions(t.Context(), kind, fmt.Sprint(id))
	if err != nil || len(items) == 0 || items[0].ID != id || items[0].Kind != kind {
		t.Fatalf("search %s: %+v %v", kind, items, err)
	}
	if kind == "ip" {
		if _, err := composeChatMentionMessage(pg, fmt.Sprintf("@[App#%d]", id)); err == nil {
			t.Fatal("accepted mismatched type")
		}
		if data, err := loadChatMention(pg, chatMentionRef{"asset", id, "Asset"}); err != nil || data == nil {
			t.Fatalf("generic asset: %v", err)
		}
	}
	return id
}

func TestChatMentionConversationReceivesServerDetails(t *testing.T) {
	s, fid := newRetestServer(t)
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		blob := mustMarshal(t, req.Messages)
		if !strings.Contains(string(blob), "original proof") || !strings.Contains(string(blob), "Snapshot of records referenced by the user") {
			t.Errorf("model did not receive resolved evidence: %s", blob)
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("references read")}}, "end_turn", llm.Usage{}, nil
	}})
	c, err := s.m.pg.CreateConversation("auto", "Mention test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		waitRetestIdle(t, s)
		g1CleanupExec(t, s.m.pg, `DELETE FROM conversations WHERE id=$1`, c.ID)
	})
	message := fmt.Sprintf("please review @[Finding#%d example]", fid)
	body := mustMarshal(t, map[string]any{"message": message})
	w := retestRequest(s.pgSendConversationMessage, http.MethodPost, c.ID, string(body))
	if w.Code != 202 {
		t.Fatalf("send: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)
	items, _, err := s.m.pg.ConvActivityList(c.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundUser, foundResult := false, false
	for _, item := range items {
		if item.Kind == "user" {
			foundUser = true
			if item.Summary != message {
				t.Fatalf("history leaked expanded context: %s", item.Summary)
			}
		}
		if item.Kind == "result" {
			foundResult = true
		}
	}
	if !foundUser || !foundResult {
		t.Fatalf("turn incomplete: user=%v result=%v", foundUser, foundResult)
	}
	w = retestRequest(s.pgSendConversationMessage, http.MethodPost, c.ID, `{"message":"@[Finding#9223372036854775807]"}`)
	if w.Code != 400 {
		t.Fatalf("missing ref send: %d %s", w.Code, w.Body)
	}
	after, _, err := s.m.pg.ConvActivityList(c.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != len(after) {
		t.Fatal("invalid reference persisted a turn")
	}
}

func TestChatMentionStableAndLegacyTokens(t *testing.T) {
	kinds := []string{"finding", "asset", "company", "endpoint", "ip", "app", "root_domain", "subdomain", "service"}
	legacy := []string{"漏洞", "资产", "企业", "接口", "IP", "应用", "域名", "子域名", "服务"}
	for i, kind := range kinds {
		message := fmt.Sprintf("@[%s#%d original name] @[%s#%d old name]", kind, i+1, legacy[i], i+1)
		refs, err := parseChatMentions(message)
		if err != nil || len(refs) != 1 || refs[0].Kind != kind || refs[0].ID != int64(i+1) {
			t.Fatalf("%s: refs=%+v err=%v", kind, refs, err)
		}
	}
	for _, input := range []string{"@[finding#0]", "@[endpoint#999999999999999999999999]"} {
		if _, err := parseChatMentions(input); err == nil {
			t.Fatalf("accepted invalid token %s", input)
		}
	}
	var many strings.Builder
	for i := 1; i <= 11; i++ {
		fmt.Fprintf(&many, "@[asset#%d] ", i)
	}
	if _, err := parseChatMentions(many.String()); err == nil {
		t.Fatal("accepted too many stable references")
	}
	if refs, err := parseChatMentions("@[unknown#1]"); err != nil || len(refs) != 0 {
		t.Fatalf("accepted unknown kind: %+v %v", refs, err)
	}
}
