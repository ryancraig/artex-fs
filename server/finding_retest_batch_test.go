package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/traffic"
)

// blockingRetestModel counts the retests that call the model at the same time.
// Each call waits until the test closes release.
type blockingRetestModel struct {
	release chan struct{}
	running atomic.Int32
	peak    atomic.Int32
	calls   atomic.Int32
}

func (m *blockingRetestModel) provider() retestProvider {
	return retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		m.calls.Add(1)
		now := m.running.Add(1)
		defer m.running.Add(-1)
		for {
			old := m.peak.Load()
			if now <= old || m.peak.CompareAndSwap(old, now) {
				break
			}
		}
		select {
		case <-m.release:
		case <-ctx.Done():
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "no verdict"}}}, "end_turn", llm.Usage{}, nil
	}}
}

// batchFixture is a server with one scoped task and its findings.
type batchFixture struct {
	*scopeFixture
	task     *Task
	findings []int64
}

func newBatchFixture(t *testing.T, statuses ...string) *batchFixture {
	t.Helper()
	f := &batchFixture{scopeFixture: newScopeFixture(t, t.TempDir())}
	f.task = f.create(`{"allowed_hosts":["shop.example.test"]}`)
	taskID := parseInt64Default(f.task.ID, 0)
	for i, status := range statuses {
		id, err := f.m.pg.AddFinding(taskID, 0, "sqli", fmt.Sprintf("finding %d", i), "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if status != db.FindingPending {
			if _, err := f.m.pg.SetFindingStatus(id, status); err != nil {
				t.Fatal(err)
			}
		}
		f.findings = append(f.findings, id)
	}
	t.Cleanup(func() {
		for _, id := range f.findings {
			g1CleanupExec(t, f.m.pg, `DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
			g1CleanupDeleteFinding(t, f.m.pg, id)
		}
	})
	return f
}

func (f *batchFixture) post(body string) (code int, res batchRetestResult, raw string) {
	f.t.Helper()
	code, out := f.call(http.MethodPost, "/api/tasks/"+f.task.ID+"/retests", body)
	encoded, err := json.Marshal(out)
	if err != nil {
		f.t.Fatal(err)
	}
	if code == http.StatusAccepted {
		if err := json.Unmarshal(encoded, &res); err != nil {
			f.t.Fatal(err)
		}
	}
	return code, res, string(encoded)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestBatchRetestRunsOpenFindingsTwoAtATime checks that a batch retests only
// the open findings, at most two at the same time. It also checks that a second
// batch skips findings with an active retest.
func TestBatchRetestRunsOpenFindingsTwoAtATime(t *testing.T) {
	f := newBatchFixture(t, db.FindingPending, db.FindingConfirmed, db.FindingFixed, db.FindingInProgress)
	model := &blockingRetestModel{release: make(chan struct{})}
	setRetestProvider(f.s, model.provider())
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(model.release) }) })

	code, res, raw := f.post(`{"tested_version":"v2.4.1","notes":"after the patch"}`)
	if code != http.StatusAccepted || len(res.Queued) != 3 || len(res.Skipped) != 0 || !strings.HasPrefix(res.BatchID, "batch-") {
		t.Fatalf("status=%d body=%s", code, raw)
	}
	for _, row := range res.Queued {
		if row.FindingID == f.findings[2] || row.TestedVersion != "v2.4.1" {
			t.Fatalf("bad queued row %+v", row)
		}
	}
	waitFor(t, "two running retests", func() bool { return model.running.Load() == 2 })
	time.Sleep(200 * time.Millisecond)
	if model.peak.Load() != 2 {
		t.Fatalf("peak concurrency %d, want 2", model.peak.Load())
	}
	code, again, raw := f.post(`{}`)
	if code != http.StatusAccepted || len(again.Queued) != 0 || len(again.Skipped) != 3 {
		t.Fatalf("second batch: status=%d body=%s", code, raw)
	}
	once.Do(func() { close(model.release) })
	waitFor(t, "each retest to end", func() bool {
		rows, err := f.s.taskRetestRows(context.Background(), f.task.ID)
		if err != nil || len(rows) != 3 {
			return false
		}
		for _, row := range rows {
			if row.Status == "pending" || row.Status == "running" {
				return false
			}
		}
		return true
	})
	if model.calls.Load() < 3 {
		t.Fatalf("the model ran %d times for 3 retests", model.calls.Load())
	}
}

// TestBatchRetestRefusals checks the input rules of a batch.
func TestBatchRetestRefusals(t *testing.T) {
	f := newBatchFixture(t, db.FindingPending, db.FindingFixed)
	model := &blockingRetestModel{release: make(chan struct{})}
	close(model.release)
	setRetestProvider(f.s, model.provider())

	code, res, raw := f.post(fmt.Sprintf(`{"finding_ids":[%d,999999999]}`, f.findings[1]))
	if code != http.StatusAccepted || len(res.Queued) != 0 || len(res.Skipped) != 2 {
		t.Fatalf("closed and unknown findings: status=%d body=%s", code, raw)
	}
	ids := make([]string, maxBatchRetests+1)
	for i := range ids {
		ids[i] = fmt.Sprint(i + 1)
	}
	if code, _, raw = f.post(`{"finding_ids":[` + strings.Join(ids, ",") + `]}`); code != http.StatusBadRequest {
		t.Fatalf("too many findings: status=%d body=%s", code, raw)
	}
	if code, _, raw = f.post(`{"finding":1}`); code != http.StatusBadRequest {
		t.Fatalf("unknown field: status=%d body=%s", code, raw)
	}
	f.task.scope.Store(nil)
	if code, _, raw = f.post(`{}`); code != http.StatusConflict {
		t.Fatalf("no scope: status=%d body=%s", code, raw)
	}
}

// TestBatchRetestStopsAtTheBudget checks that a task that reached its run
// budget gets no batch.
func TestBatchRetestStopsAtTheBudget(t *testing.T) {
	f := newBatchFixture(t, db.FindingPending)
	model := &blockingRetestModel{release: make(chan struct{})}
	close(model.release)
	setRetestProvider(f.s, model.provider())
	if err := f.m.ApplyTaskPauseOriginReason(context.Background(), f.task.ID, pauseReasonBudget, false); err != nil {
		t.Fatal(err)
	}
	if code, _, raw := f.post(`{}`); code != http.StatusConflict || !strings.Contains(raw, "budget") {
		t.Fatalf("status=%d body=%s", code, raw)
	}
}

// TestProofProblem checks the rules for one proof exchange.
func TestProofProblem(t *testing.T) {
	hosts := map[string]bool{"shop.example.test": true}
	since := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC).Unix()
	good := traffic.ExchangeMeta{ID: "1", TS: since + 5, Host: "SHOP.example.test"}
	cases := []struct {
		name string
		meta traffic.ExchangeMeta
		ok   bool
		want string
	}{
		{"recorded by this retest", good, true, ""},
		{"not in the store", good, false, "not in the traffic store"},
		{"older than the retest", traffic.ExchangeMeta{ID: "1", TS: since - 1, Host: "shop.example.test"}, true, "before this retest started"},
		{"other host", traffic.ExchangeMeta{ID: "1", TS: since, Host: "evil.example.test"}, true, "not a host of this finding"},
	}
	for _, c := range cases {
		got := proofProblem("1", c.meta, c.ok, since, hosts)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	if got := proofProblem("1", good, true, since, map[string]bool{}); got != "" {
		t.Errorf("a finding with no known host: %q", got)
	}
}

// TestParseRecordedRequest checks that a replay keeps the method, the headers
// and the body, and refuses a body that the store keeps as a blob.
func TestParseRecordedRequest(t *testing.T) {
	meta := traffic.ExchangeMeta{ID: "1", Method: http.MethodPost, URL: "https://shop.example.test/search?q=1"}
	raw := "POST /search?q=1 HTTP/1.1\nHost: shop.example.test\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 5\nCookie: s=1\n\nq=%27"
	in, err := parseRecordedRequest(meta, raw)
	if err != nil {
		t.Fatal(err)
	}
	if *in.Method != http.MethodPost || in.URL != meta.URL || in.Body != "q=%27" || in.Headers["Cookie"] != "s=1" || in.Headers["Host"] != "" || in.Headers["Content-Length"] != "" {
		t.Fatalf("replay %+v", in)
	}
	if in.UseRecordingProxy == nil || !*in.UseRecordingProxy {
		t.Fatal("a replay must go through the recording proxy")
	}
	blob := "POST /upload HTTP/1.1\nHost: shop.example.test\n\nAAAA\n…[truncated] @blob sha256:abc (len=9999999)"
	if _, err := parseRecordedRequest(meta, blob); err == nil {
		t.Fatal("a blob body was accepted")
	}
}
