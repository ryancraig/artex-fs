package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
)

type activityCollector struct {
	items []db.Activity
}

func (c *activityCollector) Emit(a db.Activity) {
	c.items = append(c.items, a)
}

type skillUnlockCollector struct {
	names []string
}

func (c *skillUnlockCollector) UnlockSkill(name string) {
	c.names = append(c.names, name)
}

type findingNoticeCounter struct {
	count int
}

func (c *findingNoticeCounter) NotifyFinding(int64, string) {
	c.count++
}

type okToolRunner struct{}

func (okToolRunner) Run(context.Context, json.RawMessage) (actool.Result, error) {
	return actool.Text("ok"), nil
}

type intelTestRecorder struct {
	calls        int
	expectTaskID int64
	expectNodeID int64
	expectWorker string
	returnID     int64
	dbStore      *db.DB
	badReason    string
}

func (r *intelTestRecorder) Record(ctx context.Context, taskID, nodeID int64, worker string, in db.IntelligenceInput) (int64, error) {
	r.calls++
	if r.dbStore != nil {
		item, err := r.dbStore.RecordIntelligence(ctx, taskID, nodeID, worker, in)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}
	if r.expectTaskID > 0 && (taskID != r.expectTaskID || nodeID != r.expectNodeID || worker != r.expectWorker) {
		r.badReason = "bad attribution"
	}
	return r.returnID, nil
}

type testRuntimeHooks struct {
	BaseRuntimeHooks
	prompts         map[string]string
	defaultPrompt   string
	trafficBinding  *bool
	intelEnabled    *bool
	intelRecorder   *intelTestRecorder
	decorateDesc    string
	dropAllResolved bool
}

func (h *testRuntimeHooks) PromptOverride(key string) (string, bool) {
	if h == nil {
		return "", false
	}
	if v, ok := h.prompts[key]; ok {
		return v, true
	}
	if h.defaultPrompt != "" {
		return h.defaultPrompt, true
	}
	return "", false
}

func (h *testRuntimeHooks) FindingTrafficBindingEnabled() bool {
	if h == nil || h.trafficBinding == nil {
		return false
	}
	return *h.trafficBinding
}

func (h *testRuntimeHooks) IntelligenceEnabled() bool {
	if h == nil || h.intelEnabled == nil {
		return false
	}
	return *h.intelEnabled
}

func (h *testRuntimeHooks) IntelligenceRecord(ctx context.Context, taskID, nodeID int64, worker string, in db.IntelligenceInput) (int64, error) {
	if h == nil || h.intelRecorder == nil {
		return 0, nil
	}
	return h.intelRecorder.Record(ctx, taskID, nodeID, worker, in)
}

func (h *testRuntimeHooks) ResolveTools(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool {
	if h == nil {
		return base
	}
	if h.dropAllResolved {
		return nil
	}
	if h.decorateDesc == "" {
		return base
	}
	out := make([]actool.CoreTool, len(base))
	for i, tool := range base {
		out[i] = DecorateTool(tool, h.decorateDesc, tool.InputSchema())
	}
	return out
}

func mustCloseDB(t *testing.T, d *db.DB) {
	t.Helper()
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close db: %v", err)
		}
	})
}

func cleanupDeleteTask(t *testing.T, d *db.DB, id int64) {
	t.Helper()
	t.Cleanup(func() {
		if err := d.DeleteTask(id); err != nil {
			t.Logf("cleanup delete task %d: %v", id, err)
		}
	})
}

func cleanupDeleteCompany(t *testing.T, cs *db.CompanyStore, id int64) {
	t.Helper()
	t.Cleanup(func() {
		if err := cs.DeleteCompany(id); err != nil {
			t.Logf("cleanup delete company %d: %v", id, err)
		}
	})
}

func cleanupDeleteAssets(t *testing.T, as *db.AssetStore, ids ...int64) {
	t.Helper()
	t.Cleanup(func() {
		if _, err := as.DeleteByIDs(ids); err != nil {
			t.Logf("cleanup delete assets %v: %v", ids, err)
		}
	})
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func mustAsMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any, got %T (%v)", v, v)
	}
	return m
}

func mustAsSlice(t *testing.T, v any) []any {
	t.Helper()
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T (%v)", v, v)
	}
	return s
}

func mustAsString(t *testing.T, v any) string {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("expected string, got %T (%v)", v, v)
	}
	return s
}

func mustAsInt(t *testing.T, v any) int {
	t.Helper()
	n, ok := v.(int)
	if !ok {
		t.Fatalf("expected int, got %T (%v)", v, v)
	}
	return n
}

func closeRespBody(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp == nil || resp.Body == nil {
		return
	}
	if err := resp.Body.Close(); err != nil {
		t.Errorf("close response body: %v", err)
	}
}
