package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestMgmtAPI exercises the PostgreSQL-backed management API through the real mux.
func TestMgmtAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping management API test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping management API test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td, BuildInfo{})
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, map[string]any) {
		return mgmtRequest(t, h, tok, method, path, body)
	}

	// agents list — must include at least the seeded builtins
	code, out := do("GET", "/api/agents", nil)
	if code != 200 {
		t.Fatalf("GET agents: %d", code)
	}
	if ags, ok := out["agents"].([]any); !ok || len(ags) < 5 {
		t.Fatalf("want >=5 agents (seeded builtins), got %d", len(ags))
	}

	// invalid template var → 400 (catalog whitelist)
	code, out = do("PUT", "/api/agents/planner/prompt", map[string]string{"template": "hi {{.Nope}}"})
	if code != 400 {
		t.Fatalf("bad var should be 400, got %d (%v)", code, out)
	}

	// valid template using seeded catalog vars → 200
	code, _ = do("PUT", "/api/agents/planner/prompt", map[string]string{"template": "You are the Planner, goal: {{.Goal}}, summary {{.AssetSummary}}"})
	if code != 200 {
		t.Fatalf("valid prompt save: %d", code)
	}

	// preview renders with catalog examples
	code, out = do("POST", "/api/agents/planner/prompt/preview", map[string]any{})
	if code != 200 {
		t.Fatalf("preview: %d", code)
	}
	if rendered, ok := out["rendered"].(string); !ok || rendered == "" || rendered == "You are the Planner, goal: {{.Goal}}, summary {{.AssetSummary}}" {
		t.Fatalf("preview did not substitute: %q", out["rendered"])
	}

	checkMgmtMCPVisibility(t, m, do)
}

// mgmtRequest sends a request with the admin token through h. It returns the
// status code and the decoded JSON body.
func mgmtRequest(t *testing.T, h http.Handler, tok, method, path string, body any) (code int, out map[string]any) {
	t.Helper()
	var r *http.Request
	if body != nil {
		b := mustMarshal(t, body)
		r = newTestRequest(t, method, path, bytes.NewReader(b))
	} else {
		r = newTestRequest(t, method, path, http.NoBody)
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	// An error answer can be plain text. The checks below use the status
	// code, so a body that is not JSON only goes to the log.
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Logf("%s %s: body is not JSON: %v", method, path, err)
	}
	return rec.Code, out
}

// checkMgmtMCPVisibility creates an MCP server, makes it visible to the
// planner, and checks the visibility from the side of the resource.
func checkMgmtMCPVisibility(t *testing.T, m *Manager, do func(method, path string, body any) (int, map[string]any)) {
	t.Helper()
	// mcp create → visible to planner → resource-side sees planner → delete clears it
	// Remove any leftover from prior run to keep the test idempotent.
	g1MustExec(t, m.pg, `DELETE FROM mcp_servers WHERE name = 't-itest'`)
	code, out := do("POST", "/api/mcp", map[string]any{"name": "t-itest", "transport": "stdio", "command": "x", "enabled": true})
	if code != 200 {
		t.Fatalf("create mcp: %d", code)
	}
	rawID, ok := out["id"].(float64)
	if !ok {
		t.Fatalf("create mcp: no numeric id in %v", out)
	}
	mid := int64(rawID)

	ag, err := m.pg.GetAgentByKey("planner")
	if err != nil {
		t.Fatal(err)
	}
	code, _ = do("PUT", "/api/agents/planner/visibility", map[string]any{"mcp": []int64{mid}, "skill": []int64{}})
	if code != 200 {
		t.Fatalf("set visibility: %d", code)
	}
	code, out = do("GET", "/api/visibility/mcp/"+itoaTest(mid), nil)
	if code != 200 {
		t.Fatalf("resource visibility: %d", code)
	}
	agents, ok := out["agents"].([]any)
	if !ok || len(agents) != 1 {
		t.Fatalf("resource-side should list planner, got %v", out["agents"])
	}
	if name, isString := agents[0].(string); !isString || name != itoaTest(ag.ID) {
		t.Fatalf("resource-side should list planner, got %v", out["agents"])
	}

	// cleanup
	do("DELETE", "/api/mcp/"+itoaTest(mid), nil)
	g1CleanupExec(t, m.pg, `DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
	g1CleanupExec(t, m.pg, `UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)
}

func itoaTest(n int64) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
