package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/llmrec"
)

func TestConfigFromGeminiAndBaseURLNormalization(t *testing.T) {
	cases := []struct {
		in   string
		norm string
		ver  string
	}{
		{"", "", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com/v1beta/", "https://generativelanguage.googleapis.com/v1beta", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com/v1", "https://generativelanguage.googleapis.com/v1", "https://generativelanguage.googleapis.com/v1"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent", "https://generativelanguage.googleapis.com/v1beta", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse", "https://generativelanguage.googleapis.com/v1beta", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://proxy.example/gemini/models?pageSize=50", "https://proxy.example/gemini", "https://proxy.example/gemini/v1beta"},
		{"https://proxy.example/v1alpha", "https://proxy.example/v1alpha", "https://proxy.example/v1alpha"},
	}
	for _, tc := range cases {
		if got := NormalizeGeminiBaseURL(tc.in); got != tc.norm {
			t.Errorf("NormalizeGeminiBaseURL(%q) = %q, want %q", tc.in, got, tc.norm)
		}
		if got := GeminiBaseWithVersion(tc.in); got != tc.ver {
			t.Errorf("GeminiBaseWithVersion(%q) = %q, want %q", tc.in, got, tc.ver)
		}
	}

	c := ConfigFrom("gemini", "", "https://gw.example/v1beta/models/gemini-2.5-pro:generateContent", "AIza-test", "")
	if c.Format != FormatGemini {
		t.Fatalf("format=%v, want FormatGemini", c.Format)
	}
	if c.Model != defaultGeminiModel {
		t.Fatalf("model=%q, want %q", c.Model, defaultGeminiModel)
	}
	if c.BaseURL != "https://gw.example/v1beta" {
		t.Fatalf("base_url=%q", c.BaseURL)
	}
	if c.Provider() != "gemini" {
		t.Fatalf("Provider()=%q", c.Provider())
	}
	if !c.Stream {
		t.Fatal("Stream should default true")
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
}

func TestFromEnvGemini(t *testing.T) {
	t.Setenv("LANTERN_LLM_PROVIDER", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("GEMINI_API_KEY", "AIza-env-key")
	t.Setenv("GOOGLE_API_KEY", "")
	t.Setenv("LANTERN_LLM_MODEL", "")
	t.Setenv("LANTERN_LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false")
	}
	if c.Format != FormatGemini || c.Provider() != "gemini" || c.APIKey != "AIza-env-key" {
		t.Fatalf("unexpected config: %+v", c)
	}
	if c.BaseURL != "https://generativelanguage.googleapis.com/v1beta" {
		t.Fatalf("BaseURL=%q", c.BaseURL)
	}
}

func startGeminiStreamMockServer(t *testing.T, requests, paths *[]string) *httptest.Server {
	t.Helper()
	turn := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "AIza-secret" {
			t.Errorf("missing x-goog-api-key header: %q", r.Header.Get("x-goog-api-key"))
		}
		b, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read request body: %v", readErr)
		}
		*requests = append(*requests, string(b))
		*paths = append(*paths, r.URL.RequestURI())
		turn++

		w.Header().Set("content-type", "text/event-stream")
		if turn == 1 {
			// Turn 1 returns a thought delta and a functionCall with thoughtSignature.
			sse := strings.Join([]string{
				`data: {"candidates":[{"content":{"role":"model","parts":[{"text":"checking host","thought":true}]}}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":0,"thoughtsTokenCount":12,"cachedContentTokenCount":40}}`,
				``,
				`data: {"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"bash","args":{"command":"id"}},"thoughtSignature":"sig-turn-1"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":8,"thoughtsTokenCount":12,"cachedContentTokenCount":40}}`,
				``,
			}, "\n")
			if _, writeErr := io.WriteString(w, sse); writeErr != nil {
				t.Errorf("write turn 1 sse: %v", writeErr)
			}
			return
		}
		sse := `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"uid=0(root)"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":150,"candidatesTokenCount":5,"thoughtsTokenCount":0}}` + "\n"
		if _, writeErr := io.WriteString(w, sse); writeErr != nil {
			t.Errorf("write turn 2 sse: %v", writeErr)
		}
	}))
}

func verifyGeminiTurn1WireBody(t *testing.T, raw string) {
	t.Helper()
	var wire1 map[string]any
	if err := json.Unmarshal([]byte(raw), &wire1); err != nil {
		t.Fatal(err)
	}
	gc := mustAsMap(t, wire1["generationConfig"])
	if mustAsFloat64(t, gc["maxOutputTokens"]) != 2048 {
		t.Fatalf("maxOutputTokens=%v", gc["maxOutputTokens"])
	}
	tc := mustAsMap(t, gc["thinkingConfig"])
	if tc["includeThoughts"] != true || mustAsFloat64(t, tc["thinkingBudget"]) != 8192 {
		t.Fatalf("thinkingConfig=%v", tc)
	}
	toolsList := mustAsSlice(t, wire1["tools"])
	decls := mustAsSlice(t, mustAsMap(t, toolsList[0])["functionDeclarations"])
	bashParams := mustAsMap(t, mustAsMap(t, decls[0])["parameters"])
	if _, bad := bashParams["additionalProperties"]; bad {
		t.Fatal("additionalProperties was not stripped")
	}
	if _, bad := bashParams["$schema"]; bad {
		t.Fatal("$schema was not stripped")
	}
	cmdProp := mustAsMap(t, mustAsMap(t, bashParams["properties"])["command"])
	if _, bad := cmdProp["format"]; bad {
		t.Fatal("unsupported string format 'uri' was not stripped")
	}
	if reqFields := mustAsSlice(t, bashParams["required"]); len(reqFields) != 1 || reqFields[0] != "command" {
		t.Fatalf("required=%v, want [command]", reqFields)
	}
	noopDecl := mustAsMap(t, decls[1])
	if _, hasParams := noopDecl["parameters"]; hasParams {
		t.Fatalf("zero-arg tool should omit parameters, got %v", noopDecl["parameters"])
	}
}

func verifyGeminiTurn2Replay(t *testing.T, cfg Config, req1 llm.CompletionRequest, msg1 llm.Message, callID string, requests *[]string) {
	t.Helper()
	// Rebuild a fresh provider to verify signature replay across restart.
	prov2, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider 2: %v", err)
	}
	req2 := llm.CompletionRequest{
		System: req1.System,
		Messages: []llm.Message{
			llm.UserText("who am i?"),
			msg1,
			{Role: llm.RoleUser, Content: []llm.ContentBlock{
				llm.ToolResultText(callID, "uid=0(root)", false),
			}},
		},
	}
	acc2 := llm.NewAccumulator()
	for ev, streamErr := range prov2.Stream(context.Background(), req2) {
		if streamErr != nil {
			t.Fatalf("turn 2 stream: %v", streamErr)
		}
		acc2.Add(ev)
	}
	if acc2.StopReason != "end_turn" || acc2.Message().Text() != "uid=0(root)" {
		t.Fatalf("turn 2 stop=%q text=%q", acc2.StopReason, acc2.Message().Text())
	}

	var wire2 geminiReq
	if err := json.Unmarshal([]byte((*requests)[1]), &wire2); err != nil {
		t.Fatal(err)
	}
	if len(wire2.Contents) != 3 {
		t.Fatalf("contents len=%d, want 3", len(wire2.Contents))
	}
	modelPart := wire2.Contents[1].Parts[0]
	if modelPart.FunctionCall == nil || modelPart.FunctionCall.Name != "bash" || modelPart.ThoughtSignature != "sig-turn-1" {
		t.Fatalf("model turn functionCall mismatch: %+v", modelPart)
	}
	if modelPart.FunctionCall.ID != "" {
		t.Fatalf("synthetic ID should not be sent on wire, got %q", modelPart.FunctionCall.ID)
	}
	userRespPart := wire2.Contents[2].Parts[0]
	if userRespPart.FunctionResponse == nil || userRespPart.FunctionResponse.Name != "bash" || userRespPart.FunctionResponse.Response["output"] != "uid=0(root)" {
		t.Fatalf("functionResponse mismatch: %+v", userRespPart)
	}
}

func TestGeminiStreamThinkingToolCallsAndReplay(t *testing.T) {
	var requests []string
	var paths []string
	srv := startGeminiStreamMockServer(t, &requests, &paths)
	defer srv.Close()

	cfg := ConfigFrom("gemini", "models/gemini-2.5-pro", srv.URL, "AIza-secret", "")
	cfg.ThinkingType = "enabled"
	cfg.ReasoningEffort = "medium"
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	req1 := llm.CompletionRequest{
		System:   []string{"sys part 1", "sys part 2"},
		Messages: []llm.Message{llm.UserText("who am i?")},
		Tools: []llm.ToolSchema{{
			Name:        "bash",
			Description: "run shell",
			InputSchema: map[string]any{
				"$schema":              "https://json-schema.org/draft/2020-12/schema",
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"command": map[string]any{"type": "string", "description": "cmd", "format": "uri"},
				},
				"required": []string{"command", "nonexistent"},
			},
		}, {
			Name:        "noop",
			Description: "no params",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		}},
		MaxTokens: 2048,
	}

	ctx, capt := llmrec.NewCapture(context.Background())
	acc := llm.NewAccumulator()
	for ev, streamErr := range prov.Stream(ctx, req1) {
		if streamErr != nil {
			t.Fatalf("turn 1 stream: %v", streamErr)
		}
		acc.Add(ev)
	}
	if paths[0] != "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse" {
		t.Fatalf("turn 1 path=%q", paths[0])
	}
	if capt.RawRequest() != requests[0] {
		t.Fatalf("llmrec capture mismatch:\ngot:  %s\nwant: %s", capt.RawRequest(), requests[0])
	}
	if acc.StopReason != "tool_use" {
		t.Fatalf("turn 1 stop=%q, want tool_use", acc.StopReason)
	}
	if acc.Usage.InputTokens != 100 || acc.Usage.OutputTokens != 20 || acc.Usage.CacheReadTokens != 40 {
		t.Fatalf("turn 1 usage=%+v, want in=100 out=20 cache=40", acc.Usage)
	}

	msg1 := acc.Message()
	uses := msg1.ToolUses()
	if len(uses) != 1 || uses[0].Name != "bash" || string(uses[0].Input) != `{"command":"id"}` {
		t.Fatalf("unexpected tool uses: %+v", uses)
	}
	if !strings.HasPrefix(uses[0].ID, syntheticGeminiCallPrefix) {
		t.Fatalf("expected synthetic id, got %q", uses[0].ID)
	}

	verifyGeminiTurn1WireBody(t, requests[0])
	verifyGeminiTurn2Replay(t, cfg, req1, msg1, uses[0].ID, &requests)
}

func startGeminiCompleteMockServer(t *testing.T, seen *[]geminiReq) *httptest.Server {
	t.Helper()
	turn := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body geminiReq
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		*seen = append(*seen, body)
		turn++
		w.Header().Set("content-type", "application/json")
		if turn == 1 {
			if _, err := io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"fc_99","name":"lookup","args":{"k":"v"}},"thoughtSignature":"enc-sig-99"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":10}}`); err != nil {
				t.Errorf("write turn 1 response: %v", err)
			}
			return
		}
		if _, err := io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"text":"done"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":80,"candidatesTokenCount":15}}`); err != nil {
			t.Errorf("write turn 2 response: %v", err)
		}
	}))
}

func TestGeminiCompleteAndThoughtSignatureCacheWithoutThoughtText(t *testing.T) {
	var seen []geminiReq
	srv := startGeminiCompleteMockServer(t, &seen)
	defer srv.Close()

	cfg := ConfigFrom("gemini", "gemini-3-pro", srv.URL, "AIza-test", "")
	cfg.ReasoningEffort = "high"
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}

	msg1, stop1, usage1, err := prov.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("run")},
	})
	if err != nil {
		t.Fatalf("Complete 1: %v", err)
	}
	if stop1 != "tool_use" || usage1.InputTokens != 50 || usage1.OutputTokens != 10 {
		t.Fatalf("stop=%q usage=%+v", stop1, usage1)
	}
	if seen[0].GenerationConfig == nil || seen[0].GenerationConfig.ThinkingConfig == nil || seen[0].GenerationConfig.ThinkingConfig.ThinkingLevel != "high" {
		t.Fatalf("expected thinkingLevel=high for gemini-3, got %+v", seen[0].GenerationConfig)
	}

	msg2, stop2, _, err := prov.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{
			llm.UserText("run"),
			msg1,
			{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("fc_99", "err text", true)}},
		},
		Thinking: "disabled",
	})
	if err != nil {
		t.Fatalf("Complete 2: %v", err)
	}
	if stop2 != "max_tokens" || msg2.Text() != "done" {
		t.Fatalf("stop=%q text=%q", stop2, msg2.Text())
	}
	if seen[1].GenerationConfig != nil && seen[1].GenerationConfig.ThinkingConfig != nil {
		t.Fatalf("Thinking=disabled override must suppress thinkingConfig, got %+v", seen[1].GenerationConfig.ThinkingConfig)
	}
	fcPart := seen[1].Contents[1].Parts[0]
	if fcPart.ThoughtSignature != "enc-sig-99" || fcPart.FunctionCall.ID != "fc_99" {
		t.Fatalf("expected cached thoughtSignature and wire ID replayed, got %+v", fcPart)
	}
	frPart := seen[1].Contents[2].Parts[0]
	if frPart.FunctionResponse.ID != "fc_99" || frPart.FunctionResponse.Response["error"] != "err text" {
		t.Fatalf("expected error functionResponse with matching ID, got %+v", frPart)
	}
}

func TestGeminiTestConnectionAndQuota429(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1beta/models/gemini-2.5-flash:generateContent" {
			w.Header().Set("content-type", "application/json")
			if _, err := io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"text":"OK"}]},"finishReason":"STOP"}]}`); err != nil {
				t.Errorf("write ok response: %v", err)
			}
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		if _, err := io.WriteString(w, `{"error":{"code":429,"message":"You exceeded your current quota, please check your plan and billing details.","status":"RESOURCE_EXHAUSTED"}}`); err != nil {
			t.Errorf("write 429 response: %v", err)
		}
	}))
	defer srv.Close()

	cfg := ConfigFrom("gemini", "gemini-2.5-flash", srv.URL, "AIza-test", "")
	cfg.Stream = false
	lat, reply, err := TestConnection(context.Background(), cfg)
	if err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	if lat < 0 || strings.TrimSpace(reply) != "OK" {
		t.Fatalf("lat=%v reply=%q", lat, reply)
	}

	// Transport converts quota 429 to 402 and stops without retries.
	quotaCfg := ConfigFrom("gemini", "gemini-2.5-pro", srv.URL, "AIza-test", "")
	quotaCfg.Retry.ConnectInterval = time.Millisecond
	prov, err := quotaCfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}})
	if err == nil || !strings.Contains(err.Error(), "status 402") {
		t.Fatalf("expected 402 normalized quota error, got %v", err)
	}
}

func TestSanitizeGeminiSchemaEdgeCases(t *testing.T) {
	raw := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"nullable_arr": map[string]any{
				"type": []any{"string", "null"},
			},
			"nullable_anyof": map[string]any{
				"description": "opt int",
				"anyOf": []any{
					map[string]any{"type": "integer", "format": "int64"},
					map[string]any{"type": "null"},
				},
			},
			"bare_array": map[string]any{
				"type": "array",
			},
			"const_field": map[string]any{
				"const": "fixed",
			},
		},
	}
	got := sanitizeGeminiTopSchema(raw)
	props := mustAsMap(t, got["properties"])

	na := mustAsMap(t, props["nullable_arr"])
	if na["type"] != "string" || na["nullable"] != true {
		t.Fatalf("nullable_arr=%v", na)
	}
	ao := mustAsMap(t, props["nullable_anyof"])
	if ao["type"] != "integer" || ao["format"] != "int64" || ao["nullable"] != true || ao["description"] != "opt int" {
		t.Fatalf("nullable_anyof=%v", ao)
	}
	ba := mustAsMap(t, props["bare_array"])
	if items, ok := ba["items"].(map[string]any); !ok || items["type"] != "string" {
		t.Fatalf("bare_array=%v", ba)
	}
	cf := mustAsMap(t, props["const_field"])
	enumVals, ok := cf["enum"].([]string)
	if cf["type"] != "string" || !ok || len(enumVals) != 1 || enumVals[0] != "fixed" {
		t.Fatalf("const_field=%v", cf)
	}
}
