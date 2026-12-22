package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/refusal"
)

func TestClaudeRules(t *testing.T) {
	cases := []struct {
		model, effort, in, want string
		dropTemp                bool
	}{
		{"claude-sonnet-5-5", "medium", "disabled", "between_tools", true},
		{"claude-sonnet-5-5", "", "disabled", "between_tools", true},
		{"claude-sonnet-5-5", "xhigh", "disabled", "", true},
		{"claude-sonnet-5-5", "medium", "enabled", "adaptive", true},
		{"claude-sonnet-5-5", "medium", "adaptive", "adaptive", true},
		{"claude-opus-5-5", "low", "disabled", "", true},
		{"claude-fable-5-2", "high", "disabled", "", true},
		{"claude-opus-5", "high", "disabled", "disabled", true},
		{"claude-opus-5", "max", "disabled", "", true},
		{"claude-haiku-5-5", "medium", "disabled", "disabled", true},
		{"claude-opus-4-8", "high", "enabled", "adaptive", true},
		{"claude-opus-4-6", "high", "disabled", "disabled", false},
		{"claude-sonnet-4-6", "", "enabled", "enabled", false},
		{"gpt-5", "", "disabled", "disabled", false},
		// Only Sonnet 5.5 below effort xhigh accepts between_tools.
		{"claude-sonnet-5-5", "medium", "between_tools", "between_tools", true},
		{"claude-sonnet-5-5", "max", "between_tools", "", true},
		{"claude-opus-5-5", "medium", "between_tools", "", true},
		{"claude-opus-5", "high", "between_tools", "disabled", true},
		{"claude-opus-4-6", "high", "between_tools", "disabled", false},
	}
	for _, c := range cases {
		r := claudeRulesFor(c.model, c.effort)
		if got := r.thinking(c.in); got != c.want || r.dropTemperature != c.dropTemp {
			t.Errorf("%s/%s %q: thinking %q temperature dropped %v, want %q %v", c.model, c.effort, c.in, got, r.dropTemperature, c.want, c.dropTemp)
		}
	}
}

// TestSonnet55RequestBody reads the JSON body that the provider sends for a
// judge request: no temperature, and between_tools in place of disabled.
func TestSonnet55RequestBody(t *testing.T) {
	bodies := make(chan map[string]any, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Error(err)
		}
		bodies <- body
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"id":"m","type":"message","role":"assistant","model":"claude-sonnet-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":1}}`); err != nil {
			t.Error(err)
		}
	}))
	defer api.Close()
	cfg := ConfigFrom("anthropic", "claude-sonnet-5-5", api.URL, "test-key", "")
	cfg.Stream = false
	cfg.ReasoningEffort = "medium"
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	temp := 0.0
	if _, _, _, err := prov.Complete(t.Context(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")}, MaxTokens: 16, Temperature: &temp, Thinking: "disabled",
	}); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	if _, ok := body["temperature"]; ok {
		t.Errorf("the body has a temperature: %v", body)
	}
	thinking, ok := body["thinking"].(map[string]any)
	if !ok || thinking["type"] != "between_tools" || len(thinking) != 1 {
		t.Errorf("thinking=%v", body["thinking"])
	}
	if oc, ok := body["output_config"].(map[string]any); !ok || oc["effort"] != "medium" {
		t.Errorf("output_config=%v", body["output_config"])
	}
}

// refusingAPI answers each request with a refusal of the cyber category.
func refusingAPI(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		var body struct {
			Stream bool `json:"stream"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Error(err)
		}
		w.Header().Set("request-id", "req_test")
		details := `"stop_details":{"type":"refusal","category":"cyber","explanation":"declined"}`
		out := `{"id":"m","type":"message","role":"assistant","model":"claude-sonnet-5-5","content":[],"stop_reason":"refusal",` +
			details + `,"usage":{"input_tokens":3,"output_tokens":0}}`
		if body.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			out = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-5-5\",\"content\":[],\"usage\":{\"input_tokens\":3,\"output_tokens\":0}}}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"," + details + "},\"usage\":{\"output_tokens\":0}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		if _, err := io.WriteString(w, out); err != nil {
			t.Error(err)
		}
	}))
}

func TestARefusalBecomesAnError(t *testing.T) {
	api := refusingAPI(t)
	defer api.Close()
	for _, stream := range []bool{true, false} {
		cfg := ConfigFrom("anthropic", "claude-sonnet-5-5", api.URL, "test-key", "")
		cfg.Stream = stream
		prov, err := cfg.NewProvider()
		if err != nil {
			t.Fatal(err)
		}
		req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}, MaxTokens: 16}
		var got error
		if stream {
			for _, err := range prov.Stream(t.Context(), req) {
				if err != nil {
					got = err
				}
			}
		} else {
			_, stop, _, err := prov.Complete(t.Context(), req)
			if stop != refusal.StopReason {
				t.Errorf("stop reason %q", stop)
			}
			got = err
		}
		ref := refusal.From(got)
		if ref == nil || ref.Category != "cyber" || ref.RequestID != "req_test" || ref.Model != "claude-sonnet-5-5" {
			t.Errorf("stream=%v: %v", stream, got)
		}
	}
}

func TestWithAutoCache(t *testing.T) {
	cases := map[string]string{
		`{"model":"m","messages":[]}`: `{"cache_control":{"type":"ephemeral"},"model":"m","messages":[]}`,
		` {"model":"m"}`:              `{"cache_control":{"type":"ephemeral"},"model":"m"}`,
		`{"cache_control":{"type":"ephemeral","ttl":"1h"},"model":"m"}`: `{"cache_control":{"type":"ephemeral","ttl":"1h"},"model":"m"}`,
		`{}`:       `{}`,
		`not json`: `not json`,
		`[1,2]`:    `[1,2]`,
	}
	for in, want := range cases {
		if got := string(withAutoCache([]byte(in))); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
	if isClaudeModel("gpt-5") || !isClaudeModel("claude-sonnet-5-5") {
		t.Error("isClaudeModel")
	}
}

// TestClaudeRequestsCacheTheHistory reads the body that a provider sends.
// For a Claude model, the top-level field caches the history. The system
// prompt keeps its own breakpoint, and the rest of the body does not change.
func TestClaudeRequestsCacheTheHistory(t *testing.T) {
	bodies := make(chan map[string]any, 2)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if r.ContentLength != int64(len(raw)) {
			t.Errorf("content length %d for %d bytes", r.ContentLength, len(raw))
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Error(err)
		}
		bodies <- body
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"id":"m","type":"message","role":"assistant","model":"claude-sonnet-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":1}}`); err != nil {
			t.Error(err)
		}
	}))
	defer api.Close()
	for _, model := range []string{"claude-sonnet-5-5", "other-model"} {
		cfg := ConfigFrom("anthropic", model, api.URL, "test-key", "")
		cfg.Stream = false
		prov, err := cfg.NewProvider()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := prov.Complete(t.Context(), llm.CompletionRequest{
			System: []string{"static", "dynamic"}, DynamicBoundary: 1,
			Messages: []llm.Message{llm.UserText("hi")}, MaxTokens: 16,
		}); err != nil {
			t.Fatal(err)
		}
		checkCacheBody(t, model, <-bodies)
	}
}

func checkCacheBody(t *testing.T, model string, body map[string]any) {
	t.Helper()
	cc, cached := body["cache_control"].(map[string]any)
	if model == "other-model" {
		if cached {
			t.Errorf("a model that is not Claude got the field: %v", body)
		}
		return
	}
	if !cached || cc["type"] != "ephemeral" {
		t.Errorf("no top-level cache_control: %v", body)
	}
	system, ok := body["system"].([]any)
	if !ok || len(system) != 2 {
		t.Fatalf("system=%v", body["system"])
	}
	if first, ok := system[0].(map[string]any); !ok || first["cache_control"] == nil {
		t.Errorf("the system prompt lost its breakpoint: %v", system[0])
	}
	if body["model"] != model || body["max_tokens"] != float64(16) {
		t.Errorf("the body changed: %v", body)
	}
}
