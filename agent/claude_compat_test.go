package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/norma/llm"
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
