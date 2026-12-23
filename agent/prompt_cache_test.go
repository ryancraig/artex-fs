package agent

import (
	"strings"
	"testing"
)

// TestBuiltInPromptsHaveNoTime keeps the time out of the built-in system
// prompts. A changed value in the system prompt stops the cache match of the
// prompt prefix. The next call then pays the full input price for the prompt.
func TestBuiltInPromptsHaveNoTime(t *testing.T) {
	prompts := map[string]string{
		"goals": goalsDefaultTmpl, "planner": plannerDefaultTmpl, "worker": workerDefaultTmpl,
		"mainagent": mainAgentDefaultTmpl, "auto": autoDefaultTmpl, "assetmapper": assetMapperDefaultTmpl,
		"pentest": pentestDefaultTmpl, "assistant": DefaultAssistantPrompt,
	}
	for name, text := range prompts {
		if strings.Contains(text, ".Now") {
			t.Errorf("the built-in %s prompt uses the time", name)
		}
	}
}
