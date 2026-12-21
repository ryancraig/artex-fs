package llmrec

import (
	"math"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestCostUSD(t *testing.T) {
	u := llm.Usage{InputTokens: 1_000_000, OutputTokens: 100_000, CacheReadTokens: 2_000_000, CacheWriteTokens: 400_000}
	cases := map[string]float64{
		// 2 + 1 + 0.2 + 0.4*2*1.25
		"claude-sonnet-5-5": 4.2,
		// 2 + 1 + 0.4 + 1
		"claude-sonnet-5": 4.4,
		// 4 + 2 + 0.4 + 2
		"claude-opus-5-5": 8.4,
		// 5 + 2.5 + 1 + 2.5
		"claude-opus-4-8": 11,
	}
	for model, want := range cases {
		got, known := CostUSD(model, u)
		if !known || math.Abs(got-want) > 1e-9 {
			t.Errorf("%s: %v %v, want %v", model, got, known, want)
		}
	}
	if got, known := CostUSD("gpt-5", u); known || got != 0 {
		t.Errorf("an unknown model: %v %v", got, known)
	}
}
