package llmrec

import (
	"math"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestCostUSD(t *testing.T) {
	// InputTokens is the total: 1,000,000 uncached, 2,000,000 read from the
	// cache and 400,000 written to it.
	u := llm.Usage{InputTokens: 3_400_000, OutputTokens: 100_000, CacheReadTokens: 2_000_000, CacheWriteTokens: 400_000}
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
	// A call from the first baseline: 20,060 input tokens. The API read 18,978
	// of them from the cache and wrote 1,080 to it. The old formula gave
	// 0.0446 USD for the input.
	call := llm.Usage{InputTokens: 20_060, CacheReadTokens: 18_978, CacheWriteTokens: 1_080}
	want := (2*2 + 18_978*0.10 + 1_080*2*1.25) / 1e6
	if got, _ := CostUSD("claude-sonnet-5-5", call); math.Abs(got-want) > 1e-12 {
		t.Errorf("a cached call: %v, want %v", got, want)
	}
	// Counts that do not add up give no negative uncached part.
	odd := llm.Usage{InputTokens: 10, CacheReadTokens: 100}
	if got, _ := CostUSD("claude-sonnet-5-5", odd); math.Abs(got-100*0.10/1e6) > 1e-12 {
		t.Errorf("odd counts: %v", got)
	}
	if got, known := CostUSD("gpt-5", u); known || got != 0 {
		t.Errorf("an unknown model: %v %v", got, known)
	}
}
