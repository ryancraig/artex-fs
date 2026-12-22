package llmrec

import (
	"strings"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/assert"
)

// modelPrice is the list price of a model in USD for each million tokens.
type modelPrice struct {
	prefix    string
	input     float64
	output    float64
	cacheRead float64
}

// cacheWriteFactor is the price of a cache write with the 5-minute lifetime,
// as a multiple of the input price.
const cacheWriteFactor = 1.25

// modelPrices are the Anthropic list prices of 2026-11-03. A longer prefix
// comes before a shorter prefix that it starts with. The price of Claude Haiku
// 5.5 is for prompts of 100,000 tokens or fewer.
func modelPrices() []modelPrice {
	return []modelPrice{
		{"claude-fable-5-2", 8, 40, 0.20}, {"claude-mythos-5-2", 8, 40, 0.20},
		{"claude-fable-5", 10, 50, 1.00}, {"claude-mythos-5", 10, 50, 1.00},
		{"claude-opus-5-5", 4, 20, 0.20}, {"claude-opus-5", 5, 25, 0.50},
		{"claude-opus-4", 5, 25, 0.50},
		{"claude-sonnet-5-5", 2, 10, 0.10}, {"claude-sonnet-5", 2, 10, 0.20},
		{"claude-sonnet-4", 3, 15, 0.30},
		{"claude-haiku-5-5", 0.10, 0.50, 0.01}, {"claude-haiku-4-5", 1, 5, 0.10},
	}
}

// CostUSD returns the list price of one call. The second result is false for
// a model with no known price; the cost is then 0.
//
// The model library gives InputTokens as the total input. The cache reads and
// the cache writes are parts of that total, so only the rest has the full input
// price. Before 2026-12-22 this function also gave the cache parts the full
// input price, and a cached call cost up to 6 times its list price.
func CostUSD(model string, u llm.Usage) (float64, bool) {
	m := strings.ToLower(strings.TrimSpace(model))
	uncached := max(u.InputTokens-u.CacheReadTokens-u.CacheWriteTokens, 0)
	assert.That(uncached <= max(u.InputTokens, 0), "uncached input is a part of the input")
	for _, p := range modelPrices() {
		if !strings.HasPrefix(m, p.prefix) {
			continue
		}
		tokens := float64(uncached)*p.input + float64(u.OutputTokens)*p.output +
			float64(u.CacheReadTokens)*p.cacheRead + float64(u.CacheWriteTokens)*p.input*cacheWriteFactor
		cost := tokens / 1e6
		assert.That(cost >= 0, "a cost must not be negative")
		return cost, true
	}
	assert.That(m == "" || !strings.HasPrefix(m, "claude-sonnet-5-5"), "Sonnet 5.5 must have a price")
	return 0, false
}
