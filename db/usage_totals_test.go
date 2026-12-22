package db

import (
	"strconv"
	"testing"
	"time"
)

// TestUsageTotals checks that the budget tokens of a task count each token
// once. The input_tokens column includes the cache reads and the cache writes.
// Cache reads do not count, and cache writes count once.
func TestUsageTotals(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := d.Close(); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
	})
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	taskID := "usage-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	t.Cleanup(func() { cleanupExec(d, `DELETE FROM llm_usage WHERE task_id=$1`, taskID) })
	calls := []LLMUsage{
		// 2 uncached, 18,978 read and 1,080 written: 1,082 input tokens count.
		{TaskID: taskID, IntentID: 7, Worker: "worker", Model: "claude-sonnet-5-5", Status: "ok",
			InputTokens: 20_060, CacheRead: 18_978, CacheWrite: 1_080, OutputTokens: 300, CostUSD: 0.01},
		// The planner has no intent: 500 uncached and 4,000 written.
		{TaskID: taskID, Worker: "planner", Model: "claude-sonnet-5-5", Status: "ok",
			InputTokens: 4_500, CacheWrite: 4_000, OutputTokens: 100, CostUSD: 0.02},
	}
	for i := range calls {
		if err = d.InsertLLMUsage(&calls[i]); err != nil {
			t.Fatal(err)
		}
	}
	task, intent, err := d.UsageTotals(taskID, 7)
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(1_082 + 300 + 4_500 + 100); task.Tokens != want {
		t.Errorf("task tokens %d, want %d", task.Tokens, want)
	}
	if want := int64(1_082 + 300); intent.Tokens != want {
		t.Errorf("intent tokens %d, want %d", intent.Tokens, want)
	}
	if task.CostUSD < 0.0299 || task.CostUSD > 0.0301 {
		t.Errorf("task cost %v, want 0.03", task.CostUSD)
	}
}
