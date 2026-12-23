package db

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompareAndSetIntentStateAllowsSingleWinner(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)
	expID, err := d.CreateExploration("intent CAS", "only one controller wins")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "controlled"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, claimErr := store.ClaimIntent(intentID, "worker"); claimErr != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, claimErr)
	}

	const contenders = 12
	var winners atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range contenders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			changed, transitionErr := store.CompareAndSetIntentState(intentID, "running", "paused")
			if transitionErr != nil {
				t.Errorf("transition: %v", transitionErr)
				return
			}
			if changed {
				winners.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("CAS winners=%d, want 1", got)
	}
	node, err := store.GetNode(intentID)
	if err != nil || node == nil || node.State != "paused" {
		t.Fatalf("node=%+v err=%v, want paused", node, err)
	}
}

func appendTestUsage(
	t *testing.T,
	d *DB,
	store *ExplorationStore,
	intentID int64,
	kind string,
	at time.Time,
	input, output, read, write *int,
) {
	t.Helper()
	activityID, err := store.AppendActivity(Activity{
		NodeID: &intentID, Worker: "work#1", Kind: kind,
		InputTokens: input, OutputTokens: output,
		CacheReadTokens: read, CacheWriteTokens: write,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.execBG(`UPDATE activity SET created_at=$1 WHERE id=$2`, at, activityID); err != nil {
		t.Fatal(err)
	}
}

func tokenPtrs(input, output, read, write int) (inPtr, outPtr, readPtr, writePtr *int) {
	return &input, &output, &read, &write
}

func utcNoonDaysAgo(now time.Time, daysAgo int) time.Time {
	at := now.AddDate(0, 0, -daysAgo)
	return time.Date(at.Year(), at.Month(), at.Day(), 12, 0, 0, 0, time.UTC)
}

func assertTokenRollupCounts(t *testing.T, d *DB, expID, intentID int64, want int) {
	t.Helper()
	var rollups, datedRollups int
	err := d.queryRowBG(`SELECT COUNT(*), COUNT(*) FILTER (
			WHERE metadata->>'token_day'=TO_CHAR(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')
		) FROM activity
		WHERE exploration_id=$1 AND worker='token-ledger' AND kind='result'
		  AND metadata->>'cancelled_intent_id'=$2`, expID, fmt.Sprint(intentID)).Scan(&rollups, &datedRollups)
	if err != nil {
		t.Fatal(err)
	}
	if rollups != want || datedRollups != rollups {
		t.Fatalf("token rollups=%d dated=%d, want %d dated rows", rollups, datedRollups, want)
	}
}

func seedCancelIntentTokenRuns(t *testing.T, d *DB, store *ExplorationStore, intentID int64, now time.Time) (authoritativeDay, fallbackDay, trailingDay time.Time) {
	t.Helper()
	authoritativeDay = utcNoonDaysAgo(now, 6)
	fallbackDay = utcNoonDaysAgo(now, 4)
	trailingDay = utcNoonDaysAgo(now, 2)

	// Run 1 has an authoritative result; its earlier frame does not add a second count.
	i, o, r, w := tokenPtrs(100, 100, 100, 100)
	appendTestUsage(t, d, store, intentID, "usage", utcNoonDaysAgo(now, 7), i, o, r, w)
	i, o, r, w = tokenPtrs(10, 11, 12, 13)
	appendTestUsage(t, d, store, intentID, "result", authoritativeDay, i, o, r, w)
	// Run 2 models a failed result without usage; the fallback uses the result date.
	i, o, r, w = tokenPtrs(20, 21, 22, 23)
	appendTestUsage(t, d, store, intentID, "usage", utcNoonDaysAgo(now, 5), i, o, r, w)
	appendTestUsage(t, d, store, intentID, "result", fallbackDay, nil, nil, nil, nil)
	// Run 3 stops before the worker writes a terminal result.
	i, o, r, w = tokenPtrs(30, 31, 32, 33)
	appendTestUsage(t, d, store, intentID, "usage", trailingDay, i, o, r, w)
	return authoritativeDay, fallbackDay, trailingDay
}

func mustTokenDailyBuckets(t *testing.T, d *DB, days int) map[string]DailyTokenBucket {
	t.Helper()
	daily, err := d.TokenDailyAll(days)
	if err != nil {
		t.Fatal(err)
	}
	return dailyTokenBuckets(daily)
}

func TestCancelIntentPreservesTokenMeteringWithoutDoubleCount(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)
	expID, err := d.CreateExploration("cancel token rollup", "preserve consumed tokens")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "cancelled"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, claimErr := store.ClaimIntent(intentID, "work#1"); claimErr != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, claimErr)
	}

	baseline := mustTokenDailyBuckets(t, d, 30)
	now := time.Now().UTC()
	authoritativeDay, fallbackDay, trailingDay := seedCancelIntentTokenRuns(t, d, store, intentID, now)

	beforeCancel := mustTokenDailyBuckets(t, d, 30)
	assertDailyTokenDelta(t, beforeCancel, baseline, authoritativeDay, 10, 11, 12)
	assertDailyTokenDelta(t, beforeCancel, baseline, fallbackDay, 0, 0, 0)
	assertDailyTokenDelta(t, beforeCancel, baseline, trailingDay, 0, 0, 0)

	if err = store.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}
	cleanup, err := store.CancelIntent(intentID)
	if err != nil || cleanup.Activities != 5 {
		t.Fatalf("cancel: activities=%d err=%v, want 5", cleanup.Activities, err)
	}
	total, err := store.TokenTotal()
	if err != nil {
		t.Fatal(err)
	}
	assertTokenUsage(t, total, 60, 63, 66, 69)

	afterCancel := mustTokenDailyBuckets(t, d, 30)
	assertDailyTokenDelta(t, afterCancel, baseline, authoritativeDay, 10, 11, 12)
	assertDailyTokenDelta(t, afterCancel, baseline, fallbackDay, 20, 21, 22)
	assertDailyTokenDelta(t, afterCancel, baseline, trailingDay, 30, 31, 32)
	assertDailyTokenDelta(t, afterCancel, baseline, now, 0, 0, 0)

	sessions, err := store.TokenStatsBySession()
	if err != nil || len(sessions) != 0 {
		t.Fatalf("cancelled intent sessions=%+v err=%v", sessions, err)
	}
	assertTokenRollupCounts(t, d, expID, intentID, 3)

	if _, err = store.CancelIntent(intentID); err == nil {
		t.Fatal("second cancellation unexpectedly succeeded")
	}
	afterRetry, err := store.TokenTotal()
	if err != nil {
		t.Fatal(err)
	}
	assertTokenUsage(t, afterRetry, 60, 63, 66, 69)
	assertDailyTokenBucketsEqual(t, mustTokenDailyBuckets(t, d, 30), afterCancel)
}

func dailyTokenBuckets(items []DailyTokenBucket) map[string]DailyTokenBucket {
	out := make(map[string]DailyTokenBucket, len(items))
	for _, item := range items {
		out[item.Day] = item
	}
	return out
}

func assertDailyTokenDelta(t *testing.T, got, baseline map[string]DailyTokenBucket, at time.Time, input, output, read int) {
	t.Helper()
	day := at.UTC().Format(time.DateOnly)
	actual, initial := got[day], baseline[day]
	if actual.InputTokens-initial.InputTokens != input ||
		actual.OutputTokens-initial.OutputTokens != output ||
		actual.CacheReadTokens-initial.CacheReadTokens != read {
		t.Fatalf("token delta for %s = input:%d output:%d cache-read:%d, want %d/%d/%d",
			day, actual.InputTokens-initial.InputTokens, actual.OutputTokens-initial.OutputTokens,
			actual.CacheReadTokens-initial.CacheReadTokens, input, output, read)
	}
}

func assertDailyTokenBucketsEqual(t *testing.T, got, want map[string]DailyTokenBucket) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("daily token buckets changed after retry: got=%+v want=%+v", got, want)
	}
	for day, expected := range want {
		if actual, ok := got[day]; !ok || actual != expected {
			t.Fatalf("daily token bucket %s changed after retry: got=%+v want=%+v", day, actual, expected)
		}
	}
}

func linkSharedOutputsToIntents(t *testing.T, store *ExplorationStore, intents, outputs []int64) {
	t.Helper()
	for _, intentID := range intents {
		for _, nodeID := range outputs {
			if err := store.Link(intentID, RelYields, nodeID); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestCancelIntentPreservesOutputsYieldedByAnotherIntent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)
	expID, err := d.CreateExploration("shared intent output", "preserve shared facts and findings")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupExec(d, `DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	first, err := store.AddIntent(map[string]any{"summary": "first"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.AddIntent(map[string]any{"summary": "second"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	fact, err := store.AddNode(KindFact, map[string]any{"text": "shared fact"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	finding, err := store.AddNode(KindFinding, map[string]any{"summary": "shared finding"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	linkSharedOutputsToIntents(t, store, []int64{first, second}, []int64{fact, finding})
	if claimed, claimErr := store.ClaimIntent(first, "work#1"); claimErr != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, claimErr)
	}
	if err = store.SetIntentState(first, "paused"); err != nil {
		t.Fatal(err)
	}

	cleanup, err := store.CancelIntent(first)
	if err != nil || cleanup.Intents != 1 || cleanup.Facts != 0 || cleanup.Findings != 0 {
		t.Fatalf("cleanup=%+v err=%v, want only the cancelled intent", cleanup, err)
	}
	for _, nodeID := range []int64{fact, finding} {
		node, getErr := store.GetNode(nodeID)
		if getErr != nil || node == nil {
			t.Fatalf("shared node %d was removed: node=%+v err=%v", nodeID, node, getErr)
		}
	}
}
