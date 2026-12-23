package db

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestJevProfileCannotBindTaskChain(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)
	id, err := d.SaveProfile(&LLMProfile{Name: fmt.Sprintf("jev-task-%d", time.Now().UnixNano()), Format: "jev", Model: "jev-latest", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteProfile(d, id) })
	if _, err = d.CreateTaskWithOptions("jev task", "must reject", TaskCreateOptions{LLMProfileIDs: []int64{id}}); !errors.Is(err, ErrJevProfileJudgeOnly) {
		t.Fatalf("CreateTaskWithOptions Jev error=%v, want %v", err, ErrJevProfileJudgeOnly)
	}
	task, err := d.CreateTask("jev replace", "must reject", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteTask(d, task.ID) })
	if err := d.ReplaceTaskLLMProfiles(task.ID, []int64{id}, id); !errors.Is(err, ErrJevProfileJudgeOnly) {
		t.Fatalf("ReplaceTaskLLMProfiles Jev error=%v, want %v", err, ErrJevProfileJudgeOnly)
	}
}

func assertTaskListed(t *testing.T, d *DB, taskID int64) {
	t.Helper()
	list, err := d.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.ID == taskID {
			return
		}
	}
	t.Fatalf("task %d not in list", taskID)
}

func TestTaskLifecycleAndDeleteCascade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	tk, err := d.CreateTask("migration test", "goal X", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(tk.ExplorationID)
	if _, err = es.AddIntent(map[string]any{"summary": "x"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if err = d.SetPaused(tk.ID, true); err != nil {
		t.Fatal(err)
	}
	if got := mustGetTask(t, d, tk.ID); !got.Paused || got.Queued {
		t.Fatalf("paused/queued state mismatch: %+v", got)
	}
	if err = d.SetQueued(tk.ID, true); err != nil {
		t.Fatal(err)
	}
	if g := mustGetTask(t, d, tk.ID); !g.Queued {
		t.Fatalf("queued not persisted: %+v", g)
	}
	if err = d.SetQueued(tk.ID, false); err != nil {
		t.Fatal(err)
	}
	if g := mustGetTask(t, d, tk.ID); g.Queued {
		t.Fatalf("queued not cleared: %+v", g)
	}
	assertTaskListed(t, d, tk.ID)

	if err = d.DeleteTask(tk.ID); err != nil {
		t.Fatal(err)
	}
	if g, getErr := d.GetTask(tk.ID); getErr != nil || g != nil {
		t.Fatalf("task should be gone: got=%+v err=%v", g, getErr)
	}
	var nodes, exps int
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, tk.ExplorationID), &nodes)
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM explorations WHERE id=$1`, tk.ExplorationID), &exps)
	if nodes != 0 || exps != 0 {
		t.Fatalf("cascade delete left nodes=%d exps=%d", nodes, exps)
	}
}

func assertCascadeHostsAndRemainingAssets(
	t *testing.T,
	d *DB,
	assets *AssetStore,
	first, second *Task,
	exclusiveDomain, sharedDomain, anchorOnlyDomain, protectedDomain string,
	exclusiveID, sharedID, anchorOnlyID, protectedID int64,
) {
	t.Helper()
	hosts, err := assets.HostsByTask(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	hostSet := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		hostSet[host] = true
	}
	if !hostSet[exclusiveDomain] || !hostSet[sharedDomain] {
		t.Fatalf("task hosts missing cascade fixtures: %v", hosts)
	}
	deletableHosts, err := assets.HostsForTaskDeletion(first.ID, first.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	deletableSet := make(map[string]bool, len(deletableHosts))
	for _, host := range deletableHosts {
		deletableSet[host] = true
	}
	if !deletableSet[exclusiveDomain] || !deletableSet[anchorOnlyDomain] || deletableSet[sharedDomain] || deletableSet[protectedDomain] {
		t.Fatalf("unexpected deletable hosts: %v", deletableHosts)
	}
	findingID, err := d.AddFinding(first.ID, 0, "__task_delete_cascade__", "", SeverityHigh, "summary", "evidence", "tester", []int64{exclusiveID})
	if err != nil {
		t.Fatal(err)
	}
	result, err := d.DeleteTaskCascade(first.ID, true, true)
	if err != nil || result.AssetsDeleted < 2 || result.AssetsDetached < 2 || result.FindingsDeleted != 1 {
		t.Fatalf("unexpected cascade result: %+v err=%v", result, err)
	}
	if finding, getErr := d.GetFinding(findingID); getErr != nil || finding != nil {
		t.Fatalf("finding should be deleted, got finding=%+v err=%v", finding, getErr)
	}
	remaining, err := assets.GetByIDs([]int64{exclusiveID, sharedID, anchorOnlyID, protectedID})
	if err != nil || len(remaining) != 2 {
		t.Fatalf("only shared and other-anchored assets should remain, got %+v err=%v", remaining, err)
	}
	byID := make(map[int64]*Asset, len(remaining))
	for _, asset := range remaining {
		byID[asset.ID] = asset
	}
	if shared := byID[sharedID]; shared == nil || len(shared.TaskIDs) != 1 || shared.TaskIDs[0] != second.ID {
		t.Fatalf("deleted task should be detached from shared asset: %+v", shared)
	}
	if protected := byID[protectedID]; protected == nil || len(protected.TaskIDs) != 0 {
		t.Fatalf("other task's anchor should preserve the asset after detaching ownership: %+v", protected)
	}
}

func TestTaskDeleteCascadeAssets(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	first, err := d.CreateTask("cascade delete test", "goal A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.CreateTask("shared asset retention test", "goal B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assets := d.Assets()
	exclusiveDomain := fmt.Sprintf("delete-%d.example.test", first.ID)
	exclusiveID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: exclusiveDomain, TaskID: first.ID})
	if err != nil {
		t.Fatal(err)
	}
	sharedDomain := fmt.Sprintf("shared-%d.example.test", first.ID)
	sharedID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: sharedDomain, TaskID: first.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = assets.UpsertRootDomain(UpsertRootDomainReq{Domain: sharedDomain, TaskID: second.ID}); err != nil {
		t.Fatal(err)
	}
	anchorOnlyDomain := fmt.Sprintf("anchor-only-%d.example.test", first.ID)
	anchorOnlyID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: anchorOnlyDomain})
	if err != nil {
		t.Fatal(err)
	}
	firstOrigin, err := d.Exploration(first.ExplorationID).OriginFactID()
	if err != nil || firstOrigin == 0 {
		t.Fatalf("first origin: id=%d err=%v", firstOrigin, err)
	}
	if err = d.Exploration(first.ExplorationID).Anchor(firstOrigin, anchorOnlyID); err != nil {
		t.Fatal(err)
	}
	protectedDomain := fmt.Sprintf("other-anchor-%d.example.test", first.ID)
	protectedID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: protectedDomain, TaskID: first.ID})
	if err != nil {
		t.Fatal(err)
	}
	secondOrigin, err := d.Exploration(second.ExplorationID).OriginFactID()
	if err != nil || secondOrigin == 0 {
		t.Fatalf("second origin: id=%d err=%v", secondOrigin, err)
	}
	if err = d.Exploration(second.ExplorationID).Anchor(secondOrigin, protectedID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteTask(d, first.ID)
		cleanupDeleteTask(d, second.ID)
		cleanupDeleteAssets(assets, exclusiveID, sharedID, anchorOnlyID, protectedID)
	})
	assertCascadeHostsAndRemainingAssets(t, d, assets, first, second, exclusiveDomain, sharedDomain, anchorOnlyDomain, protectedDomain, exclusiveID, sharedID, anchorOnlyID, protectedID)
}

func assertFailoverChainExhaustion(t *testing.T, d *DB, childID int64, profileIDs []int64) {
	t.Helper()
	got := mustGetTask(t, d, childID)
	initialRevision := got.LLMChainRevision
	if err := d.ReplaceTaskLLMProfiles(childID, profileIDs, profileIDs[0]); err != nil {
		t.Fatal(err)
	}
	staleRevision, err := d.MarkTaskLLMProfileQuotaExhaustedAtRevision(childID, profileIDs[0], initialRevision, "late quota from prior generation")
	if err != nil || !staleRevision.Stale || staleRevision.Advanced || staleRevision.ChainExhausted {
		t.Fatalf("old chain revision changed replacement chain: %+v err=%v", staleRevision, err)
	}
	got = mustGetTask(t, d, childID)
	if got.LLMChainRevision <= initialRevision || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[0] {
		t.Fatalf("replacement revision/cursor not preserved: %+v", got)
	}
	replacementRevision := got.LLMChainRevision
	transition, err := d.MarkTaskLLMProfileQuotaExhausted(childID, profileIDs[0], "insufficient_quota")
	if err != nil || !transition.Advanced || transition.ChainExhausted || transition.NextProfileID == nil || *transition.NextProfileID != profileIDs[1] {
		t.Fatalf("unexpected first transition: %+v err=%v", transition, err)
	}
	if got = mustGetTask(t, d, childID); got.LLMChainRevision != replacementRevision+1 {
		t.Fatalf("automatic cursor advance did not increment revision: before=%d after=%d", replacementRevision, got.LLMChainRevision)
	}
	late, err := d.MarkTaskLLMProfileQuotaExhausted(childID, profileIDs[0], "late duplicate")
	if err != nil || late.Advanced || late.NextProfileID == nil || *late.NextProfileID != profileIDs[1] {
		t.Fatalf("late failure advanced past current profile: %+v err=%v", late, err)
	}
	if _, err = d.MarkTaskLLMProfileQuotaExhausted(childID, profileIDs[1], "quota_exceeded"); err != nil {
		t.Fatal(err)
	}
	last, err := d.MarkTaskLLMProfileQuotaExhausted(childID, profileIDs[2], "余额不足")
	if err != nil || !last.Advanced || !last.ChainExhausted || last.NextProfileID != nil {
		t.Fatalf("unexpected exhausted transition: %+v err=%v", last, err)
	}
	duplicateLast, err := d.MarkTaskLLMProfileQuotaExhausted(childID, profileIDs[2], "late final duplicate")
	if err != nil || duplicateLast.Advanced || !duplicateLast.ChainExhausted || duplicateLast.NextProfileID != nil {
		t.Fatalf("duplicate final failure must be idempotent: %+v err=%v", duplicateLast, err)
	}
	if got = mustGetTask(t, d, childID); got.ActiveLLMProfileID != nil || got.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("chain exhaustion was not persisted: %+v", got)
	}
}

func assertConcurrentFinalQuotaTransition(t *testing.T, d *DB, childID, finalProfileID int64) {
	t.Helper()
	if err := d.ReplaceTaskLLMProfiles(childID, []int64{finalProfileID}, finalProfileID); err != nil {
		t.Fatal(err)
	}
	transitions := make(chan TaskLLMTransition, 2)
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr, markErr := d.MarkTaskLLMProfileQuotaExhausted(childID, finalProfileID, "concurrent final quota")
			if markErr != nil {
				errs <- markErr
				return
			}
			transitions <- tr
		}()
	}
	wg.Wait()
	close(errs)
	close(transitions)
	for markErr := range errs {
		t.Fatal(markErr)
	}
	advanced := 0
	for tr := range transitions {
		if tr.Advanced {
			advanced++
		}
		if !tr.ChainExhausted {
			t.Fatalf("concurrent final transition must report exhausted chain: %+v", tr)
		}
	}
	if advanced != 1 {
		t.Fatalf("last profile advanced %d times, want exactly once", advanced)
	}
}

func assertProfileDeleteAndSourceCascade(t *testing.T, d *DB, childID, sourceAID, sourceBID int64, profileIDs []int64) {
	t.Helper()
	if err := d.ReplaceTaskLLMProfiles(childID, []int64{profileIDs[2], profileIDs[0], profileIDs[1]}, profileIDs[0]); err != nil {
		t.Fatal(err)
	}
	if got := mustGetTask(t, d, childID); got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[0] || got.LLMFailoverState != "ready" || got.LLMFailoverReason != "" {
		t.Fatalf("chain reset did not clear failure state: %+v", got)
	}
	if err := d.DeleteProfile(profileIDs[0]); err != nil {
		t.Fatal(err)
	}
	if got := mustGetTask(t, d, childID); got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[1] {
		t.Fatalf("deleting active profile did not select next ready entry: %+v", got)
	}
	if err := d.DeleteProfile(profileIDs[1]); err != nil {
		t.Fatal(err)
	}
	if got := mustGetTask(t, d, childID); got.ActiveLLMProfileID != nil || len(got.LLMProfileIDs) != 0 || got.LLMFailoverState != "default" {
		t.Fatalf("deleting active chain tail must fall back instead of wrapping: %+v", got)
	}
	if err := d.DeleteTask(sourceAID); err != nil {
		t.Fatal(err)
	}
	if got := mustGetTask(t, d, childID); fmt.Sprint(got.SourceTaskIDs) != fmt.Sprint([]int64{sourceBID}) {
		t.Fatalf("source delete did not cascade only its relation: %v", got.SourceTaskIDs)
	}
}

func assertManualCursorAndProfileDeleteFallback(t *testing.T, d *DB, childID, sourceAID, sourceBID, suffix int64, profileIDs []int64) {
	t.Helper()
	if err := d.ReplaceTaskLLMProfiles(childID, []int64{profileIDs[2], profileIDs[0], profileIDs[1]}, profileIDs[0]); err != nil {
		t.Fatal(err)
	}
	if step, err := d.MarkTaskLLMProfileQuotaExhausted(childID, profileIDs[0], "middle quota"); err != nil || step.NextProfileID == nil || *step.NextProfileID != profileIDs[1] {
		t.Fatalf("middle cursor did not advance to its successor: transition=%+v err=%v", step, err)
	}
	if end, err := d.MarkTaskLLMProfileQuotaExhausted(childID, profileIDs[1], "tail quota"); err != nil || !end.ChainExhausted {
		t.Fatalf("tail did not exhaust manual chain: transition=%+v err=%v", end, err)
	}
	if got := mustGetTask(t, d, childID); got.ActiveLLMProfileID != nil || got.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("hydration revived a profile before the manual cursor: %+v", got)
	}
	unrelatedID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("task-chain-unrelated-%d", suffix), Format: "openai", Model: "other", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.DeleteProfile(unrelatedID); err != nil {
		t.Fatal(err)
	}
	if got := mustGetTask(t, d, childID); got.ActiveLLMProfileID != nil || got.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("deleting an unrelated profile revived an exhausted chain: %+v", got)
	}
	if err = d.ReplaceTaskLLMProfiles(childID, []int64{profileIDs[2], profileIDs[1]}, profileIDs[2]); err != nil {
		t.Fatal(err)
	}
	stale, err := d.MarkTaskLLMProfileQuotaExhausted(childID, profileIDs[0], "obsolete in-flight quota")
	if err != nil || stale.Advanced || stale.ChainExhausted || stale.NextProfileID != nil {
		t.Fatalf("removed in-flight profile changed replacement chain: %+v err=%v", stale, err)
	}
	if got := mustGetTask(t, d, childID); got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[2] {
		t.Fatalf("stale failure changed active replacement profile: %+v", got)
	}
	assertProfileDeleteAndSourceCascade(t, d, childID, sourceAID, sourceBID, profileIDs)
}

func TestTaskRelationsAndLLMFailoverChain(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	profileIDs := make([]int64, 0, 3)
	for i := 0; i < 3; i++ {
		id, saveErr := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("task-chain-%d-%d", suffix, i), Format: "openai",
			Model: fmt.Sprintf("model-%d", i), APIKey: "test-key",
		})
		if saveErr != nil {
			t.Fatal(saveErr)
		}
		profileIDs = append(profileIDs, id)
	}

	sourceA, err := d.CreateTask("source A", "goal A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sourceB, err := d.CreateTask("source B", "goal B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	child, err := d.CreateTaskWithOptions("child", "new goal", TaskCreateOptions{
		SourceTaskIDs: []int64{sourceA.ID, sourceB.ID},
		LLMProfileIDs: profileIDs,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteTask(d, child.ID)
		cleanupDeleteTask(d, sourceA.ID)
		cleanupDeleteTask(d, sourceB.ID)
		for _, id := range profileIDs {
			cleanupDeleteProfile(d, id)
		}
	})

	got := mustGetTask(t, d, child.ID)
	if fmt.Sprint(got.SourceTaskIDs) != fmt.Sprint([]int64{sourceA.ID, sourceB.ID}) {
		t.Fatalf("unexpected direct sources: %v", got.SourceTaskIDs)
	}
	if fmt.Sprint(got.LLMProfileIDs) != fmt.Sprint(profileIDs) || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[0] {
		t.Fatalf("unexpected initial chain: %+v", got)
	}
	assertFailoverChainExhaustion(t, d, child.ID, profileIDs)
	assertConcurrentFinalQuotaTransition(t, d, child.ID, profileIDs[2])
	assertManualCursorAndProfileDeleteFallback(t, d, child.ID, sourceA.ID, sourceB.ID, suffix, profileIDs)
}

func TestTaskContextRejectsDuplicatesAndAllowsTerminalLLMEdits(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	source, err := d.CreateTask("source", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteTask(d, source.ID) })
	if _, err = d.CreateTaskWithOptions("bad", "goal", TaskCreateOptions{SourceTaskIDs: []int64{source.ID, source.ID}}); err == nil {
		t.Fatal("duplicate source task ids should be rejected")
	}

	// A terminal task can still update its LLM profile chain.
	// Main agent chats continue to use this chain after the task ends.
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("terminal-chain-%d", time.Now().UnixNano()), Format: "openai",
		Model: "terminal-model", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteProfile(d, profileID) })

	task, err := d.CreateTask("terminal", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteTask(d, task.ID) })
	if err = d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err = d.ReplaceTaskLLMProfiles(task.ID, []int64{profileID}, profileID); err != nil {
		t.Fatalf("terminal task LLM edit should be allowed: %v", err)
	}
	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got.LLMProfileIDs) != fmt.Sprint([]int64{profileID}) {
		t.Fatalf("terminal task chain not persisted: %v", got.LLMProfileIDs)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileID {
		t.Fatalf("terminal task active profile not persisted: %v", got.ActiveLLMProfileID)
	}
	if err := d.ReplaceTaskLLMProfiles(task.ID, nil, 0); err != nil {
		t.Fatalf("clearing a terminal task's chain should be allowed: %v", err)
	}
}

func assertCompanyScopedTaskAssetsAndVariants(
	t *testing.T,
	d *DB,
	task, existingTask *Task,
	companyA, companyB, emptyCompany, companyAssetA, companyAssetB, suffix int64,
) {
	t.Helper()
	var scopeCount int
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='company'`, task.ID), &scopeCount)
	if scopeCount != 2 {
		t.Fatalf("company task scope rows=%d want 2", scopeCount)
	}
	assets, err := d.Assets().QueryByTask(task.ID, "root_domain", 10, 0)
	if err != nil || len(assets) != 2 {
		t.Fatalf("company task assets=%+v err=%v", assets, err)
	}
	assetByID := make(map[int64]*Asset, len(assets))
	for _, asset := range assets {
		assetByID[asset.ID] = asset
	}
	for assetID, companyName := range map[int64]string{
		companyAssetA: fmt.Sprintf("Task Company A %d", suffix),
		companyAssetB: fmt.Sprintf("Task Company B %d", suffix),
	} {
		asset := assetByID[assetID]
		if asset == nil {
			t.Errorf("company asset %d missing from task", assetID)
			continue
		}
		if asset.TaskSource != taskCompanyAssetSource || asset.TaskSourceSummary != "Company linked at task creation: "+companyName {
			t.Errorf("asset %d provenance=%q/%q", assetID, asset.TaskSource, asset.TaskSourceSummary)
		}
	}
	var existingAssociation bool
	mustScan(t, d.queryRowBG(`SELECT $1=ANY(task_ids) FROM assets WHERE id=$2`, existingTask.ID, companyAssetA), &existingAssociation)
	if !existingAssociation {
		t.Fatal("company snapshot removed the asset's existing task association")
	}
	var existingSource string
	mustScan(t, d.queryRowBG(`SELECT source FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, existingTask.ID, companyAssetA), &existingSource)
	if existingSource == taskCompanyAssetSource {
		t.Fatalf("company snapshot overwrote another task's provenance: %q", existingSource)
	}
	assertCompanyScopeEdgeCases(t, d, companyA, companyB, emptyCompany, suffix)
}

func assertCompanyScopeEdgeCases(t *testing.T, d *DB, companyA, companyB, emptyCompany, suffix int64) {
	t.Helper()
	emptyTask, err := d.CreateTaskWithOptions("empty company scope", "no current assets", TaskCreateOptions{CompanyIDs: []int64{emptyCompany}})
	if err != nil {
		t.Fatal(err)
	}
	if emptyAssets, qErr := d.Assets().QueryByTask(emptyTask.ID, "", 10, 0); qErr != nil || len(emptyAssets) != 0 {
		t.Fatalf("empty company task assets=%+v err=%v", emptyAssets, qErr)
	}
	if err = d.DeleteTask(emptyTask.ID); err != nil {
		t.Fatal(err)
	}
	duplicateTask, err := d.CreateTaskWithOptions("duplicate company scope", "deduplicate", TaskCreateOptions{
		CompanyIDs: []int64{companyA, companyA, companyB, companyA},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(duplicateTask.CompanyIDs) != fmt.Sprint([]int64{companyA, companyB}) {
		t.Fatalf("company IDs were not normalized: %v", duplicateTask.CompanyIDs)
	}
	if err = d.DeleteTask(duplicateTask.ID); err != nil {
		t.Fatal(err)
	}
	badDescription := fmt.Sprintf("invalid-company-%d", suffix)
	if _, err = d.CreateTaskWithOptions(badDescription, "rollback", TaskCreateOptions{CompanyIDs: []int64{companyA, 1 << 62}}); !errors.Is(err, ErrTaskCompanyNotFound) {
		t.Fatalf("missing company error=%v, want %v", err, ErrTaskCompanyNotFound)
	}
	var leaked int
	mustScan(t, d.queryRowBG(`SELECT count(*) FROM explorations WHERE description=$1`, badDescription), &leaked)
	if leaked != 0 {
		t.Fatalf("failed company association leaked %d exploration rows", leaked)
	}
}

func TestCreateTaskWithCompanyScopes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	companyA, _, err := d.Companies().UpsertCompany(fmt.Sprintf("Task Company A %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	companyB, _, err := d.Companies().UpsertCompany(fmt.Sprintf("Task Company B %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	emptyCompany, _, err := d.Companies().UpsertCompany(fmt.Sprintf("Task Empty Company %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM companies WHERE id IN ($1,$2,$3)`, companyA, companyB, emptyCompany)
	})

	existingTask, err := d.CreateTask("existing company asset owner", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteTask(d, existingTask.ID) })
	var companyAssetA, companyAssetB int64
	domainA := fmt.Sprintf("task-company-a-%d.example.test", suffix)
	domainB := fmt.Sprintf("task-company-b-%d.example.test", suffix)
	mustScan(t, d.queryRowBG(`
INSERT INTO assets(type, domain, root_domain, company_id, company_source, task_ids)
VALUES ('root_domain',$1,$1,$2,'explicit',ARRAY[$3]::bigint[])
RETURNING id`, domainA, companyA, existingTask.ID), &companyAssetA)
	mustScan(t, d.queryRowBG(`
INSERT INTO assets(type, domain, root_domain, company_id, company_source)
VALUES ('root_domain',$1,$1,$2,'explicit')
RETURNING id`, domainB, companyB), &companyAssetB)
	t.Cleanup(func() { cleanupDeleteAssets(d.Assets(), companyAssetA, companyAssetB) })

	task, err := d.CreateTaskWithOptions("company-scoped task", "use company scope", TaskCreateOptions{
		CompanyIDs: []int64{companyA, companyB},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteTask(d, task.ID) })
	if fmt.Sprint(task.CompanyIDs) != fmt.Sprint([]int64{companyA, companyB}) {
		t.Fatalf("creation result company IDs=%v", task.CompanyIDs)
	}
	if got := mustGetTask(t, d, task.ID); fmt.Sprint(got.CompanyIDs) != fmt.Sprint([]int64{companyA, companyB}) {
		t.Fatalf("hydrated company IDs=%v", got.CompanyIDs)
	}
	assertCompanyScopedTaskAssetsAndVariants(t, d, task, existingTask, companyA, companyB, emptyCompany, companyAssetA, companyAssetB, suffix)
}

// TestListTasksOrderByIDDesc verifies that ListTasks sorts by highest ID first.
func TestListTasksOrderByIDDesc(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	stamp := time.Now().UnixNano()
	var ids []int64
	for i := range 3 {
		tk, createErr := d.CreateTask(fmt.Sprintf("order-%d-%d", stamp, i), "goal", nil, 0, 0)
		if createErr != nil {
			t.Fatal(createErr)
		}
		t.Cleanup(func() { cleanupDeleteTask(d, tk.ID) })
		ids = append(ids, tk.ID)
	}

	list, err := d.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	// Filter to the IDs from this test because the shared DB may hold other rows.
	mine := map[int64]bool{ids[0]: true, ids[1]: true, ids[2]: true}
	var seen []int64
	for _, task := range list {
		if mine[task.ID] {
			seen = append(seen, task.ID)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("found %d of the created tasks in the list, want 3", len(seen))
	}
	// Newest (largest id) first.
	if seen[0] != ids[2] || seen[1] != ids[1] || seen[2] != ids[0] {
		t.Fatalf("order=%v, want descending %v", seen, []int64{ids[2], ids[1], ids[0]})
	}
}
