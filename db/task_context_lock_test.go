package db

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"
)

func TestTaskLLMProfileMutationsLockTaskBeforeProfile(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	first, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("lock-order-first-%d", suffix), Format: "openai", Model: "first", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("lock-order-second-%d", suffix), Format: "openai", Model: "second", APIKey: "test-key",
	})
	if err != nil {
		cleanupDeleteProfile(d, first)
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("LLM lock order", "verify concurrent mutation locks", TaskCreateOptions{
		LLMProfileIDs: []int64{first, second},
	})
	if err != nil {
		cleanupDeleteProfile(d, first)
		cleanupDeleteProfile(d, second)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteTask(d, task.ID)
		cleanupDeleteProfile(d, first)
		cleanupDeleteProfile(d, second)
	})

	replaceDB, replacePID := openSingleConnectionTestDB(t, dsn)
	replaceBlocker, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(replaceBlocker)
	if _, err = execTx(context.Background(), replaceBlocker, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		rollbackTx(replaceBlocker)
		t.Fatal(err)
	}
	replaceDone := make(chan error, 1)
	go func() {
		replaceDone <- replaceDB.ReplaceTaskLLMProfiles(task.ID, []int64{second, first}, second)
	}()
	if err = waitForBackendBlock(d, replacePID, replaceDone); err != nil {
		rollbackTx(replaceBlocker)
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, first, second)
	if err = replaceBlocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = waitForMutationResult(replaceDone); err != nil {
		t.Fatalf("replace chain: %v", err)
	}

	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteBlocker, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(deleteBlocker)
	if _, err = execTx(context.Background(), deleteBlocker, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		rollbackTx(deleteBlocker)
		t.Fatal(err)
	}
	deleteDone := make(chan error, 1)
	go func() {
		deleteDone <- deleteDB.DeleteProfile(second)
	}()
	if err = waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		rollbackTx(deleteBlocker)
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, second)
	if err = deleteBlocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("delete profile: %v", err)
	}

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != first {
		t.Fatalf("deleting the active profile did not select its successor: %+v", got)
	}
}

func runDeleteProfileLocksAgentTest(t *testing.T, dsn string) {
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("agent-lock-profile-%d", suffix), Format: "openai", Model: "agent-lock", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := d.CreateAgent(fmt.Sprintf("lock_agent_%d", suffix), "lock agent", "")
	if err != nil {
		cleanupDeleteProfile(d, profileID)
		t.Fatal(err)
	}
	if err = d.SetAgentLLMProfile(agent.Key, &profileID); err != nil {
		cleanupDeleteAgent(d, agent.Key)
		cleanupDeleteProfile(d, profileID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteAgent(d, agent.Key)
		cleanupDeleteProfile(d, profileID)
	})

	blocker, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(blocker)
	if _, err = execTx(context.Background(), blocker, `SELECT id FROM agents WHERE id=$1 FOR UPDATE`, agent.ID); err != nil {
		t.Fatal(err)
	}
	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
	if err = waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		rollbackTx(blocker)
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, profileID)
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("delete agent profile: %v", err)
	}
	got, err := d.GetAgentByKey(agent.Key)
	if err != nil || got == nil || got.LLMProfileID != nil {
		t.Fatalf("agent binding was not cleared: agent=%+v err=%v", got, err)
	}
}

func runDeleteProfileLocksConversationTest(t *testing.T, dsn string) {
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("conversation-lock-profile-%d", suffix), Format: "openai", Model: "conversation-lock", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	conversation, err := d.CreateConversation("planner", "lock conversation", &profileID)
	if err != nil {
		cleanupDeleteProfile(d, profileID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteConversation(d, conversation.ID)
		cleanupDeleteProfile(d, profileID)
	})

	blocker, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(blocker)
	if _, err = execTx(context.Background(), blocker, `SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, conversation.ID); err != nil {
		t.Fatal(err)
	}
	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
	if err = waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		rollbackTx(blocker)
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, profileID)
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("delete conversation profile: %v", err)
	}
	got, err := d.GetConversation(conversation.ID)
	if err != nil || got == nil || got.LLMProfileID != nil {
		t.Fatalf("conversation binding was not cleared: conversation=%+v err=%v", got, err)
	}
}

func TestDeleteProfileLocksNonTaskReferencesBeforeProfile(t *testing.T) {
	dsn := testDSN(t)
	t.Run("agent", func(t *testing.T) { runDeleteProfileLocksAgentTest(t, dsn) })
	t.Run("conversation", func(t *testing.T) { runDeleteProfileLocksConversationTest(t, dsn) })
}

func runNonTaskProfileMutationLocksAgentTest(t *testing.T, dsn string) {
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("agent-write-lock-profile-%d", suffix), Format: "openai", Model: "agent-write-lock", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := d.CreateAgent(fmt.Sprintf("write_lock_agent_%d", suffix), "write lock agent", "")
	if err != nil {
		cleanupDeleteProfile(d, profileID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteAgent(d, agent.Key)
		cleanupDeleteProfile(d, profileID)
	})

	blocker, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(blocker)
	if _, err = execTx(context.Background(), blocker, `SELECT id FROM agents WHERE id=$1 FOR UPDATE`, agent.ID); err != nil {
		t.Fatal(err)
	}
	mutationDB, mutationPID := openSingleConnectionTestDB(t, dsn)
	mutationDone := make(chan error, 1)
	go func() { mutationDone <- mutationDB.SetAgentLLMProfile(agent.Key, &profileID) }()
	if err = waitForBackendBlock(d, mutationPID, mutationDone); err != nil {
		rollbackTx(blocker)
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, profileID)
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = waitForMutationResult(mutationDone); err != nil {
		t.Fatalf("bind agent profile: %v", err)
	}
}

func runNonTaskProfileMutationLocksConversationTest(t *testing.T, dsn string) {
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("conversation-write-lock-profile-%d", suffix), Format: "openai", Model: "conversation-write-lock", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	conversation, err := d.CreateConversation("planner", "write lock conversation", nil)
	if err != nil {
		cleanupDeleteProfile(d, profileID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteConversation(d, conversation.ID)
		cleanupDeleteProfile(d, profileID)
	})

	blocker, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(blocker)
	if _, err = execTx(context.Background(), blocker, `SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, conversation.ID); err != nil {
		t.Fatal(err)
	}
	mutationDB, mutationPID := openSingleConnectionTestDB(t, dsn)
	mutationDone := make(chan error, 1)
	go func() { mutationDone <- mutationDB.UpdateConversationProfile(conversation.ID, &profileID) }()
	if err = waitForBackendBlock(d, mutationPID, mutationDone); err != nil {
		rollbackTx(blocker)
		t.Fatal(err)
	}
	assertProfilesUnlocked(t, d, profileID)
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = waitForMutationResult(mutationDone); err != nil {
		t.Fatalf("bind conversation profile: %v", err)
	}
}

func TestNonTaskProfileMutationsLockReferenceBeforeProfile(t *testing.T) {
	dsn := testDSN(t)
	t.Run("agent", func(t *testing.T) { runNonTaskProfileMutationLocksAgentTest(t, dsn) })
	t.Run("conversation", func(t *testing.T) { runNonTaskProfileMutationLocksConversationTest(t, dsn) })
}

func TestCreateConversationAndDeleteProfileDoNotDeadlock(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("conversation-create-race-profile-%d", suffix), Format: "openai", Model: "conversation-create-race", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	title := fmt.Sprintf("conversation create race %d", suffix)
	t.Cleanup(func() {
		cleanupExec(d, `DELETE FROM conversations WHERE title=$1`, title)
		cleanupDeleteProfile(d, profileID)
	})

	profileBlocker, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(profileBlocker)
	if _, err := execTx(context.Background(), profileBlocker, `SELECT id FROM llm_profiles WHERE id=$1 FOR UPDATE`, profileID); err != nil {
		t.Fatal(err)
	}

	createDB, createPID := openSingleConnectionTestDB(t, dsn)
	type createResult struct {
		conversation *Conversation
		err          error
	}
	createDone := make(chan createResult, 1)
	createStatus := make(chan error, 1)
	go func() {
		conversation, err := createDB.CreateConversation("planner", title, &profileID)
		createDone <- createResult{conversation: conversation, err: err}
		createStatus <- err
	}()
	if err := waitForBackendBlock(d, createPID, createStatus); err != nil {
		rollbackTx(profileBlocker)
		t.Fatal(err)
	}

	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
	if err := waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		rollbackTx(profileBlocker)
		t.Fatal(err)
	}
	if err := profileBlocker.Rollback(); err != nil {
		t.Fatal(err)
	}

	var created createResult
	select {
	case created = <-createDone:
	case <-time.After(12 * time.Second):
		t.Fatal("timed out waiting for conversation creation")
	}
	if err := waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("delete profile during conversation creation: %v", err)
	}
	var persisted int
	if err := d.queryRowBG(`SELECT count(*) FROM conversations WHERE title=$1`, title).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if created.err == nil {
		if created.conversation == nil || persisted != 1 {
			t.Fatalf("successful creation was not committed atomically: conversation=%+v count=%d", created.conversation, persisted)
		}
	} else if persisted != 0 {
		t.Fatalf("failed creation left a partial conversation row: err=%v count=%d", created.err, persisted)
	}
}

func TestDeleteProfileRetriesReferenceCommittedAfterInitialScan(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer closeDBForTest(d)

	suffix := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("late-reference-profile-%d", suffix), Format: "openai", Model: "late-reference", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("late profile reference", "exercise delete retry", nil, 0, 0)
	if err != nil {
		cleanupDeleteProfile(d, profileID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupDeleteTask(d, task.ID)
		cleanupDeleteProfile(d, profileID)
	})

	// Hold the new reference uncommitted so DeleteProfile takes a snapshot without the task.
	referenceTx, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(referenceTx)
	if _, err = referenceTx.ExecContext(t.Context(), `UPDATE tasks
SET llm_profile_id=$2, active_llm_profile_id=$2
WHERE id=$1`, task.ID, profileID); err != nil {
		t.Fatal(err)
	}
	if _, err = referenceTx.ExecContext(t.Context(), `INSERT INTO task_llm_profiles(task_id, profile_id, position)
VALUES ($1,$2,0)`, task.ID, profileID); err != nil {
		t.Fatal(err)
	}

	deleteDB, deletePID := openSingleConnectionTestDB(t, dsn)
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- deleteDB.DeleteProfile(profileID) }()
	if err = waitForBackendBlock(d, deletePID, deleteDone); err != nil {
		rollbackTx(referenceTx)
		t.Fatal(err)
	}
	if err = referenceTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = waitForMutationResult(deleteDone); err != nil {
		t.Fatalf("delete profile after late reference: %v", err)
	}

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID != nil || len(got.LLMProfileIDs) != 0 || got.LLMChainRevision != 1 {
		t.Fatalf("late task reference was not handled by a locked retry: %+v", got)
	}
}

func openSingleConnectionTestDB(t *testing.T, dsn string) (conn *DB, pid int) {
	t.Helper()
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	t.Cleanup(func() {
		if closeErr := sqlDB.Close(); closeErr != nil {
			t.Logf("close test sql db: %v", closeErr)
		}
	})
	if _, err = sqlDB.ExecContext(t.Context(), `SET statement_timeout='10s'`); err != nil {
		t.Fatal(err)
	}
	if err = sqlDB.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return &DB{DB: sqlDB, reqCtx: t.Context(), interceptExactCountCap: defaultInterceptExactCountCap}, pid
}

func waitForBackendBlock(observer *DB, pid int, done <-chan error) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			return fmt.Errorf("mutation returned before reaching the expected reference-row lock: %w", err)
		default:
		}
		var blockers int
		if err := observer.queryRowBG(`SELECT cardinality(pg_blocking_pids($1))`, pid).Scan(&blockers); err != nil {
			return err
		}
		if blockers > 0 {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("backend %d did not block within 5s", pid)
}

func assertProfilesUnlocked(t *testing.T, d *DB, profileIDs ...int64) {
	t.Helper()
	probe, err := d.beginBG()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(probe)
	for _, profileID := range profileIDs {
		var lockedID int64
		if err := queryRowTx(context.Background(), probe, `SELECT id FROM llm_profiles WHERE id=$1 FOR UPDATE NOWAIT`, profileID).Scan(&lockedID); err != nil {
			t.Fatalf("profile %d was locked before the task row: %v", profileID, err)
		}
	}
}

func waitForMutationResult(done <-chan error) error {
	select {
	case err := <-done:
		return err
	case <-time.After(12 * time.Second):
		return fmt.Errorf("timed out waiting for task LLM mutation")
	}
}
