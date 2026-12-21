package db

import (
	"database/sql"
	"testing"
)

func rewindTaskRunSegment(t *testing.T, d *DB, taskID int64) {
	t.Helper()
	if _, err := d.execBG(`UPDATE tasks SET run_segment_started_at=now()-interval '3 seconds' WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
}

func assertStartAndFinalizeSegment(t *testing.T, d *DB, taskID int64) int64 {
	t.Helper()
	active, started, err := d.StartTaskRunSegment(taskID)
	if err != nil || started == nil || active != 0 {
		t.Fatalf("StartTaskRunSegment active=%d started=%v err=%v", active, started, err)
	}
	rewindTaskRunSegment(t, d, taskID)
	active, started, err = d.FinalizeTaskRunSegment(taskID)
	if err != nil || active <= 0 || started != nil {
		t.Fatalf("first finalize active=%d started=%v err=%v", active, started, err)
	}
	return active
}

func assertPauseAndResumeSegment(t *testing.T, d *DB, taskID, firstActive int64) int64 {
	t.Helper()
	if _, _, err := d.StartTaskRunSegment(taskID); err != nil {
		t.Fatal(err)
	}
	rewindTaskRunSegment(t, d, taskID)
	active, started, err := d.SetPausedRuntime(taskID, true)
	if err != nil || active <= firstActive || started != nil {
		t.Fatalf("pause active=%d started=%v err=%v", active, started, err)
	}
	pausedActive := active
	if active, started, err = d.FinalizeTaskRunSegment(taskID); err != nil || active != pausedActive || started != nil {
		t.Fatalf("repeated finalize active=%d started=%v err=%v", active, started, err)
	}
	if _, _, err = d.SetPausedRuntime(taskID, false); err != nil {
		t.Fatal(err)
	}
	if _, started, err = d.StartTaskRunSegment(taskID); err != nil || started == nil {
		t.Fatalf("resume start started=%v err=%v", started, err)
	}
	rewindTaskRunSegment(t, d, taskID)
	active, started, err = d.FinalizeTaskRunSegment(taskID)
	if err != nil || active <= pausedActive || started != nil {
		t.Fatalf("resume finalize active=%d started=%v err=%v", active, started, err)
	}
	return active
}

func assertTerminalRuntimeSegments(t *testing.T, d *DB, taskID, beforeTerminal int64) {
	t.Helper()
	if _, started, err := d.StartTaskRunSegment(taskID); err != nil || started == nil {
		t.Fatalf("terminal setup started=%v err=%v", started, err)
	}
	rewindTaskRunSegment(t, d, taskID)
	active, started, err := d.SetStatusRuntime(taskID, "done")
	if err != nil || active <= beforeTerminal || started != nil {
		t.Fatalf("SetStatusRuntime terminal active=%d started=%v err=%v", active, started, err)
	}
	if _, _, err = d.SetStatusRuntime(taskID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, started, err = d.StartTaskRunSegment(taskID); err != nil || started == nil {
		t.Fatalf("guarded terminal setup started=%v err=%v", started, err)
	}
	rewindTaskRunSegment(t, d, taskID)
	beforeGuarded := active
	active, started, won, err := d.SetTerminalStatusGuardedRuntime(taskID, "failed")
	if err != nil || !won || active <= beforeGuarded || started != nil {
		t.Fatalf("guarded terminal: active=%d started=%v won=%v err=%v", active, started, won, err)
	}
	finalActive := active
	active, started, won, err = d.SetTerminalStatusGuardedRuntime(taskID, "timeout")
	if err != nil || won || active != finalActive || started != nil {
		t.Fatalf("second guarded terminal: active=%d started=%v won=%v err=%v", active, started, won, err)
	}
	got := mustGetTask(t, d, taskID)
	if got == nil || got.ActiveRunSeconds != finalActive || got.RunSegmentStartedAt != nil {
		t.Fatalf("persisted terminal runtime=%+v, want active=%d and NULL segment", got, finalActive)
	}
}

func TestTaskRunSegmentLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	task, err := d.CreateTask("runtime lifecycle", "runtime lifecycle test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteTask(d, task.ID) })

	firstActive := assertStartAndFinalizeSegment(t, d, task.ID)
	resumedActive := assertPauseAndResumeSegment(t, d, task.ID, firstActive)
	assertTerminalRuntimeSegments(t, d, task.ID, resumedActive)
}

func TestClearOpenTaskRunSegmentsPreservesAccumulatedRuntime(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer closeDBForTest(d)

	task, err := d.CreateTask("runtime restart clear", "runtime restart clear test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupDeleteTask(d, task.ID) })
	if _, err = d.execBG(`UPDATE tasks SET active_run_seconds=17, run_segment_started_at=now()-interval '1 hour' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	cleared, err := d.ClearOpenTaskRunSegments()
	if err != nil {
		t.Fatal(err)
	}
	if cleared < 1 {
		t.Fatalf("ClearOpenTaskRunSegments cleared %d rows, want at least 1", cleared)
	}
	var active int64
	var started sql.NullTime
	mustScan(t, d.queryRowBG(`SELECT active_run_seconds, run_segment_started_at FROM tasks WHERE id=$1`, task.ID), &active, &started)
	if active != 17 || started.Valid {
		t.Fatalf("restart clear changed runtime: active=%d started=%v, want 17 and NULL", active, started)
	}
}
