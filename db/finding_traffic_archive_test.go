package db

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestFindingEvidenceLockNamespace(t *testing.T) {
	for _, reserved := range []int64{7337741001, 7337741002, 7337741003} {
		if findingEvidenceLockKey == reserved {
			t.Fatal("evidence lock collides with migration/test/company lock")
		}
	}
}

func runLegacyArchiveEvidenceDefaultsCase(t *testing.T, d *DB, version int) {
	t.Helper()
	task, err := d.CreateTask("legacy archive evidence defaults", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanupExec(d, `DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		cleanupDeleteTask(d, task.ID)
	}()
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "legacy", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/legacy-test.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	stripLegacyEvidenceColumns(t, snapshot, version)
	restoreLegacyArchiveSnapshot(t, d, archive.ID, snapshot)
	got, err := d.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 0 || got.ReportVersion != 0 || len(got.Bindings) != 0 {
		t.Fatal(got)
	}
}

func stripLegacyEvidenceColumns(t *testing.T, snapshot *TaskArchiveSnapshot, version int) {
	t.Helper()
	snapshot.FormatVersion = version
	delete(snapshot.Tables, "finding_traffic_bindings")
	delete(snapshot.Tables, "traffic_evidence_snapshots")
	var rows []map[string]any
	if err := json.Unmarshal(snapshot.Tables["findings"], &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		delete(row, "evidence_version")
		delete(row, "report_evidence_version")
	}
	snapshot.Tables["findings"] = mustMarshalJSON(t, rows)
}

func restoreLegacyArchiveSnapshot(t *testing.T, d *DB, archiveID int64, snapshot *TaskArchiveSnapshot) {
	t.Helper()
	if _, err := d.QueueTaskArchiveRestore(archiveID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archiveID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
}

func TestFindingTrafficLegacyArchiveDefaults(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDBForTest(d)
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			runLegacyArchiveEvidenceDefaultsCase(t, d, version)
		})
	}
}
