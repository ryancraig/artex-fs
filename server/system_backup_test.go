package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pgdb "github.com/infrashift/lantern/db"
)

// scratchDSN points the configured server at a fresh database. The test drops it
// when it ends, so restores never truncate the shared development DB.
func scratchDSN(t *testing.T, base, name string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Skipf("unparseable DSN: %v", err)
	}
	u.Path = "/" + name
	admin := *u
	admin.Path = "/postgres"
	t.Cleanup(func() {
		conn, err := sql.Open("pgx", admin.String())
		if err != nil {
			return
		}
		defer g2Close(t, "admin connection", conn)
		_, err = conn.ExecContext(context.Background(), `DROP DATABASE IF EXISTS "`+name+`" WITH (FORCE)`)
		checkCleanup(t, "drop scratch database "+name, err)
	})
	return u.String()
}

func writeTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBackupExportRestoreRoundTrip(t *testing.T) {
	base, _, err := pgdb.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	sourceDSN := scratchDSN(t, base, "lantern_backup_src_"+suffix)
	targetDSN := scratchDSN(t, base, "lantern_backup_dst_"+suffix)

	exported, taskID := g2ExportBackupSource(t, sourceDSN)

	targetDir, targetSkills := t.TempDir(), t.TempDir()
	firstID, upload2 := g2StageBackupUploads(t, targetDSN, targetDir, targetSkills, exported)
	if upload2.Code != 202 {
		t.Fatalf("second upload status=%d body=%s", upload2.Code, upload2.Body.String())
	}
	var uploadResp2 struct {
		RestoreID string `json:"restore_id"`
	}
	if decodeErr := json.Unmarshal(upload2.Body.Bytes(), &uploadResp2); decodeErr != nil || uploadResp2.RestoreID == "" || uploadResp2.RestoreID == firstID {
		t.Fatalf("unexpected second restore_id: %s (first=%q err=%v)", upload2.Body.String(), firstID, decodeErr)
	}
	g2CheckNoUploadDirs(t, targetDir, "staging left upload/old dir behind")

	result, err := ApplyPendingRestore(targetDir, targetSkills)
	if err != nil || result == nil || !result.Applied || result.ID != uploadResp2.RestoreID {
		t.Fatalf("restore not applied: result=%+v err=%v wantID=%q", result, err, uploadResp2.RestoreID)
	}
	if again, againErr := ApplyPendingRestore(targetDir, targetSkills); againErr != nil || again != nil {
		t.Fatalf("pending restore applied twice: result=%+v err=%v", again, againErr)
	}
	restored, err := pgdb.Open(targetDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer g2Close(t, "restored database", restored)
	g2CheckRestoredDatabase(t, restored, taskID, targetDir)

	g2CheckRestoredFiles(t, map[string]string{
		filepath.Join(targetDir, "tasks", fmt.Sprint(taskID), "note.txt"): "task workspace",
		filepath.Join(targetDir, "archives", "tasks", "task-1.tar.zst"):   "archive package",
		filepath.Join(targetSkills, "custom-skill", "SKILL.md"):           "---\nname: custom-skill\n---\n",
		filepath.Join(targetSkills, "shipped", "SKILL.md"):                "new copy",
	})
	if _, statErr := os.Stat(filepath.Join(targetDir, "traffic", "_index", "index.sqlite")); statErr != nil {
		t.Fatalf("traffic index snapshot not restored: %v", statErr)
	}
	for _, gone := range []string{
		filepath.Join(targetDir, "tasks", "999"),
		filepath.Join(targetDir, ".restore-failed"),
		filepath.Join(targetDir, backupPendingDir),
		filepath.Join(targetDir, backupPreviousDir),
	} {
		if _, statErr := os.Stat(gone); !os.IsNotExist(statErr) {
			t.Fatalf("%s should not exist after restore: %v", gone, statErr)
		}
	}

	// A load that fails midway must leave the database exactly as it was.
	broken := []pgdb.RestoreTable{{
		BackupTable: pgdb.BackupTable{Name: "settings", Columns: []string{"key", "value"}, Rows: 2},
		Opener:      testBytesTableOpener{data: []byte("only\tone\n")},
	}}
	if restoreErr := restored.RestoreTables(context.Background(), broken, pgdb.PathPrefixMove{}); restoreErr == nil {
		t.Fatal("row-count mismatch was accepted")
	}
	if got, getErr := restored.GetTask(taskID); getErr != nil || got == nil {
		t.Fatalf("failed restore lost data: task=%+v err=%v", got, getErr)
	}
}

// g2ExportBackupSource fills a source database at sourceDSN and exports a
// backup of it. It returns the backup and the ID of the source task.
func g2ExportBackupSource(t *testing.T, sourceDSN string) (exported *bytes.Buffer, taskID int64) {
	t.Helper()
	sourceDir, sourceSkills := t.TempDir(), t.TempDir()
	t.Setenv("LANTERN_PG_DSN", sourceDSN)
	source, err := NewManager(sourceDir, "127.0.0.1:0")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer closeManagerForTest(t, source)
	task, err := source.pg.CreateTask("backup source", "migrate me", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if setErr := source.pg.SetSetting("backup.marker", "from-source"); setErr != nil {
		t.Fatal(setErr)
	}
	archivePath := filepath.Join(sourceDir, "archives", "tasks", "task-1.tar.zst")
	if _, execErr := source.pg.ExecContext(t.Context(), `INSERT INTO task_archives(task_id, state, archive_path) VALUES ($1, 'ready', $2)`, task.ID, archivePath); execErr != nil {
		t.Fatal(execErr)
	}
	writeTestFile(t, filepath.Join(sourceDir, "tasks", fmt.Sprint(task.ID), "note.txt"), "task workspace")
	writeTestFile(t, archivePath, "archive package")
	writeTestFile(t, filepath.Join(sourceDir, ".restore-failed", "junk"), "never exported")
	writeTestFile(t, filepath.Join(sourceSkills, "custom-skill", "SKILL.md"), "---\nname: custom-skill\n---\n")
	writeTestFile(t, filepath.Join(sourceSkills, "shipped", "SKILL.md"), "old copy")

	exporter := &Server{m: source, skillDir: sourceSkills}

	// The server must refuse an export while an active (non-terminal, non-paused) task exists.
	for _, method := range []string{"HEAD", "GET"} {
		blocked := httptest.NewRecorder()
		exporter.backupExport(blocked, newTestRequest(t, method, "/api/system/backup/export", http.NoBody))
		if blocked.Code != 409 || blocked.Header().Get("X-Lantern-Error-Code") != "backup_active_tasks" {
			t.Fatalf("%s with active task: status=%d header=%q body=%s", method, blocked.Code, blocked.Header().Get("X-Lantern-Error-Code"), blocked.Body.String())
		}
	}
	if _, execErr := source.pg.ExecContext(t.Context(), `UPDATE tasks SET paused=true, pause_reason='paused_by_user' WHERE id=$1`, task.ID); execErr != nil {
		t.Fatal(execErr)
	}

	// Force a small chunk size so that the test exercises multi-part COPY streams end-to-end.
	exporter.backupChunkBytes = 128

	recorder := httptest.NewRecorder()
	exporter.backupExport(recorder, newTestRequest(t, "GET", "/api/system/backup/export", http.NoBody))
	if recorder.Code != 200 || recorder.Body.Len() == 0 {
		t.Fatalf("export status=%d size=%d", recorder.Code, recorder.Body.Len())
	}
	return recorder.Body, task.ID
}

// g2StageBackupUploads uploads the backup two times to a target server at
// targetDSN, with a corrupt upload between them. It returns the restore ID
// of the first upload and the answer to the second upload.
func g2StageBackupUploads(t *testing.T, targetDSN, targetDir, targetSkills string, exported *bytes.Buffer) (string, *httptest.ResponseRecorder) {
	t.Helper()
	t.Setenv("LANTERN_PG_DSN", targetDSN)
	target, err := NewManager(targetDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer closeManagerForTest(t, target)
	if setErr := target.pg.SetSetting("backup.stale", "replaced"); setErr != nil {
		t.Fatal(setErr)
	}
	writeTestFile(t, filepath.Join(targetDir, "tasks", "999", "old.txt"), "stale workspace")
	writeTestFile(t, filepath.Join(targetSkills, "shipped", "SKILL.md"), "new copy")

	restorer := &Server{m: target, skillDir: targetSkills}
	upload := httptest.NewRecorder()
	restorer.backupRestore(upload, newTestRequest(t, "POST", "/api/system/backup/restore", bytes.NewReader(exported.Bytes())))
	if upload.Code != 202 {
		t.Fatalf("restore upload status=%d body=%s", upload.Code, upload.Body.String())
	}
	var uploadResp struct {
		RestoreID string `json:"restore_id"`
	}
	if decodeErr := json.Unmarshal(upload.Body.Bytes(), &uploadResp); decodeErr != nil || uploadResp.RestoreID == "" {
		t.Fatalf("missing restore_id in 202 response: %s (err=%v)", upload.Body.String(), decodeErr)
	}

	// A failed subsequent upload must leave the already-staged pending backup intact.
	badUpload := httptest.NewRecorder()
	restorer.backupRestore(badUpload, newTestRequest(t, "POST", "/api/system/backup/restore", strings.NewReader("corrupt")))
	if badUpload.Code != 400 {
		t.Fatalf("corrupt upload status=%d body=%s", badUpload.Code, badUpload.Body.String())
	}
	if rawID, readErr := g2ReadFile(filepath.Join(targetDir, backupPendingDir, backupRestoreIDFile)); readErr != nil || strings.TrimSpace(string(rawID)) != uploadResp.RestoreID {
		t.Fatalf("corrupt upload clobbered pending restore_id: got=%q err=%v want=%q", string(rawID), readErr, uploadResp.RestoreID)
	}

	// A second upload of a valid backup atomically replaces pending and leaves no -old dirs.
	upload2 := httptest.NewRecorder()
	restorer.backupRestore(upload2, newTestRequest(t, "POST", "/api/system/backup/restore", bytes.NewReader(exported.Bytes())))
	return uploadResp.RestoreID, upload2
}

// g2CheckRestoredDatabase checks the rows of the restored database: the task,
// the settings, the archive path and the task ID sequence.
func g2CheckRestoredDatabase(t *testing.T, restored *pgdb.DB, taskID int64, targetDir string) {
	t.Helper()
	if got, err := restored.GetTask(taskID); err != nil || got == nil || got.Goal != "migrate me" {
		t.Fatalf("restored task=%+v err=%v", got, err)
	}
	if value, ok, err := restored.GetSetting("backup.marker"); err != nil || !ok || value != "from-source" {
		t.Fatalf("restored setting=%q ok=%v err=%v", value, ok, err)
	}
	if _, ok, err := restored.GetSetting("backup.stale"); err != nil || ok {
		t.Fatalf("target-only setting survived the restore: ok=%v err=%v", ok, err)
	}
	var restoredArchivePath string
	if err := restored.QueryRowContext(t.Context(), `SELECT archive_path FROM task_archives WHERE task_id=$1`, taskID).Scan(&restoredArchivePath); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(targetDir, "archives", "tasks", "task-1.tar.zst"); restoredArchivePath != want {
		t.Fatalf("archive path=%q want %q", restoredArchivePath, want)
	}
	next, err := restored.CreateTask("after restore", "fresh id", nil, 0, 0)
	if err != nil {
		t.Fatalf("insert after restore (sequence not reset?): %v", err)
	}
	if next.ID <= taskID {
		t.Fatalf("new task id %d does not follow restored id %d", next.ID, taskID)
	}
}

// g2CheckNoUploadDirs fails the test when dir holds an entry whose name
// starts with backupUploadPrefix. The text what starts the failure message.
func g2CheckNoUploadDirs(t *testing.T, dir, what string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), backupUploadPrefix) {
			t.Fatalf("%s: %s", what, entry.Name())
		}
	}
}

func TestBackupRestoreRejectsForeignPackage(t *testing.T) {
	if _, _, err := pgdb.DSN(); err != nil {
		t.Skipf("no database config (%v)", err)
	}
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer closeManagerForTest(t, m)
	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.backupRestore(w, newTestRequest(t, "POST", "/api/system/backup/restore", strings.NewReader("not a backup")))
	if w.Code != 400 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, backupPendingDir)); !os.IsNotExist(err) {
		t.Fatalf("invalid upload left a pending restore: %v", err)
	}
	g2CheckNoUploadDirs(t, dataDir, "invalid upload left staging dir")
}

func TestBackupRestoreWindowsPathsAndPausesUnpausedTasks(t *testing.T) {
	base, _, err := pgdb.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	srcDSN := scratchDSN(t, base, "lantern_backup_win_src_"+suffix)
	dstDSN := scratchDSN(t, base, "lantern_backup_win_dst_"+suffix)

	src, err := pgdb.Open(srcDSN)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer g2Close(t, "source database", src)
	activeID, doneID, otherID := g2SeedWindowsPathTasks(t, src)

	collector := &testBackupCollector{}
	err = src.DumpTables(context.Background(), collector)
	dumped := collector.tables
	if err != nil {
		t.Fatal(err)
	}

	dst, err := pgdb.Open(dstDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer g2Close(t, "target database", dst)
	move := pgdb.PathPrefixMove{From: `C:\lantern\data`, FromSeparator: `\`, To: `/app/data`, ToSeparator: `/`}
	if restoreErr := dst.RestoreTables(context.Background(), dumped, move); restoreErr != nil {
		t.Fatal(restoreErr)
	}

	var paused, queued, schedulePaused bool
	var pauseReason string
	if scanErr := dst.QueryRowContext(t.Context(), `SELECT paused, pause_reason, queued, schedule_paused FROM tasks WHERE id=$1`, activeID).
		Scan(&paused, &pauseReason, &queued, &schedulePaused); scanErr != nil {
		t.Fatal(scanErr)
	}
	if !paused || pauseReason != "paused_by_user" || queued || schedulePaused {
		t.Fatalf("restored active task not safely paused: paused=%v reason=%q queued=%v schedule_paused=%v", paused, pauseReason, queued, schedulePaused)
	}
	if scanErr := dst.QueryRowContext(t.Context(), `SELECT paused FROM tasks WHERE id=$1`, doneID).Scan(&paused); scanErr != nil {
		t.Fatal(scanErr)
	}
	if paused {
		t.Fatal("terminal done task should not be flipped to paused")
	}
	for id, want := range map[int64]string{
		activeID: `/app/data/archives/tasks/win-1.tar.zst`,
		doneID:   `C:\lantern\data-old\archives\tasks\prefix-collision.tar.zst`,
		otherID:  `/app/data/archives/tasks/already-linux.tar.zst`,
	} {
		var got string
		if scanErr := dst.QueryRowContext(t.Context(), `SELECT archive_path FROM task_archives WHERE task_id=$1`, id).Scan(&got); scanErr != nil {
			t.Fatal(scanErr)
		}
		if got != want {
			t.Fatalf("task %d archive_path = %q, want %q", id, got, want)
		}
	}
}

// g2SeedWindowsPathTasks makes an active task, a done task and a third task
// in src, each with an archive path. It returns the three task IDs.
func g2SeedWindowsPathTasks(t *testing.T, src *pgdb.DB) (activeID, doneID, otherID int64) {
	t.Helper()
	activeTask, err := src.CreateTask("active", "running goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, execErr := src.ExecContext(t.Context(), `UPDATE tasks SET status='running', paused=false, queued=true, schedule_paused=true WHERE id=$1`, activeTask.ID); execErr != nil {
		t.Fatal(execErr)
	}
	doneTask, err := src.CreateTask("done", "finished goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, execErr := src.ExecContext(t.Context(), `UPDATE tasks SET status='done', paused=false WHERE id=$1`, doneTask.ID); execErr != nil {
		t.Fatal(execErr)
	}
	otherTask, err := src.CreateTask("other", "linux path goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, execErr := src.ExecContext(t.Context(), `UPDATE tasks SET status='done', paused=false WHERE id=$1`, otherTask.ID); execErr != nil {
		t.Fatal(execErr)
	}
	for _, row := range []struct {
		id   int64
		path string
	}{
		{activeTask.ID, `C:\lantern\data\archives\tasks\win-1.tar.zst`},
		{doneTask.ID, `C:\lantern\data-old\archives\tasks\prefix-collision.tar.zst`},
		{otherTask.ID, `/app/data/archives/tasks/already-linux.tar.zst`},
	} {
		if _, execErr := src.ExecContext(t.Context(), `INSERT INTO task_archives(task_id, state, archive_path) VALUES ($1, 'ready', $2)`, row.id, row.path); execErr != nil {
			t.Fatal(execErr)
		}
	}
	return activeTask.ID, doneTask.ID, otherTask.ID
}

func TestApplyPendingRestoreFailsFastOnFileInstallError(t *testing.T) {
	dataDir := t.TempDir()
	pending := filepath.Join(dataDir, backupPendingDir)
	writeTestFile(t, filepath.Join(pending, backupDBDoneMarker), `{"at":"2026-11-20T00:00:00Z"}`)
	writeTestFile(t, filepath.Join(pending, backupRestoreIDFile), "rid-file-fail")
	writeTestFile(t, filepath.Join(pending, "db", "settings.copy"), "")
	writeTestFile(t, filepath.Join(pending, "files", "tasks", "1", "note.txt"), "restored note")
	writeTestFile(t, filepath.Join(pending, "skills", "custom-skill", "SKILL.md"), "skill body")
	manifest := backupManifest{
		Format:    backupFormat,
		Version:   "v0.3.30",
		CreatedAt: time.Now().UTC(),
		Tables:    []backupTableEntry{{BackupTable: pgdb.BackupTable{Name: "settings", Columns: []string{"key", "value"}}}},
		Entries:   []string{"tasks"},
		Skills:    []string{"custom-skill"},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(pending, backupManifestName), string(raw))

	// A regular file at the skillDir path forces installBackupFiles to fail after DB commit.
	blockingSkillPath := filepath.Join(t.TempDir(), "not-a-dir")
	writeTestFile(t, blockingSkillPath, "blocker")

	res, err := ApplyPendingRestore(dataDir, blockingSkillPath)
	if err == nil {
		t.Fatalf("expected error on file install failure, got result=%+v", res)
	}
	if res == nil || res.Applied || res.ID != "rid-file-fail" {
		t.Fatalf("unexpected failure result: %+v", res)
	}
	if _, statErr := os.Stat(pending); statErr != nil {
		t.Fatalf("pending dir must stay for retry on next boot: %v", statErr)
	}

	// With a correct skillDir, the next boot resumes and finishes cleanly.
	realSkillDir := t.TempDir()
	res, err = ApplyPendingRestore(dataDir, realSkillDir)
	if err != nil || res == nil || !res.Applied || res.ID != "rid-file-fail" {
		t.Fatalf("resume after file install failure failed: result=%+v err=%v", res, err)
	}
	if got, readErr := g2ReadFile(filepath.Join(dataDir, "tasks", "1", "note.txt")); readErr != nil || string(got) != "restored note" {
		t.Fatalf("tasks note=%q err=%v", got, readErr)
	}
	if got, readErr := g2ReadFile(filepath.Join(realSkillDir, "custom-skill", "SKILL.md")); readErr != nil || string(got) != "skill body" {
		t.Fatalf("skill=%q err=%v", got, readErr)

	}
	if _, statErr := os.Stat(pending); !os.IsNotExist(statErr) {
		t.Fatalf("pending dir should be removed after completion: %v", statErr)
	}
}

type testBytesTableOpener struct {
	data []byte
}

func (o testBytesTableOpener) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(o.data)), nil
}

type testBackupCollector struct {
	tables []pgdb.RestoreTable
}

func (c *testBackupCollector) EmitTable(table pgdb.BackupTable, copier pgdb.TableCopier) error {
	var buf bytes.Buffer
	rows, err := copier.CopyTo(&buf)
	if err != nil {
		return err
	}
	table.Rows = rows
	raw := append([]byte(nil), buf.Bytes()...)
	c.tables = append(c.tables, pgdb.RestoreTable{
		BackupTable: table,
		Opener:      testBytesTableOpener{data: raw},
	})
	return nil
}
