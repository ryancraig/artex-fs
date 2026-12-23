package server

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"

	pgdb "github.com/infrashift/lantern/db"
)

func TestTaskArchivePackageFilesRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	taskID := "42"
	explorationID := int64(73)
	taskFile := filepath.Join(dataDir, "tasks", taskID, "uploads", "evidence.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker-1.jsonl")
	unrelatedTranscript := filepath.Join(dataDir, "transcripts", "exp74-worker-1.jsonl")
	g2WriteTestFiles(t, map[string]string{
		taskFile:            "task evidence",
		transcriptFile:      "transcript",
		unrelatedTranscript: "leave me hot",
	})

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, explorationID)
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(taskFile); !os.IsNotExist(statErr) {
		t.Fatalf("task file still hot after staging: %v", statErr)
	}
	if _, statErr := os.Stat(transcriptFile); !os.IsNotExist(statErr) {
		t.Fatalf("task transcript still hot after staging: %v", statErr)
	}
	if _, statErr := os.Stat(unrelatedTranscript); statErr != nil {
		t.Fatalf("unrelated transcript was staged: %v", statErr)
	}

	archivePath := taskArchivePath(dataDir, 1, taskID)
	streamPath := filepath.Join(stage.payload, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))
	if mkErr := os.MkdirAll(filepath.Dir(streamPath), archiveDirMode); mkErr != nil {
		t.Fatal(mkErr)
	}
	streamBody := []byte("{\"id\":1,\"raw_request\":\"large\"}\n")
	if writeErr := os.WriteFile(streamPath, streamBody, archiveFileMode); writeErr != nil {
		t.Fatal(writeErr)
	}
	snapshot := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: explorationID,
		StreamedTables: map[string]string{"llm_records": pgdb.TaskArchiveLLMRecordsPath},
	}
	original, compressed, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if original == 0 || compressed == 0 || checksum == "" {
		t.Fatalf("invalid package metrics original=%d compressed=%d checksum=%q", original, compressed, checksum)
	}
	if commitErr := stage.commit(); commitErr != nil {
		t.Fatal(commitErr)
	}
	extracted := filepath.Join(dataDir, "restore")
	if extractErr := extractTaskArchivePackage(archivePath, checksum, extracted); extractErr != nil {
		t.Fatal(extractErr)
	}
	if got, readErr := g2ReadFile(filepath.Join(extracted, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))); readErr != nil || !bytes.Equal(got, streamBody) {
		t.Fatalf("streamed LLM archive payload=%q err=%v", got, readErr)
	}
	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if commitErr := installed.commit(); commitErr != nil {
		t.Fatal(commitErr)
	}
	g2CheckRestoredFiles(t, map[string]string{taskFile: "task evidence", transcriptFile: "transcript"})
	if err := extractTaskArchivePackage(archivePath, "deadbeef", filepath.Join(dataDir, "bad-checksum")); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
}

// g2CheckRestoredFiles checks that each file in want has the expected content.
func g2CheckRestoredFiles(t *testing.T, want map[string]string) {
	t.Helper()
	for path, body := range want {
		got, err := g2ReadFile(path)
		if err != nil || string(got) != body {
			t.Fatalf("restored %s = %q, %v; want %q", path, got, err, body)
		}
	}
}

func TestTaskArchivePackageSkipsSymlink(t *testing.T) {
	dataDir := t.TempDir()
	payload := filepath.Join(dataDir, "payload")
	if err := os.MkdirAll(payload, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(payload, "keep.txt")
	if err := os.WriteFile(regular, []byte("keep me"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	// The archive must skip a symlink in the work directory and must not fail as a whole.
	if err := os.Symlink(regular, filepath.Join(payload, "link.txt")); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}

	archivePath := filepath.Join(dataDir, "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, checksum, err := writeTaskArchivePackage(archivePath, payload, snapshot)
	if err != nil {
		t.Fatalf("archive should skip symlink, not fail: %v", err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if got, err := g2ReadFile(filepath.Join(extracted, "keep.txt")); err != nil || string(got) != "keep me" {
		t.Fatalf("regular file not archived: got=%q err=%v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(extracted, "link.txt")); !os.IsNotExist(err) {
		t.Fatalf("symlink should have been skipped, but link.txt exists: %v", err)
	}
}

func TestTaskArchivePackageSkipsUnixSocket(t *testing.T) {
	// The OS limits Unix domain socket paths to about 104 bytes on macOS / 108 on Linux.
	// So prefer a short temp directory under /tmp when available.
	tempBase := ""
	if info, err := os.Stat("/tmp"); err == nil && info.IsDir() {
		tempBase = "/tmp"
	}
	dataDir, err := os.MkdirTemp(tempBase, "lantern-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "remove temp dir", os.RemoveAll(dataDir)) })

	taskID := "42"
	explorationID := int64(73)
	regularFile := filepath.Join(dataDir, "tasks", taskID, "uploads", "evidence.txt")
	g2WriteTestFiles(t, map[string]string{regularFile: "task evidence"})

	socketPath := filepath.Join(dataDir, "tasks", taskID, "run", "agent.sock")
	if mkErr := os.MkdirAll(filepath.Dir(socketPath), 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socketPath)
	if err != nil {
		t.Skipf("unix domain socket unsupported in this environment: %v", err)
	}
	if unixLn, ok := ln.(*net.UnixListener); ok {
		unixLn.SetUnlinkOnClose(false)
	}
	if closeErr := ln.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	sockInfo, err := os.Lstat(socketPath)
	if err != nil || sockInfo.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected unix socket at %s, info=%v err=%v", socketPath, sockInfo, err)
	}

	stage, err := stageTaskArchiveFiles(dataDir, 2, taskID, explorationID)
	if err != nil {
		t.Fatal(err)
	}

	// The global logger also gets lines from the loops of earlier tests, so
	// the buffer locks each write and read.
	var logBuf lockedBuffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	archivePath := taskArchivePath(dataDir, 2, taskID)
	snapshot := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion,
		TaskID:        42,
		ExplorationID: explorationID,
	}
	_, _, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatalf("archive should skip unix socket, not fail: %v", err)
	}
	if commitErr := stage.commit(); commitErr != nil {
		t.Fatal(commitErr)
	}
	wantLoggedRel := "files/tasks/42/run/agent.sock"
	if !strings.Contains(logBuf.String(), wantLoggedRel) {
		t.Fatalf("expected skipped socket relative path %q in logs, got %q", wantLoggedRel, logBuf.String())
	}

	extracted := filepath.Join(dataDir, "restore")
	if extractErr := extractTaskArchivePackage(archivePath, checksum, extracted); extractErr != nil {
		t.Fatal(extractErr)
	}
	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if commitErr := installed.commit(); commitErr != nil {
		t.Fatal(commitErr)
	}
	if got, err := g2ReadFile(regularFile); err != nil || string(got) != "task evidence" {
		t.Fatalf("regular file not restored: got=%q err=%v", got, err)
	}
	if _, err := os.Lstat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("unix socket should have been skipped, but %s exists: %v", socketPath, err)
	}
}

func TestTaskArchiveStageJournalRollsBackInterruptedMoves(t *testing.T) {
	dataDir := t.TempDir()
	taskFile := filepath.Join(dataDir, "tasks", "42", "evidence.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl")
	for _, path := range []string{taskFile, transcriptFile} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := stageTaskArchiveFiles(dataDir, 9, "42", 73)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(stage.root, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveStageJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if len(journal.Moves) != 2 {
		t.Fatalf("journal moves=%d, want 2", len(journal.Moves))
	}
	recovered := &taskArchiveFileStage{root: stage.root, payload: stage.payload, journal: journal}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{taskFile, transcriptFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("interrupted archive did not restore %s: %v", path, err)
		}
	}
}

func TestTaskArchiveRestoreJournalRollsBackInterruptedInstall(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "11-test")
	source := filepath.Join(extracted, "files", "tasks", "42", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := installTaskArchiveFiles(dataDir, extracted, "42", 11)
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dataDir, "tasks", "42", "evidence.txt")
	if _, statErr := os.Stat(destination); statErr != nil {
		t.Fatal(statErr)
	}
	raw, err := g2ReadFile(filepath.Join(extracted, "restore-journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveRestoreJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if journal.ArchiveID != 11 || len(journal.Moves) != 1 {
		t.Fatalf("unexpected restore journal: %+v", journal)
	}
	recovered := &taskArchiveRestoreFiles{extracted: extracted, moves: journal.Moves}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatalf("hot destination remains after restore rollback: %v", err)
	}
	if got, err := g2ReadFile(source); err != nil || string(got) != "evidence" {
		t.Fatalf("restore source=%q err=%v", got, err)
	}
}

func TestTaskArchiveDeletePackageCanResumeFromStagedPath(t *testing.T) {
	dataDir := t.TempDir()
	archivePath := taskArchivePath(dataDir, 21, "42")
	if err := os.MkdirAll(filepath.Dir(archivePath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	staged := archivePath + ".deleting-21"
	if err := os.WriteFile(staged, []byte("archive"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	got, moved, err := stageTaskArchivePackageDelete(archivePath, 21)
	if err != nil || !moved || got != staged {
		t.Fatalf("resume staged package path=%q moved=%v err=%v", got, moved, err)
	}
}

func TestTaskArchivePackageRejectsTraversal(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	content := []byte("escape")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "malicious.tar.zst")
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := extractTaskArchivePackage(path, "", root); err == nil {
		t.Fatal("path traversal archive was accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("traversal wrote outside destination: %v", err)
	}
}

// lockedBuffer is a bytes.Buffer that goroutines can write at the same time
// as a test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
