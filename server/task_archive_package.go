package server

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"

	pgdb "github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const (
	archiveDirMode  = 0o700
	archiveFileMode = 0o600
	maxArchiveFiles = 1_000_000
	maxArchiveBytes = int64(1 << 47) // 128 TiB safety limit for corrupt headers.
	// archiveRestoreDirMode is the mode of the parent folders of the data
	// paths that a rollback or a restore puts back.
	archiveRestoreDirMode = 0o750
)

type archiveFileMove struct {
	Source   string `json:"source"`
	Relative string `json:"relative"`
}

type archiveStageJournal struct {
	ArchiveID int64             `json:"archive_id"`
	TaskID    string            `json:"task_id"`
	Moves     []archiveFileMove `json:"moves"`
}

type archiveRestoreJournal struct {
	ArchiveID int64                 `json:"archive_id"`
	TaskID    int64                 `json:"task_id"`
	Moves     []restoredArchivePath `json:"moves"`
}

type taskArchiveFileStage struct {
	root    string
	payload string
	journal archiveStageJournal
	done    bool
}

type restoredArchivePath struct {
	Source      string
	Destination string
}

type taskArchiveRestoreFiles struct {
	extracted string
	moves     []restoredArchivePath
	done      bool
}

// writeArchiveJournal writes value as JSON to path and syncs the file.
func writeArchiveJournal(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return err
	}
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if err != nil {
		return errors.Join(err, file.Close())
	}
	return file.Close()
}

func taskArchiveRoot(dataDir string) string {
	return filepath.Join(dataDir, "archives", "tasks")
}

func taskArchivePath(dataDir string, archiveID int64, taskID string) string {
	return filepath.Join(taskArchiveRoot(dataDir), fmt.Sprintf("task-%s-%d.tar.zst", taskID, archiveID))
}

// stageTaskArchiveFiles moves the workspace and the transcripts of a task into
// a staging payload. A journal keeps the plan, so a later round can resume or
// roll back the moves.
func stageTaskArchiveFiles(dataDir string, archiveID int64, taskID string, explorationID int64) (*taskArchiveFileStage, error) {
	assert.That(archiveID > 0 && taskID != "", "archive stage needs an archive id and a task id")
	root := filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(archiveID, 10))
	stage := &taskArchiveFileStage{root: root, payload: filepath.Join(root, "payload")}
	journalPath := filepath.Join(root, "journal.json")
	raw, err := os.ReadFile(filepath.Clean(journalPath))
	if err == nil {
		return resumeTaskArchiveStage(stage, raw)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	if mkErr := os.MkdirAll(filepath.Join(stage.payload, "files"), archiveDirMode); mkErr != nil {
		return nil, mkErr
	}
	stage.journal = archiveStageJournal{ArchiveID: archiveID, TaskID: taskID}
	targets, err := taskArchiveMoveTargets(dataDir, taskID, explorationID)
	if err != nil {
		return nil, err
	}
	// Save the full plan before the first rename. Then a recovery can roll
	// back each prefix of the moves after an abrupt stop of the process.
	stage.journal.Moves = targets
	if err = writeArchiveJournal(journalPath, stage.journal); err == nil {
		err = stage.applyMoves()
	}
	if err != nil {
		return nil, errors.Join(err, stage.rollback())
	}
	return stage, nil
}

// resumeTaskArchiveStage continues a staging round from its saved journal.
func resumeTaskArchiveStage(stage *taskArchiveFileStage, raw []byte) (*taskArchiveFileStage, error) {
	if err := json.Unmarshal(raw, &stage.journal); err != nil {
		return nil, fmt.Errorf("read task archive staging journal: %w", err)
	}
	// The function writes the journal before the first rename. So a journal
	// does not show that the payload is complete. A previous round can fail
	// in the loop, and its rollback can also fail, which leaves the root.
	// Do the moves again. Do not package a payload without transcripts or
	// workspace files.
	if err := os.MkdirAll(filepath.Join(stage.payload, "files"), archiveDirMode); err != nil {
		return nil, err
	}
	if err := stage.applyMoves(); err != nil {
		return nil, errors.Join(err, stage.rollback())
	}
	return stage, nil
}

// taskArchiveMoveTargets gives the paths of a task that the archive moves:
// the workspace of the task and the transcripts of its exploration.
func taskArchiveMoveTargets(dataDir, taskID string, explorationID int64) ([]archiveFileMove, error) {
	targets := []archiveFileMove{}
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, archiveFileMove{Source: taskDir, Relative: filepath.Join("files", "tasks", taskID)})
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, archiveFileMove{
			Source: filepath.Join(transcriptDir, name), Relative: filepath.Join("files", "transcripts", name),
		})
	}
	return targets, nil
}

// applyMoves does the renames of the journal. It skips the entries that are
// already in the payload. So a staging round that stopped can resume in
// place, and no path moves two times.
func (s *taskArchiveFileStage) applyMoves() error {
	for _, move := range s.journal.Moves {
		destination := filepath.Join(s.payload, move.Relative)
		if _, err := os.Lstat(destination); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if _, err := os.Lstat(move.Source); err != nil {
			if os.IsNotExist(err) {
				// No side exists: a process outside the archive flow removed
				// the path after the journal write. No staging is possible.
				continue
			}
			return err
		}
		if err := os.MkdirAll(filepath.Dir(destination), archiveDirMode); err != nil {
			return err
		}
		if err := os.Rename(move.Source, destination); err != nil {
			return fmt.Errorf("stage task archive path %s: %w", move.Source, err)
		}
	}
	return nil
}

func (s *taskArchiveFileStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.journal.Moves) - 1; i >= 0; i-- {
		move := s.journal.Moves[i]
		staged := filepath.Join(s.payload, move.Relative)
		if _, err := os.Lstat(staged); os.IsNotExist(err) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := os.Lstat(move.Source); err == nil {
			errs = append(errs, fmt.Errorf("archive rollback destination exists: %s", move.Source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), archiveRestoreDirMode); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(staged, move.Source); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := os.RemoveAll(s.root); err != nil {
			errs = append(errs, err)
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func (s *taskArchiveFileStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.root)
}

// installTaskArchiveFiles moves the extracted workspace and transcripts of a
// task back into the data folder. A journal keeps the moves for a recovery.
func installTaskArchiveFiles(dataDir, extractedDir, taskID string, archiveID int64) (*taskArchiveRestoreFiles, error) {
	stage := &taskArchiveRestoreFiles{extracted: extractedDir}
	numericTaskID, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || numericTaskID <= 0 {
		return nil, fmt.Errorf("invalid restore task id %q", taskID)
	}
	sources, err := taskArchiveRestoreSources(dataDir, extractedDir, taskID)
	if err != nil {
		return nil, err
	}
	stage.moves = sources
	journal := archiveRestoreJournal{ArchiveID: archiveID, TaskID: numericTaskID, Moves: sources}
	if journalErr := writeArchiveJournal(filepath.Join(extractedDir, "restore-journal.json"), journal); journalErr != nil {
		return nil, journalErr
	}
	for _, move := range sources {
		err = os.MkdirAll(filepath.Dir(move.Destination), archiveRestoreDirMode)
		if err == nil {
			err = os.Rename(move.Source, move.Destination)
		}
		if err != nil {
			return nil, errors.Join(err, stage.rollback())
		}
	}
	return stage, nil
}

// taskArchiveRestoreSources gives the extracted paths of a task and their
// target paths in the data folder. It fails when a target path exists.
func taskArchiveRestoreSources(dataDir, extractedDir, taskID string) ([]restoredArchivePath, error) {
	sources := []restoredArchivePath{}
	workspace := filepath.Join(extractedDir, "files", "tasks", taskID)
	if _, err := os.Lstat(workspace); err == nil {
		sources = append(sources, restoredArchivePath{Source: workspace, Destination: filepath.Join(dataDir, "tasks", taskID)})
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	transcripts := filepath.Join(extractedDir, "files", "transcripts")
	entries, err := os.ReadDir(transcripts)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		sources = append(sources, restoredArchivePath{
			Source: filepath.Join(transcripts, entry.Name()), Destination: filepath.Join(dataDir, "transcripts", entry.Name()),
		})
	}
	for _, move := range sources {
		if _, err := os.Lstat(move.Destination); err == nil {
			return nil, fmt.Errorf("restore destination already exists: %s", move.Destination)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	return sources, nil
}

func (s *taskArchiveRestoreFiles) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.Destination); os.IsNotExist(err) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := os.Lstat(move.Source); err == nil {
			errs = append(errs, fmt.Errorf("restore rollback source exists: %s", move.Source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), archiveDirMode); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(move.Destination, move.Source); err != nil {
			errs = append(errs, err)
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func (s *taskArchiveRestoreFiles) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.extracted)
}

// recoverTaskArchiveRestoreStages resolves the file installs that a restore
// left when it stopped. If PostgreSQL did the commit, the installed files are
// correct and only the extract folder is old. Else the function moves all
// completed renames back, so the saved restore job can try again from a
// clean target path.
func recoverTaskArchiveRestoreStages(dataDir string, pg *pgdb.DB) error {
	parent := filepath.Join(taskArchiveRoot(dataDir), ".restore")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() {
			errs = append(errs, recoverTaskArchiveRestoreStage(filepath.Join(parent, entry.Name()), pg))
		}
	}
	return errors.Join(errs...)
}

// recoverTaskArchiveRestoreStage resolves one restore folder at root.
func recoverTaskArchiveRestoreStage(root string, pg *pgdb.DB) error {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(root, "restore-journal.json")))
	if os.IsNotExist(err) {
		// The extract stopped before the first rename to a target path.
		return os.RemoveAll(root)
	}
	if err != nil {
		return err
	}
	var journal archiveRestoreJournal
	if decodeErr := json.Unmarshal(raw, &journal); decodeErr != nil {
		return decodeErr
	}
	restored, err := taskArchiveRestoreCommitted(pg, journal)
	if err != nil {
		return err
	}
	if !restored {
		stage := &taskArchiveRestoreFiles{extracted: root, moves: journal.Moves}
		if rollbackErr := stage.rollback(); rollbackErr != nil {
			return rollbackErr
		}
	}
	return os.RemoveAll(root)
}

// taskArchiveRestoreCommitted tells if PostgreSQL has the restore of the
// journal. When the archive row is gone, the task row decides.
func taskArchiveRestoreCommitted(pg *pgdb.DB, journal archiveRestoreJournal) (bool, error) {
	restored, err := pg.IsTaskArchiveRestored(journal.ArchiveID)
	if errors.Is(err, pgdb.ErrTaskArchiveNotFound) && journal.TaskID > 0 {
		task, taskErr := pg.GetTask(journal.TaskID)
		if taskErr != nil {
			return false, taskErr
		}
		return task != nil, nil
	}
	return restored, err
}

// recoverTaskArchiveStages resolves the file renames that an archive left
// when it stopped. A committed cold task already has a verified package, so
// the function removes the old staging. Else it moves the files back before
// the saved job tries again.
func recoverTaskArchiveStages(dataDir string, pg *pgdb.DB) error {
	parent := filepath.Join(taskArchiveRoot(dataDir), ".staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() {
			errs = append(errs, recoverTaskArchiveStage(filepath.Join(parent, entry.Name()), pg))
		}
	}
	return errors.Join(errs...)
}

// recoverTaskArchiveStage resolves one staging folder at root.
func recoverTaskArchiveStage(root string, pg *pgdb.DB) error {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(root, "journal.json")))
	if os.IsNotExist(err) {
		// Two causes are possible. The staging stopped after it made the
		// folders but before the journal write, so no rename ran and the
		// payload is empty. Or a commit or rollback failed while it removed
		// the root, so the payload only has copies that the package has.
		// Without a journal, there is nothing to roll back. An error here
		// stops the archive worker for all time, so remove the folder.
		return os.RemoveAll(root)
	}
	if err != nil {
		return err
	}
	var journal archiveStageJournal
	if decodeErr := json.Unmarshal(raw, &journal); decodeErr != nil {
		return decodeErr
	}
	archive, err := pg.GetTaskArchive(journal.ArchiveID)
	if err != nil {
		return err
	}
	if archive != nil && archive.State == pgdb.ArchiveReady {
		return os.RemoveAll(root)
	}
	stage := &taskArchiveFileStage{root: root, payload: filepath.Join(root, "payload"), journal: journal}
	err = stage.rollback()
	if archive != nil && archive.ArchivePath != "" {
		removeArchiveFile(archive.ArchivePath)
	}
	return err
}

// removeArchiveFile removes a package file that no archive uses. A failure
// goes to the log, because the file only uses disk space.
func removeArchiveFile(path string) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("[task-archive] remove unused package file %s: %v", path, err)
	}
}

// recoverTaskArchiveDeletePackages puts back the package files that a
// stopped delete renamed, when the archive no longer waits for a delete.
func recoverTaskArchiveDeletePackages(dataDir string, pg *pgdb.DB) error {
	root := taskArchiveRoot(dataDir)
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() {
			errs = append(errs, recoverTaskArchiveDeletePackage(root, entry.Name(), pg))
		}
	}
	return errors.Join(errs...)
}

// recoverTaskArchiveDeletePackage resolves one file in root. It does nothing
// when the name has no delete marker.
func recoverTaskArchiveDeletePackage(root, name string, pg *pgdb.DB) error {
	marker := strings.LastIndex(name, ".deleting-")
	if marker < 0 {
		return nil
	}
	archiveID := parseInt64Default(name[marker+len(".deleting-"):], 0)
	if archiveID <= 0 {
		return nil
	}
	staged := filepath.Join(root, name)
	original := filepath.Join(root, name[:marker])
	archive, err := pg.GetTaskArchive(archiveID)
	if err != nil {
		return err
	}
	if archive == nil {
		if err = os.Remove(staged); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if archive.State == pgdb.DeleteQueued || archive.State == pgdb.Deleting || archive.State == pgdb.DeleteFailed {
		// The delete worker can run again safely, and it uses the staged
		// path directly.
		return nil
	}
	if _, err = os.Lstat(original); err == nil {
		return fmt.Errorf("archive delete recovery destination exists: %s", original)
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Rename(staged, original)
}

// stageTaskArchivePackageDelete renames a package file to its delete name.
// moved tells if the staged file now exists.
func stageTaskArchivePackageDelete(archivePath string, archiveID int64) (staged string, moved bool, err error) {
	staged = archivePath + fmt.Sprintf(".deleting-%d", archiveID)
	if _, statErr := os.Lstat(staged); statErr == nil {
		if _, originalErr := os.Lstat(archivePath); originalErr == nil {
			return staged, false, errors.New("archive package original file and delete-staging file both exist")
		} else if !os.IsNotExist(originalErr) {
			return staged, false, originalErr
		}
		return staged, true, nil
	} else if !os.IsNotExist(statErr) {
		return staged, false, statErr
	}
	if renameErr := os.Rename(archivePath, staged); renameErr == nil {
		return staged, true, nil
	} else if !os.IsNotExist(renameErr) {
		return staged, false, renameErr
	}
	return staged, false, nil
}

// writeTaskArchivePackage writes the manifest of snapshot into payloadDir and
// packs payloadDir as a tar.zst file at path. It gives the sizes and the
// SHA-256 of the package.
func writeTaskArchivePackage(path, payloadDir string, snapshot *pgdb.TaskArchiveSnapshot) (originalSize, compressedSize int64, checksum string, err error) {
	if snapshot == nil {
		return 0, 0, "", errors.New("nil task archive snapshot")
	}
	err = os.MkdirAll(filepath.Dir(path), archiveDirMode)
	if err == nil {
		err = writeTaskArchiveManifest(payloadDir, snapshot)
	}
	if err != nil {
		return 0, 0, "", err
	}
	return writeTaskArchiveFile(path, payloadDir)
}

// writeTaskArchiveManifest writes snapshot as manifest.json into payloadDir.
func writeTaskArchiveManifest(payloadDir string, snapshot *pgdb.TaskArchiveSnapshot) error {
	manifestFile, err := os.OpenFile(
		filepath.Clean(filepath.Join(payloadDir, "manifest.json")),
		os.O_CREATE|os.O_TRUNC|os.O_WRONLY,
		archiveFileMode,
	)
	if err != nil {
		return err
	}
	encodeErr := json.NewEncoder(manifestFile).Encode(snapshot)
	var syncErr error
	if encodeErr == nil {
		syncErr = manifestFile.Sync()
	}
	return errors.Join(encodeErr, syncErr, manifestFile.Close())
}

// writeTaskArchiveFile packs payloadDir into a partial file, then renames the
// partial file to path. On a failure it removes the partial file.
func writeTaskArchiveFile(path, payloadDir string) (originalSize, compressedSize int64, checksum string, err error) {
	temporary := path + ".partial"
	removeArchiveFile(temporary)
	file, err := os.OpenFile(filepath.Clean(temporary), os.O_CREATE|os.O_EXCL|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return 0, 0, "", err
	}
	hasher := sha256.New()
	originalSize, err = writeTarZst(io.MultiWriter(file, hasher), payloadDir)
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err == nil {
		checksum = hex.EncodeToString(hasher.Sum(nil))
		compressedSize, err = commitTaskArchiveFile(temporary, path)
	}
	if err != nil {
		removeArchiveFile(temporary)
		return 0, 0, "", err
	}
	return originalSize, compressedSize, checksum, nil
}

// commitTaskArchiveFile renames the complete partial file to path and gives
// its size.
func commitTaskArchiveFile(temporary, path string) (int64, error) {
	stat, err := os.Stat(temporary)
	if err != nil {
		return 0, err
	}
	if renameErr := os.Rename(temporary, path); renameErr != nil {
		return 0, renameErr
	}
	if chmodErr := os.Chmod(path, archiveFileMode); chmodErr != nil {
		return 0, chmodErr
	}
	return stat.Size(), nil
}

// writeTarZst writes the tree at payloadDir as a zstd tar stream to output.
// It gives the sum of the sizes of the regular files.
func writeTarZst(output io.Writer, payloadDir string) (int64, error) {
	encoder, err := zstd.NewWriter(output,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(10)),
		zstd.WithEncoderCRC(true),
	)
	if err != nil {
		return 0, err
	}
	walker := &archiveTarWalker{root: payloadDir, tar: tar.NewWriter(encoder)}
	if walkErr := filepath.WalkDir(payloadDir, walker.visit); walkErr != nil {
		return 0, errors.Join(walkErr, walker.tar.Close(), encoder.Close())
	}
	if closeErr := walker.tar.Close(); closeErr != nil {
		return 0, errors.Join(closeErr, encoder.Close())
	}
	if closeErr := encoder.Close(); closeErr != nil {
		return 0, closeErr
	}
	return walker.originalSize, nil
}

// archiveTarWalker writes each path of a tree walk into a tar stream.
type archiveTarWalker struct {
	root         string
	tar          *tar.Writer
	originalSize int64
}

// visit writes the entry at current into the tar stream. It skips the
// entries that the archive format does not support.
func (w *archiveTarWalker) visit(current string, entry fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		return walkErr
	}
	relative, err := filepath.Rel(w.root, current)
	if err != nil || relative == "." {
		return err
	}
	info, err := entry.Info()
	if err != nil {
		return err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		// The archive format supports only regular files and folders from
		// end to end. The unpack side fails on other types, so no restore of
		// special files (symlinks, Unix sockets, named pipes) is possible.
		// Skip them, and do not fail the full package. The walk does not
		// follow symlinks (lstat), so it stays in the tree. So
		// tar.FileInfoHeader does not fail on a socket, and os.Open does not
		// block on a FIFO. No unsupported entry goes into the package. When a
		// symlink points into the tree, the walk still packs its target file
		// as a separate entry.
		log.Printf("[task-archive] Skipping %s (not supported by archives; other files are unaffected): %s", unsupportedArchiveEntryKind(info.Mode()), filepath.ToSlash(relative))
		return nil
	}
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	header.Name = filepath.ToSlash(relative)
	if headerErr := w.tar.WriteHeader(header); headerErr != nil {
		return headerErr
	}
	if entry.IsDir() {
		return nil
	}
	w.originalSize += info.Size()
	input, err := os.Open(filepath.Clean(current))
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(w.tar, input)
	return errors.Join(copyErr, input.Close())
}

func unsupportedArchiveEntryKind(mode fs.FileMode) string {
	switch {
	case mode&fs.ModeSymlink != 0:
		return "symlink"
	case mode&fs.ModeSocket != 0:
		return "Unix socket"
	case mode&fs.ModeNamedPipe != 0:
		return "named pipe"
	case mode&fs.ModeDevice != 0:
		return "device file"
	default:
		return fmt.Sprintf("special file (%s)", mode.Type())
	}
}

// extractTaskArchivePackage verifies the SHA-256 of the package at path when
// expectedSHA is not empty, then unpacks the package into the target folder.
func extractTaskArchivePackage(path, expectedSHA, destination string) (err error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, file.Close())
	}()
	if expectedSHA != "" {
		if verifyErr := verifyArchiveChecksum(file, expectedSHA); verifyErr != nil {
			return verifyErr
		}
	}
	return extractTarZst(file, destination, maxArchiveFiles)
}

// verifyArchiveChecksum compares the SHA-256 of file with expectedSHA, then
// moves the file back to its start.
func verifyArchiveChecksum(file *os.File, expectedSHA string) error {
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return err
	}
	if hex.EncodeToString(hasher.Sum(nil)) != strings.ToLower(expectedSHA) {
		return errors.New("task archive checksum mismatch")
	}
	_, err := file.Seek(0, io.SeekStart)
	return err
}

// archiveExtractLimits counts the entries and bytes of an unpack, to stop a
// corrupt or hostile archive.
type archiveExtractLimits struct {
	maxFiles int
	entries  int
	total    int64
}

// add counts header. It fails when the archive goes above a limit.
func (l *archiveExtractLimits) add(header *tar.Header) error {
	l.entries++
	if l.entries > l.maxFiles || header.Size < 0 || l.total+header.Size > maxArchiveBytes {
		return errors.New("archive exceeds extraction safety limits")
	}
	l.total += header.Size
	return nil
}

// extractTarZst unpacks a zstd tar stream of plain files and folders into
// the target folder. It refuses the entries that go out of the folder.
func extractTarZst(input io.Reader, destination string, maxFiles int) error {
	assert.That(maxFiles > 0, "extract needs a positive file limit")
	decoder, err := zstd.NewReader(input)
	if err != nil {
		return err
	}
	defer decoder.Close()
	tarReader := tar.NewReader(decoder)
	if mkErr := os.MkdirAll(destination, archiveDirMode); mkErr != nil {
		return mkErr
	}
	limits := archiveExtractLimits{maxFiles: maxFiles}
	header, err := tarReader.Next()
	for err == nil {
		err = limits.add(header)
		if err == nil {
			err = extractTarEntry(tarReader, header, destination)
		}
		if err == nil {
			header, err = tarReader.Next()
		}
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// archiveEntryTarget gives the path in the target folder of the archive
// entry name. It fails when the path goes out of the folder.
func archiveEntryTarget(destination, name string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(name))
	if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	target := filepath.Join(destination, clean)
	if relative, err := filepath.Rel(destination, target); err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("unsafe archive target %q", name)
	}
	return target, nil
}

// extractTarEntry writes one archive entry into the target folder. The tar reader
// changes the old TypeRegA entries to TypeReg or TypeDir.
func extractTarEntry(reader io.Reader, header *tar.Header, destination string) error {
	target, err := archiveEntryTarget(destination, header.Name)
	if err != nil {
		return err
	}
	switch header.Typeflag {
	case tar.TypeDir:
		return os.MkdirAll(target, archiveDirMode)
	case tar.TypeReg:
		if mkErr := os.MkdirAll(filepath.Dir(target), archiveDirMode); mkErr != nil {
			return mkErr
		}
		output, err := os.OpenFile(filepath.Clean(target), os.O_CREATE|os.O_EXCL|os.O_WRONLY, fs.FileMode(header.Mode&0o777))
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(output, reader, header.Size)
		return errors.Join(copyErr, output.Close())
	default:
		return fmt.Errorf("unsupported archive entry type %d", header.Typeflag)
	}
}
