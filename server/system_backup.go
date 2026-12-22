package server

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"

	pgdb "github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// One-click backup and restore, to move the data to a new host.
//
// A backup package is a tar.zst with this layout:
//
//	db/<table>.copy   COPY text data of each PostgreSQL table (large tables are split into parts suffixed .000001…)
//	files/<rel>       the data directory (task workspaces, sessions, traffic, evidence, archive packages, MITM CA…)
//	skills/<name>/…   skill directories
//	manifest.json     written last: table structure, parts and row counts, source data directory, list of top-level entries
//
// A restore has two steps. First, the server unpacks the upload into
// <data>/.restore-pending, checks it against the current schema and asks for a
// restart. Then, on the next start, ApplyPendingRestore replaces the data before
// a component opens it. At that time, the agents, the traffic proxy and the
// SQLite index did not touch the data directory yet, so the swap is safe. One
// transaction replaces the full database. If the restore fails, the original
// data stays the same.

const (
	backupFormat        = 1
	backupManifestName  = "manifest.json"
	backupPendingDir    = ".restore-pending"
	backupUploadPrefix  = ".restore-upload-"
	backupPreviousDir   = ".restore-previous"
	backupFailedDir     = ".restore-failed"
	backupDBDoneMarker  = ".db-restored"
	backupRestoreIDFile = ".restore-id"
	backupMaxFiles      = 20_000_000
	backupTrafficIndex  = "traffic/_index" // live SQLite; exported via SnapshotIndex
)

// backupCopyChunkBytes is the maximum size of each DB COPY tar entry in the
// stream. So large tables send compressed bytes to the client at regular
// intervals, with no temporary disk files and no proxy timeouts.
var backupCopyChunkBytes = 8 << 20

// backupSkippedPath tells if the data-dir path (slash form, relative) holds
// temporary staging state and not data. The walk also skips top-level dot entries.
func backupSkippedPath(relative string) bool {
	switch relative {
	case "traffic/_delete_staging", "archives/tasks/.staging", "archives/tasks/.restore", "evidence/.staging", "traffic/_index/.snapshot":
		return true
	}
	return false
}

type backupTableEntry struct {
	pgdb.BackupTable
	Parts int `json:"parts,omitempty"`
}

type backupManifest struct {
	Format    int                `json:"format"`
	Version   string             `json:"version"`
	CreatedAt time.Time          `json:"created_at"`
	DataDir   string             `json:"data_dir"`
	Separator string             `json:"separator"`
	Tables    []backupTableEntry `json:"tables"`
	Entries   []string           `json:"entries"`
	Skills    []string           `json:"skills"`
}

// backupMu lets only one export or restore upload run at a time. Two restores
// at the same time can corrupt the pending directory. An operator never wants
// an export at the same time as a restore upload.
var backupMu sync.Mutex

// BackupRestoreResult is the outcome of the boot-time restore, reported to the
// UI after the restart that applied it.
type BackupRestoreResult struct {
	ID      string    `json:"id,omitempty"`
	Applied bool      `json:"applied"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
	Source  string    `json:"source_version,omitempty"`
	Created time.Time `json:"backup_created_at,omitempty"`
}

// bootRestore holds the result of the restore at boot, for the status endpoint.
var bootRestore atomic.Pointer[BackupRestoreResult]

// SetBootRestoreResult keeps the result of ApplyPendingRestore. Main calls it
// one time.
func SetBootRestoreResult(result *BackupRestoreResult) {
	bootRestore.Store(result)
}

func bootRestoreResult() *BackupRestoreResult {
	return bootRestore.Load()
}

// GET /api/system/backup/status
func (s *Server) backupStatus(w http.ResponseWriter, _ *http.Request) {
	_, err := os.Stat(filepath.Join(s.m.dir, backupPendingDir))
	writeJSON(w, 200, map[string]any{"pending": err == nil, "last_restore": bootRestoreResult()})
}

// GET|HEAD /api/system/backup/export streams the backup package. Errors after
// the first byte abort the connection so a partial file never looks complete.
func (s *Server) backupExport(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	if !backupMu.TryLock() {
		w.Header().Set("X-Lantern-Error-Code", "backup_busy")
		writeProductError(w, 409, "backup_busy", "a backup or restore is already in progress", nil)
		return
	}
	defer backupMu.Unlock()
	active, err := s.m.pg.CountActiveTasks(r.Context())
	if err != nil {
		log.Printf("[backup] failed to check for running tasks: %v", err)
		writeProductError(w, 500, "data_unavailable", "failed to check for running tasks", nil)
		return
	}
	if active > 0 {
		w.Header().Set("X-Lantern-Error-Code", "backup_active_tasks")
		writeProductError(w, 409, "backup_active_tasks", "there are running or queued tasks that are not paused; pause them or wait for them to finish before downloading a backup", map[string]any{"count": active})
		return
	}
	name := "lantern-backup-" + time.Now().Format("20060102-150405") + ".tar.zst"
	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	setFileDisposition(w, "attachment", name)
	if r.Method == http.MethodHead {
		return
	}
	started := time.Now()
	if err := s.writeBackup(r.Context(), w); err != nil {
		log.Printf("[backup] export failed: %v", err)
		panic(http.ErrAbortHandler)
	}
	log.Printf("[backup] exported backup %s (%s)", name, time.Since(started).Round(time.Millisecond))
}

func (s *Server) writeBackup(ctx context.Context, out io.Writer) error {
	encoder, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderCRC(true))
	if err != nil {
		return err
	}
	var flusher http.Flusher
	if f, ok := out.(http.Flusher); ok {
		flusher = f
	}
	tw := tar.NewWriter(encoder)
	manifest := backupManifest{
		Format: backupFormat, Version: BuildVersion, CreatedAt: time.Now().UTC(),
		DataDir: s.m.dir, Separator: string(filepath.Separator), Entries: []string{}, Skills: []string{},
	}
	chunkMax := backupCopyChunkBytes
	if chunkMax <= 0 {
		chunkMax = 8 << 20
	}
	emitter := &backupStreamEmitter{
		tw:       tw,
		encoder:  encoder,
		flusher:  flusher,
		manifest: &manifest,
		chunkMax: chunkMax,
	}
	if dumpErr := s.m.pg.DumpTables(ctx, emitter); dumpErr != nil {
		return dumpErr
	}
	snapshotTaken, err := s.writeTrafficSnapshot(ctx, tw, encoder, flusher)
	if err != nil {
		return err
	}
	if err := s.writeBackupData(tw, &manifest, snapshotTaken); err != nil {
		return err
	}
	if err := s.writeBackupSkills(tw, &manifest); err != nil {
		return err
	}
	return writeBackupManifest(tw, encoder, &manifest)
}

// writeTrafficSnapshot adds a copy of the live traffic index to the package. It
// returns false when the server has no traffic store.
func (s *Server) writeTrafficSnapshot(ctx context.Context, tw *tar.Writer, encoder *zstd.Encoder, flusher http.Flusher) (bool, error) {
	tr := s.m.Traffic()
	if tr == nil {
		return false, nil
	}
	spool, err := os.MkdirTemp(s.m.dir, ".backup-")
	if err != nil {
		return false, err
	}
	defer removeBackupTemp(spool)
	snapshot := filepath.Join(spool, "index.sqlite")
	if err := tr.SnapshotIndex(ctx, snapshot); err != nil {
		return false, fmt.Errorf("snapshot traffic index: %w", err)
	}
	if err := addBackupFile(tw, snapshot, "files/"+backupTrafficIndex+"/index.sqlite"); err != nil {
		return false, err
	}
	if err := encoder.Flush(); err != nil {
		return false, err
	}
	if flusher != nil {
		flusher.Flush()
	}
	return true, nil
}

// writeBackupData adds the data directory to the package. With snapshotTaken,
// it skips the live traffic index, because the package has its snapshot.
func (s *Server) writeBackupData(tw *tar.Writer, manifest *backupManifest, snapshotTaken bool) (err error) {
	dataRoot, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := dataRoot.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return walkBackupTree(s.m.dir, &backupDataVisitor{tw: tw, root: dataRoot, manifest: manifest, skipIndex: snapshotTaken})
}

// writeBackupSkills adds the skill directories to the package. It adds nothing
// when the skill directory does not exist.
func (s *Server) writeBackupSkills(tw *tar.Writer, manifest *backupManifest) (err error) {
	if s.skillDir == "" {
		return nil
	}
	skillRoot, err := os.OpenRoot(s.skillDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := skillRoot.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	err = walkBackupTree(s.skillDir, &backupSkillVisitor{tw: tw, root: skillRoot, manifest: manifest})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// writeBackupManifest writes the manifest as the last entry and closes the tar
// and zstd streams.
func writeBackupManifest(tw *tar.Writer, encoder *zstd.Encoder, manifest *backupManifest) error {
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: backupManifestName, Mode: archiveFileMode, Size: int64(len(raw)), ModTime: manifest.CreatedAt, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	if _, err := tw.Write(raw); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return encoder.Close()
}

// removeBackupTemp removes a temporary backup path and logs a failure.
func removeBackupTemp(path string) {
	if err := os.RemoveAll(path); err != nil {
		log.Printf("[backup] remove %s: %v", path, err)
	}
}

func backupTableCopyPath(table string, part int) string {
	if part == 0 {
		return "db/" + table + ".copy"
	}
	return fmt.Sprintf("db/%s.copy.%06d", table, part)
}

func backupTablesOnly(entries []backupTableEntry) []pgdb.BackupTable {
	tables := make([]pgdb.BackupTable, len(entries))
	for i, entry := range entries {
		tables[i] = entry.BackupTable
	}
	return tables
}

type copyChunkWriter struct {
	tw       *tar.Writer
	encoder  *zstd.Encoder
	flusher  http.Flusher
	table    string
	modTime  time.Time
	buf      []byte
	chunkMax int
	parts    int
}

func (w *copyChunkWriter) Write(p []byte) (int, error) {
	assert.That(w.chunkMax > 0, "backup copy chunk size must be positive")
	total := len(p)
	for len(p) > 0 {
		space := w.chunkMax - len(w.buf)
		n := min(space, len(p))
		w.buf = append(w.buf, p[:n]...)
		p = p[n:]
		if len(w.buf) == w.chunkMax {
			if err := w.flushChunk(); err != nil {
				return total - len(p), err
			}
		}
	}
	return total, nil
}

func (w *copyChunkWriter) finish() (int, error) {
	if len(w.buf) > 0 || w.parts == 0 {
		if err := w.flushChunk(); err != nil {
			return w.parts, err
		}
	}
	return w.parts, nil
}

func (w *copyChunkWriter) flushChunk() error {
	header := &tar.Header{
		Name:     backupTableCopyPath(w.table, w.parts),
		Mode:     archiveFileMode,
		Size:     int64(len(w.buf)),
		ModTime:  w.modTime,
		Typeflag: tar.TypeReg,
	}
	if err := w.tw.WriteHeader(header); err != nil {
		return err
	}
	if len(w.buf) > 0 {
		if _, err := w.tw.Write(w.buf); err != nil {
			return err
		}
	}
	w.buf = w.buf[:0]
	w.parts++
	if err := w.encoder.Flush(); err != nil {
		return err
	}
	if w.flusher != nil {
		w.flusher.Flush()
	}
	return nil
}

// backupVisitor picks the entries of a backup walk. visit returns false to skip
// an entry and its subtree.
type backupVisitor interface {
	visit(relative string, info fs.FileInfo) (bool, error)
}

// backupDataVisitor adds the entries of the data directory to the package, and
// lists the top-level entries in the manifest.
type backupDataVisitor struct {
	tw        *tar.Writer
	root      *os.Root
	manifest  *backupManifest
	skipIndex bool
}

func (v *backupDataVisitor) visit(relative string, info fs.FileInfo) (bool, error) {
	if !strings.Contains(relative, "/") {
		if strings.HasPrefix(relative, ".") {
			return false, nil
		}
		v.manifest.Entries = append(v.manifest.Entries, relative)
	}
	if backupSkippedPath(relative) || (v.skipIndex && relative == backupTrafficIndex) {
		return false, nil
	}
	return true, addBackupEntryFromRoot(v.tw, v.root, relative, "files/"+relative, info)
}

// backupSkillVisitor adds the skill directories to the package, and lists the
// top-level skill names in the manifest.
type backupSkillVisitor struct {
	tw       *tar.Writer
	root     *os.Root
	manifest *backupManifest
}

func (v *backupSkillVisitor) visit(relative string, info fs.FileInfo) (bool, error) {
	if strings.HasPrefix(relative, ".") {
		return false, nil
	}
	if !strings.Contains(relative, "/") {
		if !info.IsDir() {
			return false, nil
		}
		v.manifest.Skills = append(v.manifest.Skills, relative)
	}
	return true, addBackupEntryFromRoot(v.tw, v.root, relative, "skills/"+relative, info)
}

// walkBackupTree visits the descendants of root in lexical order with
// slash-form relative paths. It skips symlinks, because the package format
// holds only files and directories.
func walkBackupTree(root string, visitor backupVisitor) error {
	w := backupWalk{root: root, visitor: visitor}
	return filepath.WalkDir(root, w.step)
}

// backupWalk holds the state of one walkBackupTree call.
type backupWalk struct {
	root    string
	visitor backupVisitor
}

func (w backupWalk) step(current string, entry fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		if current != w.root && errors.Is(walkErr, fs.ErrNotExist) {
			return nil // An agent removed it during the walk.
		}
		return walkErr
	}
	relative, err := filepath.Rel(w.root, current)
	if err != nil || relative == "." {
		return err
	}
	if entry.Type()&fs.ModeSymlink != 0 {
		log.Printf("[backup] ignoring symlink: %s", current)
		return nil
	}
	info, err := entry.Info()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil
	}
	keep, err := w.visitor.visit(filepath.ToSlash(relative), info)
	if err != nil {
		return err
	}
	if !keep && info.IsDir() {
		return filepath.SkipDir
	}
	return nil
}

func addBackupFile(tw *tar.Writer, path, name string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return addBackupEntry(tw, path, name, info)
}

func addBackupEntryFromRoot(tw *tar.Writer, root *os.Root, rel, name string, info fs.FileInfo) (err error) {
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	header.Name = name
	header.Uname, header.Gname = "", ""
	if info.IsDir() {
		header.Name += "/"
		return tw.WriteHeader(header)
	}
	// Open through os.Root to prevent symlink-swap TOCTOU escapes (GHSA-mq67-2pqw-xhc6).
	input, err := root.Open(filepath.FromSlash(rel))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // Something removed the file after the listing.
	}
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := input.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	openedInfo, err := input.Stat()
	if err != nil {
		return err
	}
	if !openedInfo.Mode().IsRegular() {
		return nil
	}
	header.Size = openedInfo.Size()
	if headerErr := tw.WriteHeader(header); headerErr != nil {
		return headerErr
	}
	_, err = io.CopyN(tw, input, header.Size)
	return err
}

func addBackupEntry(tw *tar.Writer, path, name string, info fs.FileInfo) (err error) {
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	header.Name = name
	header.Uname, header.Gname = "", ""
	if info.IsDir() {
		header.Name += "/"
		return tw.WriteHeader(header)
	}
	input, err := os.Open(filepath.Clean(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // Something removed the file after the listing.
	}
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := input.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	if err := tw.WriteHeader(header); err != nil {
		return err
	}
	// Copy exactly the size from stat. If something appends to the file now,
	// the copy stops at that size and does not overflow its tar entry.
	if _, err := io.CopyN(tw, input, header.Size); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

// POST /api/system/backup/restore — body is the raw .tar.zst package.
func (s *Server) backupRestore(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	if !backupMu.TryLock() {
		writeProductError(w, 409, "backup_busy", "a backup or restore is already in progress", nil)
		return
	}
	defer backupMu.Unlock()
	manifest, restoreID, err := s.stageBackupUpload(r.Context(), r.Body)
	if err != nil {
		log.Printf("[backup] restore package validation failed: %v", err)
		writeProductError(w, 400, "backup_invalid", "invalid backup package: "+err.Error(), map[string]any{"message": err.Error()})
		return
	}
	log.Printf("[backup] backup received (version %s, created at %s); restarting to finish the restore", manifest.Version, manifest.CreatedAt.Format(time.RFC3339))
	writeJSON(w, 202, map[string]any{"ok": true, "restore_id": restoreID, "version": manifest.Version, "created_at": manifest.CreatedAt})
	go func() {
		time.Sleep(500 * time.Millisecond)
		s.requestRestart()
	}()
}

func newBackupRestoreID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return hex.EncodeToString(raw[:])
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func (s *Server) stageBackupUpload(ctx context.Context, body io.Reader) (*backupManifest, string, error) {
	upload, err := os.MkdirTemp(s.m.dir, backupUploadPrefix)
	if err != nil {
		return nil, "", err
	}
	staged := false
	defer func() {
		if !staged {
			removeBackupTemp(upload)
		}
	}()
	if unpackErr := extractTarZst(body, upload, backupMaxFiles); unpackErr != nil {
		return nil, "", fmt.Errorf("unpack failed: %w", unpackErr)
	}
	manifest, err := readBackupManifest(upload)
	if err != nil {
		return nil, "", err
	}
	if err := s.m.pg.CheckRestoreTables(ctx, backupTablesOnly(manifest.Tables)); err != nil {
		return nil, "", err
	}
	restoreID := newBackupRestoreID()
	if err := os.WriteFile(filepath.Join(upload, backupRestoreIDFile), []byte(restoreID), archiveFileMode); err != nil {
		return nil, "", err
	}
	if err := s.writeStagedHMAC(upload); err != nil {
		return nil, "", err
	}
	if err := swapPendingDir(upload, filepath.Join(s.m.dir, backupPendingDir)); err != nil {
		return nil, "", err
	}
	staged = true
	return manifest, restoreID, nil
}

// writeStagedHMAC writes the HMAC of the staged manifest, when the server has a
// key directory and a signing key.
func (s *Server) writeStagedHMAC(upload string) error {
	if s.keyDir == "" || len(s.jwtKey) == 0 {
		return nil
	}
	rawManifest, err := os.ReadFile(filepath.Clean(filepath.Join(upload, backupManifestName)))
	if err != nil {
		return fmt.Errorf("read staged manifest for HMAC: %w", err)
	}
	if err := WriteRestoreHMAC(s.keyDir, s.jwtKey, rawManifest); err != nil {
		return fmt.Errorf("write restore HMAC: %w", err)
	}
	return nil
}

// swapPendingDir moves upload to pending. First it moves an older pending
// package to the side. If the move of upload fails, it puts the older package
// back. After success, it removes the older package.
func swapPendingDir(upload, pending string) error {
	oldPending := upload + "-old"
	hadPending := false
	_, err := os.Lstat(pending)
	switch {
	case err == nil:
		if moveErr := os.Rename(pending, oldPending); moveErr != nil {
			return moveErr
		}
		hadPending = true
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := os.Rename(upload, pending); err != nil {
		if hadPending {
			if undoErr := os.Rename(oldPending, pending); undoErr != nil {
				log.Printf("[backup] put back the old pending restore: %v", undoErr)
			}
		}
		return err
	}
	if hadPending {
		removeBackupTemp(oldPending)
	}
	return nil
}

// readBackupManifest loads and checks the manifest of an unpacked package. Each
// name in it must be one local path element that exists. So a crafted
// manifest cannot point the restore outside the package.
func readBackupManifest(root string) (*backupManifest, error) {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(root, backupManifestName)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("manifest.json is missing (not a Lantern backup package, or the file is incomplete)")
	}
	if err != nil {
		return nil, err
	}
	var manifest backupManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("malformed manifest.json: %w", err)
	}
	if manifest.Format < 1 || manifest.Format > backupFormat {
		return nil, fmt.Errorf("unsupported backup format version %d (the backup may come from a newer Lantern version)", manifest.Format)
	}
	if len(manifest.Tables) == 0 {
		return nil, errors.New("the backup contains no database tables")
	}
	if err := checkBackupTables(root, manifest.Tables); err != nil {
		return nil, err
	}
	if err := checkBackupNames("entry", manifest.Entries); err != nil {
		return nil, err
	}
	if err := checkBackupNames("skill", manifest.Skills); err != nil {
		return nil, err
	}
	return &manifest, nil
}

// checkBackupTables checks the name and part count of each table, and that each
// part file is in the package at root.
func checkBackupTables(root string, tables []backupTableEntry) error {
	for _, table := range tables {
		if !singleElement(table.Name) || len(table.Columns) == 0 {
			return fmt.Errorf("invalid backup table name: %q", table.Name)
		}
		parts := max(table.Parts, 1)
		if table.Parts < 0 || parts > backupMaxFiles {
			return fmt.Errorf("invalid part count for backup table %s: %d", table.Name, table.Parts)
		}
		for part := range parts {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(backupTableCopyPath(table.Name, part)))); err != nil {
				return fmt.Errorf("data for table %s is missing", table.Name)
			}
		}
	}
	return nil
}

// checkBackupNames checks that each name is one path element that does not
// start with a dot. kind names the list in the error.
func checkBackupNames(kind string, names []string) error {
	for _, name := range names {
		if !singleElement(name) || strings.HasPrefix(name, ".") {
			return fmt.Errorf("invalid backup %s name: %q", kind, name)
		}
	}
	return nil
}

func singleElement(name string) bool {
	return name != "" && filepath.IsLocal(name) && !strings.ContainsAny(name, `/\`)
}

// ApplyPendingRestore installs a backup staged by the restore endpoint without
// HMAC verification (retained for unit tests without a key directory).
func ApplyPendingRestore(dataDir, skillDir string) (*BackupRestoreResult, error) {
	return ApplyPendingRestoreSigned(dataDir, skillDir, "")
}

// ApplyPendingRestoreSigned checks the staged restore manifest against the HMAC
// in keyDir, if keyDir is not empty. Then it applies the backup.
func ApplyPendingRestoreSigned(dataDir, skillDir, keyDir string) (*BackupRestoreResult, error) {
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	pending := filepath.Join(dataDir, backupPendingDir)
	previous := filepath.Join(dataDir, backupPreviousDir)
	if _, err := os.Stat(pending); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			removeBackupTemp(previous) // A restore stopped during the cleanup and left this.
		}
		cleanBackupUploads(dataDir)
		return nil, nil
	}
	cleanBackupUploads(dataDir)
	result := &BackupRestoreResult{At: time.Now()}
	if rawID, err := os.ReadFile(filepath.Clean(filepath.Join(pending, backupRestoreIDFile))); err == nil {
		result.ID = strings.TrimSpace(string(rawID))
	}
	manifest, err := restorePendingDatabase(pending, dataDir, keyDir, result)
	if err != nil {
		failPendingRestore(dataDir, pending, result, err)
		return result, nil
	}
	if err := installBackupFiles(pending, dataDir, skillDir, manifest); err != nil {
		// The database restore is complete. Do not start the engine on files that
		// are only partly installed. The error makes main exit with a non-zero
		// code, so the supervisor tries again.
		result.Error = "the database was restored, but replacing the files failed (it will continue on the next start): " + err.Error()
		log.Printf("[backup] %s", result.Error)
		return result, err
	}
	return finishPendingRestore(pending, previous, keyDir, result)
}

// restorePendingDatabase checks the HMAC (when keyDir is not empty) and the manifest
// of the pending package, and then restores its database.
func restorePendingDatabase(pending, dataDir, keyDir string, result *BackupRestoreResult) (*backupManifest, error) {
	if strings.TrimSpace(keyDir) != "" {
		if err := verifyPendingRestoreHMAC(pending, keyDir); err != nil {
			return nil, err
		}
	}
	manifest, err := readBackupManifest(pending)
	if err != nil {
		return nil, err
	}
	result.Source, result.Created = manifest.Version, manifest.CreatedAt
	log.Printf("[backup] starting backup restore (version %s, created at %s)", manifest.Version, manifest.CreatedAt.Format(time.RFC3339))
	return manifest, restoreBackupDatabase(pending, dataDir, manifest)
}

// failPendingRestore records cause in result and moves the pending package to
// the failed directory. If that move fails, it removes the package.
func failPendingRestore(dataDir, pending string, result *BackupRestoreResult, cause error) {
	result.Error = cause.Error()
	log.Printf("[backup] restore failed; current data left unchanged: %v", cause)
	failed := filepath.Join(dataDir, backupFailedDir)
	removeBackupTemp(failed)
	if renameErr := os.Rename(pending, failed); renameErr != nil {
		log.Printf("[backup] could not move the failed restore package away; deleting it: %v", renameErr)
		removeBackupTemp(pending)
	}
}

// finishPendingRestore removes the old data, the pending package and the
// restore HMAC after a restore that is complete.
func finishPendingRestore(pending, previous, keyDir string, result *BackupRestoreResult) (*BackupRestoreResult, error) {
	if err := os.RemoveAll(previous); err != nil {
		log.Printf("[backup] failed to clean up old data: %v", err)
	}
	if err := os.RemoveAll(pending); err != nil {
		result.Error = "the restore finished, but cleaning up the staging directory failed: " + err.Error()
		log.Printf("[backup] %s", result.Error)
		return result, err
	}
	if strings.TrimSpace(keyDir) != "" {
		if err := os.Remove(filepath.Join(keyDir, restoreHMACFileName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("[backup] remove the restore HMAC: %v", err)
		}
	}
	result.Applied = true
	log.Printf("[backup] backup restore complete")
	return result, nil
}

func verifyPendingRestoreHMAC(pending, keyDir string) error {
	keyRaw, err := os.ReadFile(filepath.Clean(filepath.Join(keyDir, jwtKeyFilename)))
	if err != nil {
		return fmt.Errorf("read signing key for restore verification: %w", err)
	}
	key := []byte(strings.TrimSpace(string(keyRaw)))
	rawManifest, err := os.ReadFile(filepath.Clean(filepath.Join(pending, backupManifestName)))
	if err != nil {
		return fmt.Errorf("read pending restore manifest: %w", err)
	}
	return VerifyRestoreHMAC(keyDir, key, rawManifest)
}

func cleanBackupUploads(dataDir string) {
	entries, err := os.ReadDir(dataDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("[backup] list the data directory for old uploads: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), backupUploadPrefix) || strings.HasPrefix(entry.Name(), ".backup-") {
			removeBackupTemp(filepath.Join(dataDir, entry.Name()))
		}
	}
}

func restoreBackupDatabase(pending, dataDir string, manifest *backupManifest) (err error) {
	marker := filepath.Join(pending, backupDBDoneMarker)
	if _, statErr := os.Stat(marker); statErr == nil {
		return nil
	}
	dsn, _, err := pgdb.DSN()
	if err != nil {
		return err
	}
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := pg.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	// Created outside schema.sql; a fresh target database does not have them yet.
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		return err
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		return err
	}
	tables := make([]pgdb.RestoreTable, len(manifest.Tables))
	for i, table := range manifest.Tables {
		name, parts := table.Name, max(table.Parts, 1)
		tables[i] = pgdb.RestoreTable{
			BackupTable: table.BackupTable,
			Opener:      backupTablePartsOpener{pending: pending, name: name, parts: parts},
		}
	}
	ctx := context.Background()
	move := pgdb.PathPrefixMove{From: manifest.DataDir, FromSeparator: manifest.Separator, To: dataDir, ToSeparator: string(filepath.Separator)}
	if err := pg.RestoreTables(ctx, tables, move); err != nil {
		return err
	}
	clearStalePythonInterp(ctx, pg)
	return writeArchiveJournal(marker, map[string]any{"at": time.Now()})
}

// clearStalePythonInterp removes the python interpreter setting when its path
// is not on this host. An interpreter path from the old host can break custom
// tools. The next start then finds the local interpreter again.
func clearStalePythonInterp(ctx context.Context, pg *pgdb.DB) {
	value, ok, err := pg.GetSetting(settingPythonInterp)
	if err != nil {
		log.Printf("[backup] read the python interpreter setting: %v", err)
	}
	if !ok || strings.TrimSpace(value) == "" {
		return
	}
	if _, statErr := os.Stat(strings.TrimSpace(value)); statErr == nil {
		return
	}
	if _, err := pg.ExecContext(ctx, `DELETE FROM settings WHERE key=$1`, settingPythonInterp); err != nil {
		log.Printf("[backup] failed to clear the stale python interpreter setting: %v", err)
	}
}

func openBackupTableParts(pending, table string, parts int) (io.ReadCloser, error) {
	if parts <= 1 {
		return os.Open(filepath.Clean(filepath.Join(pending, filepath.FromSlash(backupTableCopyPath(table, 0)))))
	}
	paths := make([]string, parts)
	for i := range parts {
		paths[i] = filepath.Join(pending, filepath.FromSlash(backupTableCopyPath(table, i)))
	}
	return &multiFileReader{paths: paths}, nil
}

type multiFileReader struct {
	paths   []string
	index   int
	current *os.File
}

func (r *multiFileReader) Read(p []byte) (int, error) {
	for r.current != nil || r.index < len(r.paths) {
		if r.current == nil {
			f, err := os.Open(r.paths[r.index])
			if err != nil {
				return 0, err
			}
			r.current = f
			r.index++
		}
		n, err := r.current.Read(p)
		if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			if errors.Is(err, io.EOF) {
				closeErr := r.current.Close()
				r.current = nil
				return n, closeErr
			}
			return n, err
		}
		if closeErr := r.current.Close(); closeErr != nil {
			r.current = nil
			return 0, closeErr
		}
		r.current = nil
	}
	return 0, io.EOF
}

func (r *multiFileReader) Close() error {
	if r.current != nil {
		err := r.current.Close()
		r.current = nil
		return err
	}
	return nil
}

func installBackupFiles(pending, dataDir, skillDir string, manifest *backupManifest) error {
	previous := filepath.Join(dataDir, backupPreviousDir)
	if err := os.MkdirAll(previous, archiveDirMode); err != nil {
		return err
	}
	if err := moveAsideUnlisted(dataDir, previous, manifest.Entries); err != nil {
		return err
	}
	if err := installBackupEntries(pending, dataDir, previous, manifest.Entries); err != nil {
		return err
	}
	return installBackupSkills(pending, skillDir, manifest.Skills)
}

// moveAsideUnlisted moves each top-level entry of dataDir that is not in
// entries and does not start with a dot to previous.
func moveAsideUnlisted(dataDir, previous string, entries []string) error {
	keep := make(map[string]bool, len(entries))
	for _, name := range entries {
		keep[name] = true
	}
	current, err := os.ReadDir(dataDir)
	if err != nil {
		return err
	}
	for _, entry := range current {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || keep[name] {
			continue
		}
		if err := moveAside(filepath.Join(dataDir, name), filepath.Join(previous, name)); err != nil {
			return err
		}
	}
	return nil
}

// installBackupEntries moves each top-level entry of the package into dataDir.
// It first moves an entry with the same name to previous.
func installBackupEntries(pending, dataDir, previous string, entries []string) error {
	for _, name := range entries {
		source := filepath.Join(pending, "files", name)
		_, err := os.Lstat(source)
		if errors.Is(err, fs.ErrNotExist) {
			continue // A start that stopped before installed it already.
		}
		if err != nil {
			return err
		}
		destination := filepath.Join(dataDir, name)
		if _, statErr := os.Lstat(destination); statErr == nil {
			if err := moveAside(destination, filepath.Join(previous, name)); err != nil {
				return err
			}
		}
		if err := os.Rename(source, destination); err != nil {
			return err
		}
	}
	return nil
}

// installBackupSkills moves each skill of the package into skillDir. It copies
// the skill when the move fails.
func installBackupSkills(pending, skillDir string, skills []string) error {
	if skillDir == "" {
		return nil
	}
	if err := os.MkdirAll(skillDir, skillSubdirMode); err != nil {
		return err
	}
	// Keep the skills that are already here. Built-in skills come with this
	// build, and the copy of an older backup must not replace them.
	for _, name := range skills {
		source := filepath.Join(pending, "skills", name)
		destination := filepath.Join(skillDir, name)
		if _, err := os.Lstat(source); err != nil {
			continue
		}
		if _, err := os.Lstat(destination); err == nil {
			continue
		}
		if renameErr := os.Rename(source, destination); renameErr != nil {
			if err := copyBackupTree(source, destination); err != nil {
				return fmt.Errorf("install skill %s: %w", name, err)
			}
		}
	}
	return nil
}

func moveAside(source, destination string) error {
	if _, err := os.Lstat(destination); err == nil {
		if err := os.RemoveAll(destination); err != nil {
			return err
		}
	}
	return os.Rename(source, destination)
}

// copyBackupTree is the fallback when the skill directory sits on another
// filesystem than the data directory (a Docker bind mount), where rename fails.
func copyBackupTree(source, destination string) error {
	temporary := destination + ".restore-tmp"
	removeBackupTemp(temporary)
	err := filepath.WalkDir(source, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, current)
		if err != nil {
			return err
		}
		target := filepath.Join(temporary, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, skillSubdirMode)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		return copyBackupFile(current, target, info.Mode().Perm())
	})
	if err != nil {
		removeBackupTemp(temporary)
		return err
	}
	return os.Rename(temporary, destination)
}

// copyBackupFile copies the file source to a new file target with mode perm.
func copyBackupFile(source, target string, perm fs.FileMode) (err error) {
	input, err := os.Open(filepath.Clean(source))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := input.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	output, err := os.OpenFile(filepath.Clean(target), os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	return errors.Join(copyErr, output.Close())
}

type backupStreamEmitter struct {
	tw       *tar.Writer
	encoder  *zstd.Encoder
	flusher  http.Flusher
	manifest *backupManifest
	chunkMax int
	copyBuf  []byte
}

func (e *backupStreamEmitter) EmitTable(table pgdb.BackupTable, copier pgdb.TableCopier) error {
	cw := copyChunkWriter{
		tw:       e.tw,
		encoder:  e.encoder,
		flusher:  e.flusher,
		table:    table.Name,
		modTime:  e.manifest.CreatedAt,
		buf:      e.copyBuf[:0],
		chunkMax: e.chunkMax,
	}
	rows, copyErr := copier.CopyTo(&cw)
	if copyErr != nil {
		return copyErr
	}
	parts, err := cw.finish()
	if err != nil {
		return err
	}
	e.copyBuf = cw.buf[:0]
	table.Rows = rows
	entry := backupTableEntry{BackupTable: table}
	if parts > 1 {
		entry.Parts = parts
	}
	e.manifest.Tables = append(e.manifest.Tables, entry)
	return nil
}

type backupTablePartsOpener struct {
	pending string
	name    string
	parts   int
}

func (o backupTablePartsOpener) Open() (io.ReadCloser, error) {
	return openBackupTableParts(o.pending, o.name, o.parts)
}
