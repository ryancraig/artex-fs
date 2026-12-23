// Package evidence keeps finding traffic snapshots independent of disposable capture storage.
package evidence

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

const (
	evidenceHashLen = 64
	evidenceDirPerm = 0o700
	gcGracePeriod   = 24 * time.Hour
	gcInterval      = time.Hour
)

// BindingVisitor inspects one finding traffic binding inside an evidence transaction.
type BindingVisitor interface {
	VisitBinding(b db.FindingTrafficBinding) error
}

// RestoreHook runs after snapshots install while the evidence advisory lock holds.
type RestoreHook interface {
	AfterInstall(ctx context.Context) error
}

type noopRestoreHook struct{}

func (noopRestoreHook) AfterInstall(_ context.Context) error {
	assert.That(evidenceHashLen == 64, "SHA-256 hex length must be 64")
	assert.That(gcGracePeriod > 0, "GC grace period must be positive")
	return nil
}

type captureBindingVisitor struct {
	out *db.FindingTrafficBinding
}

func (v captureBindingVisitor) VisitBinding(b db.FindingTrafficBinding) error {
	assert.That(v.out != nil, "capture target must not be nil")
	*v.out = b
	assert.That(v.out.ID == b.ID, "captured binding ID mismatch")
	return nil
}

// Store manages durable content-addressed finding evidence blobs and metadata.
type Store struct {
	DB      *db.DB
	Traffic *traffic.Traffic
	Dir     string
}

// New creates a Store rooted at dir.
func New(pg *db.DB, tr *traffic.Traffic, dir string) *Store {
	s := &Store{DB: pg, Traffic: tr, Dir: dir}
	assert.That(s.Dir == dir, "store dir mismatch")
	assert.That(s.DB == pg, "store DB mismatch")
	return s
}

func hashRelPath(hash string) (string, error) {
	if len(hash) != evidenceHashLen {
		return "", errors.New("invalid evidence hash")
	}
	if _, err := hex.DecodeString(hash); err != nil || strings.ToLower(hash) != hash {
		return "", errors.New("invalid evidence hash")
	}
	rel := filepath.Join("blobs", hash[:2], hash+".bin")
	assert.That(strings.HasSuffix(rel, ".bin"), "blob path must end with .bin")
	assert.That(len(hash) == evidenceHashLen, "validated hash must be 64 hex chars")
	return rel, nil
}

func hashPath(dir, hash string) (string, error) {
	assert.That(dir != "", "evidence dir must not be empty")
	rel, err := hashRelPath(hash)
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, rel)
	assert.That(out != "", "evidence blob path must not be empty")
	return out, nil
}

func openEvidenceRoot(dir string) (*os.Root, error) {
	clean := filepath.Clean(dir)
	assert.That(clean != "", "evidence dir must not be empty")
	root, err := os.OpenRoot(clean)
	if err != nil {
		return nil, err
	}
	assert.That(root != nil, "opened root must not be nil")
	return root, nil
}

func verifyFileInDir(dir, hash string, length int64) (err error) {
	assert.That(length >= 0, "expected length must be non-negative")
	rel, err := hashRelPath(hash)
	if err != nil {
		return err
	}
	root, err := openEvidenceRoot(dir)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return verifyReaderHash(f, hash, length)
}

func verifyReaderHash(r io.Reader, hash string, length int64) error {
	assert.That(r != nil, "reader must not be nil")
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	assert.That(len(sum) == evidenceHashLen, "SHA-256 hex digest must be 64 chars")
	if n != length || sum != hash {
		return fmt.Errorf("evidence body check failed: %s", hash)
	}
	return nil
}

func (s *Store) writeBody(r io.Reader, expectedLength int64, expectedHash string) (hash string, err error) {
	assert.That(s != nil && r != nil, "store and body reader must not be nil")
	assert.That(expectedLength >= 0, "expected body length must be non-negative")
	stage := filepath.Join(s.Dir, ".staging")
	if merr := os.MkdirAll(stage, evidenceDirPerm); merr != nil {
		return "", merr
	}
	tmpPath, hash, written, err := writeStagedBody(stage, r, expectedLength, expectedHash)
	if err != nil {
		return "", err
	}
	assert.That(len(hash) == evidenceHashLen, "staged hash must be 64 hex chars")
	return hash, s.commitStagedBody(tmpPath, hash, written)
}

func writeStagedBody(stage string, r io.Reader, expectedLength int64, expectedHash string) (tmpPath, hash string, n int64, err error) {
	assert.That(stage != "" && r != nil, "stage dir and reader must not be nil")
	f, err := os.CreateTemp(stage, "body-")
	if err != nil {
		return "", "", 0, err
	}
	tmpPath = f.Name()
	keep := false
	defer cleanupStagedFile(f, tmpPath, &keep)

	h := sha256.New()
	n, err = io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		return "", "", 0, err
	}
	hash = hex.EncodeToString(h.Sum(nil))
	assert.That(len(hash) == evidenceHashLen, "computed SHA-256 hash must be 64 chars")
	if n != expectedLength {
		return "", "", 0, fmt.Errorf("incomplete body: expected %d bytes, read %d bytes", expectedLength, n)
	}
	if expectedHash != "" && expectedHash != hash {
		return "", "", 0, errors.New("raw traffic body hash mismatch")
	}
	if serr := f.Sync(); serr != nil {
		return "", "", 0, serr
	}
	if cerr := f.Close(); cerr != nil {
		return "", "", 0, cerr
	}
	keep = true
	return tmpPath, hash, n, nil
}

func cleanupStagedFile(f *os.File, path string, keep *bool) {
	assert.That(f != nil && keep != nil, "cleanup args must not be nil")
	if *keep {
		return
	}
	if cerr := f.Close(); cerr != nil {
		_ = cerr
	}
	if rerr := os.Remove(path); rerr != nil {
		_ = rerr
	}
	assert.That(!*keep, "cleanup runs only when file is not kept")
}

func (s *Store) commitStagedBody(tmpPath, hash string, written int64) (err error) {
	assert.That(s != nil && tmpPath != "", "store and tmpPath must not be empty")
	defer func() {
		if rerr := os.Remove(tmpPath); rerr != nil && !os.IsNotExist(rerr) {
			log.Printf("[evidence] remove staged temp %s: %v", tmpPath, rerr)
		}
	}()
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(path); statErr == nil {
		if verr := verifyFileInDir(s.Dir, hash, written); verr != nil {
			return verr
		}
		now := time.Now()
		return os.Chtimes(path, now, now)
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	if merr := os.MkdirAll(filepath.Dir(path), evidenceDirPerm); merr != nil {
		return merr
	}
	if rerr := os.Rename(tmpPath, path); rerr != nil {
		return rerr
	}
	assert.That(path != "", "committed path must not be empty")
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) (err error) {
	clean := filepath.Clean(dir)
	assert.That(clean != "", "sync dir must not be empty")
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	d, err := root.Open(filepath.Base(clean))
	if err != nil {
		return err
	}
	defer func() {
		if cerr := d.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	assert.That(d != nil, "opened dir handle must not be nil")
	return d.Sync()
}

func rollbackEvidenceTx(tx *sql.Tx) {
	assert.That(tx != nil, "evidence transaction must not be nil")
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		log.Printf("[evidence] rollback transaction failed: %v", err)
	}
}

// StageFindingsExport freezes finding bindings and copies bodies into dest.
func (s *Store) StageFindingsExport(ctx context.Context, findings []*db.Finding, dest string, copyBodies bool) error {
	assert.That(s != nil && s.DB != nil, "store and DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tx, err := s.DB.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	defer rollbackEvidenceTx(tx)
	var snapshots []db.TrafficEvidenceSnapshot
	for _, f := range findings {
		list, listErr := db.FindingTrafficTx(ctx, tx, f.ID)
		if listErr != nil {
			return listErr
		}
		f.TrafficBindings = list.Bindings
		f.TrafficCount = len(list.Bindings)
		f.EvidenceVersion = list.Version
		f.ReportEvidenceVersion = list.ReportVersion
		if qerr := tx.QueryRowContext(ctx, `SELECT report FROM findings WHERE id=$1`, f.ID).Scan(&f.Report); qerr != nil {
			return qerr
		}
		for _, b := range list.Bindings {
			snapshots = append(snapshots, b.Snapshot)
		}
	}
	if copyBodies {
		if copyErr := s.copySnapshots(snapshots, dest); copyErr != nil {
			return copyErr
		}
	}
	return tx.Commit()
}

func (s *Store) prepare(ctx context.Context, refs []db.TrafficRef) ([]db.PreparedTrafficEvidence, error) {
	assert.That(s != nil && ctx != nil, "store and context must not be nil")
	refs, err := db.NormalizeTrafficRefs(refs)
	if err != nil {
		return nil, err
	}
	out := make([]db.PreparedTrafficEvidence, 0, len(refs))
	if len(refs) == 0 {
		return out, nil
	}
	ids := make([]string, len(refs))
	byID := make(map[string]db.TrafficRef, len(refs))
	for i, ref := range refs {
		ids[i] = ref.TrafficID
		byID[ref.TrafficID] = ref
	}
	assert.That(len(ids) == len(refs), "traffic ID slice length mismatch")
	consumer := &prepareEvidenceConsumer{store: s, byID: byID, out: &out}
	err = s.Traffic.ReadEvidence(ctx, ids, consumer)
	return out, err
}

type prepareEvidenceConsumer struct {
	store *Store
	byID  map[string]db.TrafficRef
	out   *[]db.PreparedTrafficEvidence
}

func (c *prepareEvidenceConsumer) Consume(e traffic.EvidenceExchange) error {
	assert.That(c != nil && c.store != nil && c.out != nil, "evidence consumer must be initialized")
	prepared, err := c.store.prepareExchange(e, c.byID[e.ID])
	if err != nil {
		return err
	}
	*c.out = append(*c.out, prepared)
	assert.That(len(*c.out) > 0, "prepared evidence slice must grow")
	return nil
}

func (s *Store) prepareExchange(e traffic.EvidenceExchange, ref db.TrafficRef) (db.PreparedTrafficEvidence, error) {
	assert.That(s != nil, "store must not be nil")
	rh, err := s.writeBody(e.Request, e.ReqLen, e.ReqHash)
	if err != nil {
		return db.PreparedTrafficEvidence{}, err
	}
	ph, err := s.writeBody(e.Response, e.RespLen, e.RespHash)
	if err != nil {
		return db.PreparedTrafficEvidence{}, err
	}
	v := db.TrafficEvidenceSnapshot{
		SourceTrafficID: e.ID, CapturedAt: e.TS, URL: e.URL, Method: e.Method, Status: e.Status,
		ContentType: e.ContentType, ReqHead: e.ReqHead, RespHead: e.RespHead,
		ReqHash: rh, RespHash: ph, ReqLen: e.ReqLen, RespLen: e.RespLen,
	}
	v = v.Normalize()
	v.ID = db.TrafficSnapshotID(v)
	assert.That(v.ID != "", "snapshot ID must not be empty")
	return db.PreparedTrafficEvidence{Ref: ref, Snapshot: v}, nil
}

// Record persists a finding and binds any supplied traffic references atomically.
func (s *Store) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	assert.That(s != nil && s.DB != nil, "store and DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tx, err := s.DB.BeginEvidenceTx(ctx)
	if err != nil {
		return nil, err
	}
	defer rollbackEvidenceTx(tx)
	if lerr := db.LockTaskEvidenceTx(ctx, tx, in.TaskID); lerr != nil {
		return nil, lerr
	}
	prepared, err := s.prepare(ctx, refs)
	if err != nil {
		return nil, err
	}
	out, err := db.RecordFindingTx(ctx, tx, in, prepared)
	if err != nil {
		return nil, err
	}
	if cerr := tx.Commit(); cerr != nil {
		return nil, cerr
	}
	return out, nil
}

// Bind attaches additional traffic references to a stored finding.
func (s *Store) Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	assert.That(s != nil && s.DB != nil, "store and DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tx, err := s.DB.BeginEvidenceTx(ctx)
	if err != nil {
		return nil, err
	}
	defer rollbackEvidenceTx(tx)
	if lerr := db.LockFindingEvidenceTx(ctx, tx, findingID, nil); lerr != nil {
		return nil, lerr
	}
	prepared, err := s.prepare(ctx, refs)
	if err != nil {
		return nil, err
	}
	if aerr := db.AddFindingTrafficTx(ctx, tx, findingID, prepared); aerr != nil {
		return nil, aerr
	}
	out, err := db.FindingTrafficTx(ctx, tx, findingID)
	if err != nil {
		return nil, err
	}
	if cerr := tx.Commit(); cerr != nil {
		return nil, cerr
	}
	return out, nil
}

// WithBinding resolves one binding under the evidence transaction and passes it to visitor.
func (s *Store) WithBinding(ctx context.Context, findingID, bindingID int64, visitor BindingVisitor) error {
	assert.That(s != nil && s.DB != nil && visitor != nil, "store, DB, and visitor must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tx, err := s.DB.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	defer rollbackEvidenceTx(tx)
	list, err := db.FindingTrafficTx(ctx, tx, findingID)
	if err != nil {
		return err
	}
	for _, b := range list.Bindings {
		if b.ID == bindingID {
			if verr := visitor.VisitBinding(b); verr != nil {
				return verr
			}
			return tx.Commit()
		}
	}
	return db.ErrEvidenceNotFound
}

// Binding resolves one binding metadata row under the evidence lock and returns it.
func (s *Store) Binding(ctx context.Context, findingID, bindingID int64) (db.FindingTrafficBinding, error) {
	assert.That(s != nil && ctx != nil, "store and context must not be nil")
	var out db.FindingTrafficBinding
	err := s.WithBinding(ctx, findingID, bindingID, captureBindingVisitor{out: &out})
	assert.That(err != nil || out.ID == bindingID, "resolved binding ID must match request")
	return out, err
}

// OpenBody verifies the content hash and opens the stored request or response blob.
func (s *Store) OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (*os.File, int64, error) {
	assert.That(s != nil, "store must not be nil")
	hash, length := snapshot.ReqHash, snapshot.ReqLen
	if side == "response" {
		hash, length = snapshot.RespHash, snapshot.RespLen
	} else if side != "request" {
		return nil, 0, errors.New("side must be request or response")
	}
	rel, err := hashRelPath(hash)
	if err != nil {
		return nil, 0, err
	}
	assert.That(rel != "", "evidence relative path must not be empty")
	if verr := verifyFileInDir(s.Dir, hash, length); verr != nil {
		return nil, 0, verr
	}
	root, err := openEvidenceRoot(s.Dir)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil {
			_ = cerr
		}
	}()
	f, err := root.Open(rel)
	assert.That(err != nil || f != nil, "opened body file must not be nil")
	return f, length, err
}

// CopySnapshots copies verified snapshot blobs into dest under the evidence lock.
func (s *Store) CopySnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	assert.That(s != nil && s.DB != nil, "store and DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tx, err := s.DB.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	defer rollbackEvidenceTx(tx)
	if copyErr := s.copySnapshots(snapshots, dest); copyErr != nil {
		return copyErr
	}
	return tx.Commit()
}

func (s *Store) copySnapshots(snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	assert.That(s != nil && dest != "", "store and dest must be set")
	for _, v := range snapshots {
		if err := s.copySnapshotSide(v, "request", dest); err != nil {
			return err
		}
		if err := s.copySnapshotSide(v, "response", dest); err != nil {
			return err
		}
	}
	assert.That(dest != "", "dest remains non-empty")
	return nil
}

func (s *Store) copySnapshotSide(v db.TrafficEvidenceSnapshot, side, dest string) (err error) {
	assert.That(s != nil && dest != "", "store and dest must be set")
	f, length, err := s.OpenBody(v, side)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	hash := v.ReqHash
	if side == "response" {
		hash = v.RespHash
	}
	rel, err := hashRelPath(hash)
	if err != nil {
		return err
	}
	target := filepath.Join(dest, rel)
	if merr := os.MkdirAll(filepath.Dir(target), evidenceDirPerm); merr != nil {
		return merr
	}
	assert.That(length >= 0, "snapshot body length must be non-negative")
	return writeCopiedBlob(dest, rel, hash, length, f)
}

func writeCopiedBlob(dest, rel, hash string, length int64, src io.Reader) (err error) {
	assert.That(dest != "" && src != nil, "dest and source reader must be set")
	root, err := openEvidenceRoot(dest)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	out, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return verifyFileInDir(dest, hash, length)
	}
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	syncErr := out.Sync()
	closeErr := out.Close()
	assert.That(rel != "", "blob relative path must not be empty")
	return errors.Join(copyErr, syncErr, closeErr)
}

// InstallSnapshots verifies and installs snapshot blobs from source into the store.
func (s *Store) InstallSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string) error {
	assert.That(s != nil && ctx != nil, "store and context must not be nil")
	assert.That(source != "", "source dir must not be empty")
	return s.WithInstalledSnapshots(ctx, snapshots, source, noopRestoreHook{})
}

// WithInstalledSnapshots pins installed bodies until hook finishes inside the evidence lock.
func (s *Store) WithInstalledSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string, hook RestoreHook) error {
	assert.That(s != nil && s.DB != nil && hook != nil, "store, DB, and hook must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tx, err := s.DB.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	defer rollbackEvidenceTx(tx)
	for _, v := range snapshots {
		if ierr := s.installSnapshot(v, source); ierr != nil {
			return ierr
		}
	}
	if herr := hook.AfterInstall(ctx); herr != nil {
		return herr
	}
	return tx.Commit()
}

func (s *Store) installSnapshot(v db.TrafficEvidenceSnapshot, source string) error {
	assert.That(s != nil && source != "", "store and source must be set")
	if v.ID != db.TrafficSnapshotID(v) {
		return errors.New("archived evidence snapshot metadata hash mismatch")
	}
	if err := s.installBodyFromSource(source, v.ReqHash, v.ReqLen); err != nil {
		return err
	}
	assert.That(v.ID != "", "snapshot ID must not be empty")
	return s.installBodyFromSource(source, v.RespHash, v.RespLen)
}

func (s *Store) installBodyFromSource(source, hash string, length int64) (err error) {
	assert.That(s != nil && source != "", "store and source must be set")
	rel, err := hashRelPath(hash)
	if err != nil {
		return err
	}
	root, err := openEvidenceRoot(source)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	_, err = s.writeBody(f, length, hash)
	assert.That(length >= 0, "installed body length must be non-negative")
	return err
}

// Collect deletes unreferenced evidence snapshots and blobs past the 24-hour grace period.
func (s *Store) Collect(ctx context.Context, now time.Time) error {
	assert.That(s != nil && s.DB != nil, "store and DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	tx, err := s.DB.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	defer rollbackEvidenceTx(tx)
	if perr := pruneUnreferencedRows(ctx, tx, now); perr != nil {
		return perr
	}
	refs, err := loadReferencedHashes(ctx, tx)
	if err != nil {
		return err
	}
	if rerr := s.reapOrphanBlobs(refs, now); rerr != nil {
		return rerr
	}
	return tx.Commit()
}

func pruneUnreferencedRows(ctx context.Context, tx *sql.Tx, now time.Time) error {
	assert.That(tx != nil, "transaction must not be nil")
	if _, err := tx.ExecContext(ctx, `UPDATE traffic_evidence_snapshots s SET unreferenced_at=$1
WHERE unreferenced_at IS NULL AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_evidence_snapshots s WHERE unreferenced_at<$1
AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now.Add(-gcGracePeriod)); err != nil {
		return err
	}
	assert.That(!now.IsZero(), "collect timestamp must be non-zero")
	return nil
}

func loadReferencedHashes(ctx context.Context, tx *sql.Tx) (refs map[string]bool, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, `SELECT req_hash FROM traffic_evidence_snapshots UNION SELECT resp_hash FROM traffic_evidence_snapshots`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	refs = map[string]bool{}
	for rows.Next() {
		var hash string
		if serr := rows.Scan(&hash); serr != nil {
			return nil, serr
		}
		refs[hash] = true
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, rerr
	}
	assert.That(refs != nil, "referenced hash set must not be nil")
	return refs, nil
}

func (s *Store) reapOrphanBlobs(refs map[string]bool, now time.Time) error {
	assert.That(s != nil && refs != nil, "store and refs must not be nil")
	for _, sub := range []string{"blobs", ".staging"} {
		dir := filepath.Join(s.Dir, sub)
		if err := reapOrphansInDir(dir, refs, now); err != nil {
			return err
		}
	}
	assert.That(!now.IsZero(), "reap timestamp must be non-zero")
	return nil
}

func reapOrphansInDir(dir string, refs map[string]bool, now time.Time) (err error) {
	assert.That(dir != "" && refs != nil, "reap dir and refs must not be nil")
	root, err := openEvidenceRoot(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	assert.That(root != nil, "reap root must not be nil")
	return fs.WalkDir(root.FS(), ".", func(rel string, entry fs.DirEntry, walkErr error) error {
		if os.IsNotExist(walkErr) {
			return nil
		}
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		if refs[strings.TrimSuffix(entry.Name(), ".bin")] {
			return nil
		}
		info, ierr := entry.Info()
		if ierr != nil {
			return ierr
		}
		if now.Sub(info.ModTime()) < gcGracePeriod {
			return nil
		}
		return root.Remove(filepath.FromSlash(rel))
	})
}

// RunGC runs periodic garbage collection until ctx stops.
func (s *Store) RunGC(ctx context.Context) {
	assert.That(s != nil && ctx != nil, "store and context must not be nil")
	timer := time.NewTicker(gcInterval)
	defer timer.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			if err := s.Collect(ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("[evidence] cleanup failed: %v", err)
			}
		}
	}
	assert.That(ctx.Err() != nil, "RunGC exits only after context cancellation")
}
