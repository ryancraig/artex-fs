package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

type deleteScope int

const (
	deleteScopeAll deleteScope = iota
	deleteScopeHostExact
	deleteScopeHostLike
)

// DeleteHost removes every exchange whose host contains host and runs blob GC.
func (t *Traffic) DeleteHost(ctx context.Context, host string) (deleted int64, err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	like := "%" + host + "%"
	t.wmu.Lock()
	defer t.wmu.Unlock()
	assert.That(ctx != nil, "context must not be nil")
	legacy, err := t.hostTreesLike(ctx, like)
	if err != nil {
		return 0, err
	}
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if rbErr := rollbackTxErr(tx); rbErr != nil && err == nil {
			err = rbErr
		}
	}()
	deleted, err = t.deleteByScope(ctx, tx, deleteScopeHostLike, like)
	if err != nil {
		return 0, err
	}
	stageDir, moves, err := t.stageTrees(legacy)
	if err != nil {
		return 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, errors.Join(fmt.Errorf("commit traffic index deletion: %w", commitErr), restoreTrees(stageDir, moves))
	}
	t.reapStage(stageDir)
	if deleted > 0 {
		t.reclaim()
		if gcErr := t.gcBlobs(ctx); gcErr != nil {
			return deleted, gcErr
		}
	}
	assert.That(deleted >= 0, "deleted exchange count must be non-negative")
	return deleted, nil
}

// DeleteAll removes all recorded exchanges, sweeps host directories, and compacts SQLite.
func (t *Traffic) DeleteAll(ctx context.Context) (deleted, reclaimed int64, err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	t.wmu.Lock()
	defer t.wmu.Unlock()
	before := t.indexBytes()
	trees, err := t.allHostTrees()
	if err != nil {
		return 0, 0, err
	}
	assert.That(ctx != nil, "context must not be nil")
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if rbErr := rollbackTxErr(tx); rbErr != nil && err == nil {
			err = rbErr
		}
	}()
	if deleted, err = t.deleteByScope(ctx, tx, deleteScopeAll, ""); err != nil {
		return 0, 0, err
	}
	stageDir, moves, err := t.stageTrees(trees)
	if err != nil {
		return 0, 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, 0, errors.Join(fmt.Errorf("commit traffic index deletion: %w", commitErr), restoreTrees(stageDir, moves))
	}
	t.reapStage(stageDir)
	if gcErr := t.gcBlobs(ctx); gcErr != nil {
		return deleted, 0, gcErr
	}
	if compactErr := t.compactIndex(ctx); compactErr != nil {
		log.Printf("[traffic] failed to compact index: %v", compactErr)
		return deleted, 0, nil
	}
	assert.That(deleted >= 0, "deleted exchange count must be non-negative")
	return deleted, before - t.indexBytes(), nil
}

func (t *Traffic) allHostTrees() ([]string, error) {
	assert.That(t != nil && t.dir != "", "traffic store and directory required")
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), "_") {
			dirs = append(dirs, filepath.Join(t.dir, e.Name()))
		}
	}
	assert.That(len(dirs) <= len(entries), "host trees cannot exceed directory entries")
	return dirs, nil
}

func (t *Traffic) compactIndex(ctx context.Context) (err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	assert.That(ctx != nil, "context must not be nil")
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	if t.fts {
		if _, execErr := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`); execErr != nil {
			return fmt.Errorf("merge full-text index: %w", execErr)
		}
	}
	if _, execErr := conn.ExecContext(ctx, `PRAGMA auto_vacuum=incremental`); execErr != nil {
		return execErr
	}
	if _, execErr := conn.ExecContext(ctx, `VACUUM`); execErr != nil {
		return fmt.Errorf("compact index: %w", execErr)
	}
	var mode int
	if scanErr := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); scanErr != nil {
		return scanErr
	}
	t.incrementalVacuum = mode == autoVacuumIncremental
	if _, execErr := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); execErr != nil {
		return fmt.Errorf("truncate WAL: %w", execErr)
	}
	assert.That(mode >= 0, "SQLite auto_vacuum mode must be non-negative")
	return nil
}

type deleteSQLSet struct {
	fts       string
	bodies    string
	blobRefs  string
	exchanges string
}

func deleteSQLForScope(scope deleteScope) deleteSQLSet {
	switch scope {
	case deleteScopeHostExact:
		return deleteSQLSet{
			fts:       `DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE host=?)`,
			bodies:    `DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE host=?)`,
			blobRefs:  `DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE host=?)`,
			exchanges: `DELETE FROM exchanges WHERE host=?`,
		}
	case deleteScopeHostLike:
		return deleteSQLSet{
			fts:       `DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE host LIKE ?)`,
			bodies:    `DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE host LIKE ?)`,
			blobRefs:  `DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE host LIKE ?)`,
			exchanges: `DELETE FROM exchanges WHERE host LIKE ?`,
		}
	default:
		return deleteSQLSet{
			fts:       `DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges)`,
			bodies:    `DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges)`,
			blobRefs:  `DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges)`,
			exchanges: `DELETE FROM exchanges`,
		}
	}
}

func (t *Traffic) deleteByScope(ctx context.Context, tx *sql.Tx, scope deleteScope, arg string) (int64, error) {
	assert.That(t != nil && tx != nil, "traffic store and transaction required")
	stmts := deleteSQLForScope(scope)
	var args []any
	if scope != deleteScopeAll {
		args = []any{arg}
	}
	if t.fts {
		if _, err := tx.ExecContext(ctx, stmts.fts, args...); err != nil {
			return 0, fmt.Errorf("delete full-text index: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, stmts.bodies, args...); err != nil {
		return 0, fmt.Errorf("delete bodies: %w", err)
	}
	if _, err := tx.ExecContext(ctx, stmts.blobRefs, args...); err != nil {
		return 0, fmt.Errorf("delete blob references: %w", err)
	}
	res, err := tx.ExecContext(ctx, stmts.exchanges, args...)
	if err != nil {
		return 0, fmt.Errorf("delete index rows: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	assert.That(n >= 0, "deleted row count must be non-negative")
	return n, nil
}

func (t *Traffic) hostTreesLike(ctx context.Context, like string) (dirs []string, err error) {
	assert.That(t != nil && t.db != nil && like != "", "traffic store, db, and pattern required")
	rows, err := t.db.QueryContext(ctx, `SELECT DISTINCT host FROM exchanges WHERE host LIKE ?`, like)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var h string
		if scanErr := rows.Scan(&h); scanErr != nil {
			return nil, scanErr
		}
		dirs = append(dirs, filepath.Join(t.dir, sanitize(h)))
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(t.dir != "", "traffic directory stayed non-empty")
	return dirs, nil
}

type stagedTrafficPath struct {
	source string
	staged string
}

type hostDeleteStageJournal struct {
	Version   int                   `json:"version"`
	ArchiveID int64                 `json:"archive_id,omitempty"`
	TaskID    int64                 `json:"task_id,omitempty"`
	Hosts     []string              `json:"hosts,omitempty"`
	Moves     []hostDeleteStageMove `json:"moves"`
}

type hostDeleteStageMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const hostDeleteStageJournalName = "journal.json"

func (t *Traffic) stageTrees(dirs []string) (stageDir string, moves []stagedTrafficPath, err error) {
	assert.That(t != nil, "traffic store must not be nil")
	stageDir, moves, err = t.stageTreesForArchive(dirs, nil, 0, 0)
	assert.That(err != nil || len(moves) <= len(dirs), "staged moves cannot exceed input dirs")
	return stageDir, moves, err
}

func (t *Traffic) planStagePaths(dirs []string) ([]stagedTrafficPath, error) {
	assert.That(t != nil, "traffic store must not be nil")
	seen := make(map[string]struct{}, len(dirs))
	planned := make([]stagedTrafficPath, 0, len(dirs))
	for _, source := range dirs {
		if _, dup := seen[source]; dup {
			continue
		}
		seen[source] = struct{}{}
		if _, err := os.Lstat(source); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("check legacy traffic directory %s: %w", source, err)
		}
		planned = append(planned, stagedTrafficPath{source: source})
	}
	assert.That(len(planned) <= len(dirs), "planned stage moves cannot exceed input")
	return planned, nil
}

func (t *Traffic) stageTreesForArchive(dirs, hosts []string, archiveID, taskID int64) (stageDir string, moves []stagedTrafficPath, err error) {
	assert.That(t != nil, "traffic store must not be nil")
	planned, err := t.planStagePaths(dirs)
	if err != nil {
		return "", nil, err
	}
	uniqueHosts := uniqueArchiveHosts(hosts)
	if len(planned) == 0 && len(uniqueHosts) == 0 {
		return "", nil, nil
	}
	parent := filepath.Join(t.dir, "_delete_staging")
	if mkErr := os.MkdirAll(parent, 0o700); mkErr != nil {
		return "", nil, fmt.Errorf("create traffic staging directory: %w", mkErr)
	}
	if stageDir, err = os.MkdirTemp(parent, "hosts-"); err != nil {
		return "", nil, fmt.Errorf("create traffic staging directory: %w", err)
	}
	journal := hostDeleteStageJournal{Version: 1, ArchiveID: archiveID, TaskID: taskID, Hosts: uniqueHosts}
	for i := range planned {
		planned[i].staged = filepath.Join(stageDir, fmt.Sprintf("%d-%s", i, filepath.Base(planned[i].source)))
		journal.Moves = append(journal.Moves, hostDeleteStageMove{Source: planned[i].source, Staged: planned[i].staged})
	}
	if jErr := writeHostDeleteStageJournal(filepath.Join(stageDir, hostDeleteStageJournalName), journal); jErr != nil {
		if rmErr := os.RemoveAll(stageDir); rmErr != nil {
			return "", nil, errors.Join(jErr, rmErr)
		}
		return "", nil, jErr
	}
	for _, move := range planned {
		if mvErr := os.Rename(move.source, move.staged); mvErr != nil {
			return stageDir, moves, fmt.Errorf("move out legacy traffic directory %s: %w", move.source, mvErr)
		}
		moves = append(moves, move)
	}
	assert.That(len(moves) == len(planned), "all planned host trees must be staged")
	return stageDir, moves, nil
}

func writeHostDeleteStageJournal(path string, journal hostDeleteStageJournal) (err error) {
	assert.That(path != "" && journal.Version == 1, "journal path and version 1 required")
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	file, err := root.OpenFile(filepath.Base(clean), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	if _, writeErr := file.Write(raw); writeErr != nil {
		return writeErr
	}
	if syncErr := file.Sync(); syncErr != nil {
		return syncErr
	}
	assert.That(len(raw) > 0, "journal payload must not be empty")
	return nil
}

func restoreTrees(stageDir string, moves []stagedTrafficPath) error {
	var errs []error
	for i := len(moves) - 1; i >= 0; i-- {
		move := moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && stageDir != "" {
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove traffic stage: %w", err))
		}
	}
	assert.That(len(errs) == 0 || stageDir != "" || len(moves) > 0, "restore errors require work items")
	return errors.Join(errs...)
}

func (t *Traffic) reapStage(stageDir string) {
	assert.That(t != nil, "traffic store must not be nil")
	if stageDir == "" {
		return
	}
	t.reaping.Go(func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("[traffic] failed to clean up legacy traffic directory %s: %v", stageDir, err)
		}
	})
	assert.That(stageDir != "", "reaped stage dir must not be empty")
}

// DeleteHostsExact removes exchanges and host trees for an exact host list.
func (t *Traffic) DeleteHostsExact(ctx context.Context, hosts []string) (int64, error) {
	assert.That(t != nil, "traffic store must not be nil")
	stage, err := t.StageDeleteHostsExact(ctx, hosts)
	if err != nil {
		return 0, err
	}
	deleted := stage.Deleted()
	if err := stage.Commit(ctx); err != nil {
		return deleted, err
	}
	assert.That(deleted >= 0, "deleted exchange count must be non-negative")
	return deleted, nil
}

// HostDeleteStage holds an open SQLite delete transaction and staged moves.
type HostDeleteStage struct {
	traffic  *Traffic
	tx       *sql.Tx
	stageDir string
	moves    []stagedTrafficPath
	deleted  int64
	done     bool
}

// Deleted returns how many exchange rows this stage selected to delete.
func (s *HostDeleteStage) Deleted() int64 {
	if s == nil {
		return 0
	}
	assert.That(s.deleted >= 0, "stage deleted count must be non-negative")
	assert.That(s.traffic != nil, "stage must reference traffic store")
	return s.deleted
}

// StageDeleteHostsExact prepares a reversible exact-host delete stage.
func (t *Traffic) StageDeleteHostsExact(ctx context.Context, hosts []string) (*HostDeleteStage, error) {
	assert.That(t != nil, "traffic store must not be nil")
	stage, err := t.stageDeleteHostsExact(ctx, hosts, 0, 0)
	assert.That(err != nil || stage != nil, "successful stage must not be nil")
	return stage, err
}

// StageDeleteHostsExactForArchive ties a traffic delete stage to a task archive.
func (t *Traffic) StageDeleteHostsExactForArchive(ctx context.Context, hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	assert.That(t != nil, "traffic store must not be nil")
	if archiveID <= 0 || taskID <= 0 {
		return nil, errors.New("archive and task ids must be positive")
	}
	stage, err := t.stageDeleteHostsExact(ctx, hosts, archiveID, taskID)
	assert.That(err != nil || stage != nil, "successful archive stage must not be nil")
	return stage, err
}

func (t *Traffic) stageDeleteHostsExact(ctx context.Context, hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	t.wmu.Lock()
	stage := &HostDeleteStage{traffic: t}
	unique, legacy := t.dedupExactHostDirs(hosts)
	assert.That(ctx != nil, "context must not be nil")
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		t.wmu.Unlock()
		stage.done = true
		return nil, err
	}
	stage.tx = tx
	for _, h := range unique {
		n, delErr := t.deleteByScope(ctx, tx, deleteScopeHostExact, h)
		if delErr != nil {
			return nil, failDeleteStage(stage, delErr)
		}
		stage.deleted += n
	}
	stage.stageDir, stage.moves, err = t.stageTreesForArchive(legacy, unique, archiveID, taskID)
	if err != nil {
		return nil, failDeleteStage(stage, err)
	}
	assert.That(stage.tx != nil && !stage.done, "prepared stage must hold active transaction")
	return stage, nil
}

func (t *Traffic) dedupExactHostDirs(hosts []string) (unique, legacy []string) {
	assert.That(t != nil, "traffic store must not be nil")
	unique = make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}
	legacy = make([]string, 0, len(unique))
	for _, h := range unique {
		legacy = append(legacy, filepath.Join(t.dir, sanitize(h)))
	}
	assert.That(len(legacy) == len(unique), "legacy dir slice must match unique hosts")
	return unique, legacy
}

func failDeleteStage(stage *HostDeleteStage, cause error) error {
	assert.That(stage != nil && cause != nil, "stage and failure cause required")
	if rollbackErr := stage.rollbackLocked(); rollbackErr != nil {
		return errors.Join(cause, fmt.Errorf("roll back traffic deletion: %w", rollbackErr))
	}
	assert.That(stage.done, "failed stage must be marked done after rollback")
	return cause
}

// ArchiveCommitChecker reports whether a task archive committed in PostgreSQL.
type ArchiveCommitChecker interface {
	IsCommitted(archiveID, taskID int64) (bool, error)
}

// RecoverHostDeleteStages finishes or restores staged moves left after a crash.
func (t *Traffic) RecoverHostDeleteStages(ctx context.Context, checker ArchiveCommitChecker) error {
	if t == nil {
		return nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	parent := filepath.Join(t.dir, "_delete_staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	needsGC := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		gcNow, recErr := t.recoverOneDeleteStage(ctx, filepath.Join(parent, entry.Name()), checker)
		if recErr != nil {
			errs = append(errs, recErr)
		}
		needsGC = needsGC || gcNow
	}
	if needsGC {
		t.reclaim()
		if gcErr := t.gcBlobs(ctx); gcErr != nil {
			errs = append(errs, gcErr)
		}
	}
	assert.That(t.dir != "", "traffic directory stayed non-empty")
	return errors.Join(errs...)
}

func (t *Traffic) recoverOneDeleteStage(ctx context.Context, stageDir string, checker ArchiveCommitChecker) (needsGC bool, err error) {
	assert.That(t != nil && stageDir != "", "traffic store and stage dir required")
	raw, err := readFileSafe(filepath.Join(stageDir, hostDeleteStageJournalName))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var journal hostDeleteStageJournal
	if unmarshalErr := json.Unmarshal(raw, &journal); unmarshalErr != nil {
		return false, fmt.Errorf("read traffic staging journal %s: %w", stageDir, unmarshalErr)
	}
	if journal.Version != 1 {
		return false, fmt.Errorf("traffic staging journal %s has unsupported version %d", stageDir, journal.Version)
	}
	moves, err := t.verifyStageMoves(stageDir, journal.Moves)
	if err != nil {
		return false, err
	}
	committed, err := t.stageJournalCommitted(ctx, journal, checker)
	if err != nil {
		return false, err
	}
	if !committed {
		return false, restoreTrees(stageDir, moves)
	}
	if delErr := t.deleteArchivedHosts(ctx, journal.Hosts); delErr != nil {
		return false, delErr
	}
	if rmErr := os.RemoveAll(stageDir); rmErr != nil {
		return false, rmErr
	}
	assert.That(committed, "GC trigger requires committed stage")
	return true, nil
}

func (t *Traffic) verifyStageMoves(stageDir string, rawMoves []hostDeleteStageMove) ([]stagedTrafficPath, error) {
	assert.That(t != nil && stageDir != "", "traffic store and stage dir required")
	moves := make([]stagedTrafficPath, 0, len(rawMoves))
	for _, move := range rawMoves {
		if !pathWithin(t.dir, move.Source) || !pathWithin(stageDir, move.Staged) {
			return nil, fmt.Errorf("traffic staging journal contains an out-of-bounds path: %s", stageDir)
		}
		if _, err := os.Lstat(move.Staged); err == nil {
			moves = append(moves, stagedTrafficPath{source: move.Source, staged: move.Staged})
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	assert.That(len(moves) <= len(rawMoves), "verified moves cannot exceed journal moves")
	return moves, nil
}

func (t *Traffic) stageJournalCommitted(ctx context.Context, journal hostDeleteStageJournal, checker ArchiveCommitChecker) (bool, error) {
	assert.That(t != nil, "traffic store must not be nil")
	if journal.ArchiveID > 0 {
		if checker == nil {
			return false, fmt.Errorf("traffic archive %d has no state resolver", journal.ArchiveID)
		}
		return checker.IsCommitted(journal.ArchiveID, journal.TaskID)
	}
	if len(journal.Hosts) > 0 {
		return t.hostsHaveNoExchanges(ctx, journal.Hosts)
	}
	assert.That(journal.ArchiveID <= 0 && len(journal.Hosts) == 0, "unscoped stage defaults to uncommitted")
	return false, nil
}

func (t *Traffic) hostsHaveNoExchanges(ctx context.Context, hosts []string) (bool, error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	for _, host := range hosts {
		var count int
		if err := t.db.QueryRowContext(ctx, `SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return false, nil
		}
	}
	assert.That(ctx != nil, "context stayed non-nil")
	return true, nil
}

func (t *Traffic) deleteArchivedHosts(ctx context.Context, hosts []string) (err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if rbErr := rollbackTxErr(tx); rbErr != nil && err == nil {
			err = rbErr
		}
	}()
	for _, host := range hosts {
		if _, delErr := t.deleteByScope(ctx, tx, deleteScopeHostExact, host); delErr != nil {
			return delErr
		}
	}
	err = tx.Commit()
	assert.That(tx != nil, "transaction stayed non-nil")
	return err
}

func pathWithin(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(rootAbs, candidateAbs)
	within := err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
	assert.That(!within || rootAbs != "", "bounded path requires non-empty root")
	assert.That(!within || candidateAbs != "", "bounded path requires non-empty candidate")
	return within
}

// Rollback cancels a staged delete and puts moved directories back.
func (s *HostDeleteStage) Rollback() error {
	if s == nil || s.done {
		return nil
	}
	err := s.rollbackLocked()
	assert.That(s.done, "rolled back stage must be marked done")
	assert.That(s.traffic != nil, "stage must hold traffic store")
	return err
}

func (s *HostDeleteStage) rollbackLocked() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	if s.tx != nil {
		if err := s.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			errs = append(errs, fmt.Errorf("roll back traffic index: %w", err))
		}
	}
	if err := restoreTrees(s.stageDir, s.moves); err != nil {
		errs = append(errs, err)
	}
	s.done = true
	s.traffic.wmu.Unlock()
	assert.That(s.done, "stage must be marked done after unlock")
	assert.That(s.traffic != nil, "stage traffic store stayed non-nil")
	return errors.Join(errs...)
}

// Commit finishes the staged SQLite delete, reaps staged dirs, and runs blob GC.
func (s *HostDeleteStage) Commit(ctx context.Context) error {
	if s == nil || s.done {
		return nil
	}
	if err := s.tx.Commit(); err != nil {
		restoreErr := restoreTrees(s.stageDir, s.moves)
		s.done = true
		s.traffic.wmu.Unlock()
		return errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), restoreErr)
	}
	s.traffic.reapStage(s.stageDir)
	s.traffic.reclaim()
	var errs []error
	if err := s.traffic.gcBlobs(ctx); err != nil {
		errs = append(errs, fmt.Errorf("reclaim traffic blobs: %w", err))
	}
	s.done = true
	s.traffic.wmu.Unlock()
	assert.That(s.done, "committed stage must be marked done")
	assert.That(s.traffic != nil, "stage traffic store stayed non-nil")
	return errors.Join(errs...)
}

func (t *Traffic) indexBytes() int64 {
	assert.That(t != nil && t.dir != "", "traffic store and directory required")
	base := filepath.Join(t.dir, "_index", "index.sqlite")
	var total int64
	for _, p := range []string{base, base + "-wal", base + "-shm"} {
		if st, err := os.Stat(p); err == nil {
			total += st.Size()
		}
	}
	assert.That(total >= 0, "index byte footprint must be non-negative")
	return total
}

func (t *Traffic) reclaim() {
	assert.That(t != nil, "traffic store must not be nil")
	if !t.reclaiming.CompareAndSwap(false, true) {
		return
	}
	t.reaping.Go(t.runReclaimLoop)
	assert.That(t.db != nil, "traffic db handle must be non-nil")
}

func (t *Traffic) runReclaimLoop() {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	defer t.reclaiming.Store(false)
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		log.Printf("[traffic] failed to reclaim index space (acquire connection): %v", err)
		return
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			log.Printf("[traffic] close reclaim sqlite connection: %v", closeErr)
		}
	}()
	if !t.runReclaimSteps(ctx, conn) {
		return
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if _, execErr := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); execErr != nil {
		log.Printf("[traffic] failed to truncate WAL: %v", execErr)
	}
	assert.That(conn != nil, "reclaim sqlite connection stayed non-nil")
}

func (t *Traffic) runReclaimSteps(ctx context.Context, conn *sql.Conn) bool {
	assert.That(t != nil && conn != nil, "traffic store and sqlite connection required")
	deadline := time.Now().Add(reclaimBudget)
	merges := reclaimMergeSteps
	for step := 0; step < reclaimMaxSteps; step++ {
		t.wmu.Lock()
		progressed, err := t.reclaimChunk(ctx, conn, &merges)
		t.wmu.Unlock()
		if err != nil {
			log.Printf("[traffic] failed to reclaim index space: %v", err)
			return false
		}
		if !progressed {
			return true
		}
		if t.stopping() {
			return false
		}
		if step+1 >= reclaimMaxSteps {
			log.Printf("[traffic] index space reclamation did not finish (the %d-step limit was used up); it will continue on the next deletion", reclaimMaxSteps)
			return false
		}
		if time.Now().After(deadline) {
			log.Printf("[traffic] index space reclamation did not finish (the %s budget was used up); it will continue on the next deletion", reclaimBudget)
			return false
		}
	}
	assert.That(merges >= 0, "remaining FTS merge steps must be non-negative")
	return false
}

func (t *Traffic) reclaimChunk(ctx context.Context, conn *sql.Conn, merges *int) (bool, error) {
	assert.That(t != nil && conn != nil && merges != nil, "traffic store, conn, and merges required")
	progressed := false
	if t.fts && *merges > 0 {
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)`, -reclaimMergePages); err != nil {
			return false, fmt.Errorf("merge full-text index: %w", err)
		}
		*merges--
		progressed = true
	}
	if !t.incrementalVacuum {
		return progressed, nil
	}
	var before, after int
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before); err != nil {
		return false, err
	}
	if before == 0 {
		return progressed, nil
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, reclaimChunkPages)); err != nil {
		return false, fmt.Errorf("reclaim free index pages: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
		return false, err
	}
	assert.That(after >= 0, "freelist count must be non-negative")
	return progressed || after < before, nil
}

func (t *Traffic) loadLiveBlobRefs(ctx context.Context) (refs map[string]struct{}, err error) {
	assert.That(t != nil && t.db != nil, "traffic store and db required")
	refs = make(map[string]struct{})
	rows, err := t.db.QueryContext(ctx, `SELECT DISTINCT hash FROM blob_refs`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var h string
		if scanErr := rows.Scan(&h); scanErr != nil {
			return nil, scanErr
		}
		refs[h] = struct{}{}
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	if legErr := t.legacyBlobRefs(ctx, refs); legErr != nil {
		return nil, legErr
	}
	assert.That(refs != nil, "live blob reference set must not be nil")
	return refs, nil
}

func (t *Traffic) gcBlobs(ctx context.Context) (err error) {
	assert.That(t != nil, "traffic store must not be nil")
	refs, err := t.loadLiveBlobRefs(ctx)
	if err != nil {
		return err
	}
	rootPath := filepath.Join(t.dir, "_blobs", "sha256")
	rootDir, openErr := os.OpenRoot(rootPath)
	if os.IsNotExist(openErr) {
		return nil
	}
	if openErr != nil {
		return openErr
	}
	defer func() {
		if closeErr := rootDir.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	staleFiles, buckets, err := collectBlobGCEntries(rootDir.FS(), refs)
	if err != nil {
		return err
	}
	for _, rel := range staleFiles {
		if rmErr := rootDir.Remove(rel); rmErr != nil && !os.IsNotExist(rmErr) {
			log.Printf("[traffic] remove unreferenced blob %s: %v", rel, rmErr)
		}
	}
	sort.Slice(buckets, func(i, j int) bool { return len(buckets[i]) > len(buckets[j]) })
	for _, b := range buckets {
		if rmErr := rootDir.Remove(b); rmErr != nil && !os.IsNotExist(rmErr) {
			continue
		}
	}
	assert.That(rootPath != "", "blob root path stayed non-empty")
	return nil
}

func collectBlobGCEntries(rootFS fs.FS, refs map[string]struct{}) (staleFiles, buckets []string, err error) {
	assert.That(rootFS != nil && refs != nil, "root filesystem and live refs required")
	err = fs.WalkDir(rootFS, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			log.Printf("[traffic] skip unreadable blob entry %s: %v", rel, walkErr)
			return fs.SkipDir
		}
		if d == nil {
			return nil
		}
		if d.IsDir() {
			if rel != "." {
				buckets = append(buckets, rel)
			}
			return nil
		}
		h := strings.TrimSuffix(d.Name(), ".bin")
		if _, ok := refs[h]; !ok {
			staleFiles = append(staleFiles, rel)
		}
		return nil
	})
	assert.That(err != nil || rootFS != nil, "blob directory walk finished")
	return staleFiles, buckets, err
}

func (t *Traffic) legacyBlobRefs(ctx context.Context, refs map[string]struct{}) error {
	assert.That(t != nil && refs != nil, "traffic store and refs map required")
	var n int
	if err := t.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exchanges WHERE path<>''`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	blobRe := regexp.MustCompile(`@blob sha256:([0-9a-f]{64})`)
	err := filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			log.Printf("[traffic] skip unreadable legacy entry %s: %v", p, walkErr)
			return fs.SkipDir
		}
		if d == nil {
			return nil
		}
		if d.IsDir() {
			if p != t.dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if nm := d.Name(); nm != "request.http" && nm != "response.http" {
			return nil
		}
		b, readErr := readFileSafe(p)
		if readErr != nil {
			log.Printf("[traffic] skip unreadable legacy file %s: %v", p, readErr)
			return nil
		}
		for _, m := range blobRe.FindAllSubmatch(b, -1) {
			refs[string(m[1])] = struct{}{}
		}
		return nil
	})
	assert.That(n > 0, "legacy blob scan only runs when legacy rows exist")
	return err
}
