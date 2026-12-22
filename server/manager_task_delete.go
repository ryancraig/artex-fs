package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	pgdb "github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

// DeleteTask removes a task and, when opts tell it to, its related global data. Traffic has
// no task-id column, so the delete finds the related exchanges by the exact hosts of the
// asset rows of the task. The delete moves the files to a stage before the database operation.
// It moves the traffic to a stage while PostgreSQL keeps out the asset and anchor writers.
// A database failure puts both back; only the commit removes them for good.
func (m *Manager) DeleteTask(ctx context.Context, id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	assert.That(m != nil && m.pg != nil, "manager and database must not be nil")
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}

	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	var trafficPrep *trafficDeletePreparer
	var preparer pgdb.TaskDeletePreparer
	if opts.DeleteTraffic && m.traffic != nil {
		trafficPrep = &trafficDeletePreparer{traffic: m.traffic}
		preparer = trafficPrep
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, preparer,
	)
	var trafficStage *traffic.HostDeleteStage
	if trafficPrep != nil {
		trafficStage = trafficPrep.stage
		result.TrafficDeleted = trafficPrep.deleted
	}
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted

	// Now PostgreSQL has the true state: complete the staged external delete and
	// forget the live task, also when a last purge gives an error. Such errors have
	// their own type, so the HTTP layer can still stop the task runtime. It must not
	// revive a task when the database row of the task is gone.
	finalizeErr := commitTaskDeleteStages(ctx, trafficStage, fileStage)
	m.forgetTask(id, n)
	if finalizeErr != nil {
		return result, &taskDeleteCommittedError{err: finalizeErr}
	}
	assert.That(result.Deleted == id, "delete result must name the deleted task")
	return result, nil
}

// commitTaskDeleteStages removes the staged traffic and task files for good.
// It tries both stages and joins their errors.
func commitTaskDeleteStages(ctx context.Context, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(ctx); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	return errors.Join(finalizeErrs...)
}

type trafficDeletePreparer struct {
	traffic *traffic.Traffic
	stage   *traffic.HostDeleteStage
	deleted int64
}

func (p *trafficDeletePreparer) PrepareTaskDelete(plan pgdb.TaskDeletePreparation) error {
	assert.That(p != nil && p.traffic != nil, "traffic delete preparer must have a traffic store")
	if len(plan.TrafficHosts) == 0 {
		return nil
	}
	stage, err := p.traffic.StageDeleteHostsExact(context.Background(), plan.TrafficHosts)
	if err != nil {
		return err
	}
	p.stage = stage
	assert.That(stage != nil, "traffic stage must not be nil")
	p.deleted = stage.Deleted()
	return nil
}

// taskDeleteCommittedError means that the PostgreSQL delete was a success, but the purge of one
// of the recoverable stage directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	assert.That(e != nil && e.err != nil, "committed delete error must wrap an error")
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error {
	assert.That(e != nil, "committed delete error must not be nil")
	return e.err
}

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	assert.That(cause != nil, "rollback cause must not be nil")
	errs := []error{cause}
	// Use the opposite order of the stages. The code tries both restores also when the
	// first one fails, and errors.Join keeps the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	assert.That(m != nil && id != "", "manager and task id must be valid")
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	assert.That(m.tasks[id] == nil, "forgotten task must leave the task map")
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	source string
	staged string
}

type taskFileDeleteStage struct {
	stageDir string
	moves    []stagedTaskPath
	deleted  bool
	done     bool
}

// stageTaskFiles atomically renames the task workspace and the transcripts of the task to
// a stage directory on the same filesystem. The dash at the end of the transcript
// prefix is important: exploration 12 must not match exploration 123.
func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	assert.That(dataDir != "" && taskID != "", "data directory and task id must not be empty")
	stage := &taskFileDeleteStage{}
	var targets []string
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, taskDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	parent := filepath.Join(dataDir, ".delete-staging")
	if mkErr := os.MkdirAll(parent, 0o700); mkErr != nil {
		return nil, mkErr
	}
	stage.stageDir, err = os.MkdirTemp(parent, "task-"+taskID+"-")
	if err != nil {
		return nil, err
	}
	for _, source := range targets {
		staged := filepath.Join(stage.stageDir, fmt.Sprintf("%d-%s", len(stage.moves), filepath.Base(source)))
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: source, staged: staged})
	}
	stage.deleted = true
	assert.That(len(stage.moves) == len(targets), "each target must have one staged move")
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	assert.That(s.stageDir != "", "an open file stage must have a directory")
	err := os.RemoveAll(s.stageDir)
	s.done = true
	assert.That(s.done, "file stage must be done after commit")
	return err
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	assert.That(s.stageDir != "", "an open file stage must have a directory")
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o750); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := os.RemoveAll(s.stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	assert.That(s.done, "file stage must be done after rollback")
	return errors.Join(errs...)
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	assert.That(dataDir != "" && taskID != "", "data directory and task id must not be empty")
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}
