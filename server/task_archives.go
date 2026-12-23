package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/agent"
	pgdb "github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

const taskArchivePollInterval = 2 * time.Second

type archiveBatchRequest struct {
	TaskIDs    []string `json:"task_ids"`
	ArchiveIDs []int64  `json:"archive_ids"`
}

type archiveBatchItem struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Queued  bool   `json:"queued"`
	Error   string `json:"error,omitempty"`
	Archive int64  `json:"archive_id,omitempty"`
}

func (s *Server) startTaskArchiveWorker(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.m.pg.RecoverTaskArchiveJobs(); err != nil {
		log.Printf("[task-archive] recover jobs: %v", err)
	}
	recoveryFailed := false
	if err := recoverTaskArchiveStages(s.m.dir, s.m.pg); err != nil {
		log.Printf("[task-archive] recover file staging: %v", err)
		recoveryFailed = true
	}
	if err := recoverTaskArchiveRestoreStages(s.m.dir, s.m.pg); err != nil {
		log.Printf("[task-archive] recover restore staging: %v", err)
		recoveryFailed = true
	}
	if err := recoverTaskArchiveDeletePackages(s.m.dir, s.m.pg); err != nil {
		log.Printf("[task-archive] recover delete packages: %v", err)
		recoveryFailed = true
	}
	if recoveryFailed {
		log.Printf("[task-archive] worker disabled because startup recovery is incomplete")
		return
	}
	s.archiveWG.Add(1)
	go s.runTaskArchiveWorker(ctx)
	s.notifyTaskArchiveWorker()
}

// runTaskArchiveWorker runs archive jobs until the server context ends. It
// runs one job, then waits for a wake signal or the next poll tick.
func (s *Server) runTaskArchiveWorker(ctx context.Context) {
	defer s.archiveWG.Done()
	ticker := time.NewTicker(taskArchivePollInterval)
	defer ticker.Stop()
	for running := true; running; {
		if err := s.runOneTaskArchiveJob(ctx); err != nil {
			log.Printf("[task-archive] worker: %v", err)
		}
		select {
		case <-ctx.Done():
			running = false
		case <-s.archiveWake:
		case <-ticker.C:
		}
	}
}

// archiveProgress saves the step and the percent of an archive job. A
// failed write goes to the log, because the job can continue without it.
func (s *Server) archiveProgress(jobID int64, step string, percent int) {
	assert.That(step != "" && percent >= 0 && percent <= 100, "archive progress needs a step and a percent in 0..100")
	if err := s.m.pg.UpdateTaskArchiveProgress(jobID, step, percent); err != nil {
		log.Printf("[task-archive] job %d: save progress %s: %v", jobID, step, err)
	}
}

// archiveWarning logs a warning of a completed archive and adds it to the
// archive row.
func (s *Server) archiveWarning(jobID int64, taskID, warning string) {
	log.Printf("[task-archive] task %s: %s", taskID, warning)
	if err := s.m.pg.AppendTaskArchiveWarning(jobID, warning); err != nil {
		log.Printf("[task-archive] job %d: save warning: %v", jobID, err)
	}
}

func (s *Server) notifyTaskArchiveWorker() {
	if s == nil || s.archiveWake == nil {
		return
	}
	select {
	case s.archiveWake <- struct{}{}:
	default:
	}
}

func (s *Server) runOneTaskArchiveJob(ctx context.Context) error {
	job, err := s.m.pg.ClaimTaskArchiveJob(ctx)
	if err != nil || job == nil {
		return err
	}
	// A claimed job does not stop at shutdown: a half-done move of rows and
	// files costs more than the short wait.
	ctx = context.WithoutCancel(ctx)
	var runErr error
	switch job.State {
	case pgdb.Archiving:
		runErr = s.archiveTask(ctx, job)
	case pgdb.Restoring:
		runErr = s.restoreTaskArchive(ctx, job)
	case pgdb.Deleting:
		runErr = s.deleteTaskArchive(job)
	default:
		runErr = fmt.Errorf("unknown claimed archive state %q", job.State)
	}
	if runErr != nil {
		if failErr := s.m.pg.FailTaskArchiveJob(job.ID, job.State, runErr); failErr != nil {
			return errors.Join(runErr, failErr)
		}
		return fmt.Errorf("archive job %d (%s): %w", job.ID, job.State, runErr)
	}
	// Run the next queued item now. Do not wait for the next poll.
	s.notifyTaskArchiveWorker()
	return nil
}

// archiveTask moves a task into a cold archive package. A failure can occur
// before the commit. Then the deferred steps put back the traffic, the
// package file, the staged files, and the delete barrier, in that order.
func (s *Server) archiveTask(ctx context.Context, job *pgdb.TaskArchive) (runErr error) {
	taskID := strconv.FormatInt(job.TaskID, 10)
	if !s.beginTaskDelete(ctx, taskID) {
		return errors.New("task has another archive or delete operation in progress")
	}
	committed := false
	defer func() {
		if !committed {
			s.abortTaskDelete(taskID)
		}
	}()
	task, err := s.quiesceTaskForArchive(ctx, job, taskID)
	if err != nil {
		return err
	}
	s.archiveProgress(job.ID, "stage_files", 10)
	fileStage, err := stageTaskArchiveFiles(s.m.dir, job.ID, taskID, task.ExplorationID)
	if err != nil {
		return err
	}
	defer func() {
		if !committed {
			runErr = errors.Join(runErr, fileStage.rollback())
		}
	}()
	snapshot, err := s.snapshotTaskArchive(ctx, job, task, fileStage.payload)
	if err != nil {
		return err
	}
	archivePath := taskArchivePath(s.m.dir, job.ID, taskID)
	s.archiveProgress(job.ID, "compress", 50)
	originalSize, compressedSize, checksum, err := writeTaskArchivePackage(archivePath, fileStage.payload, snapshot)
	if err != nil {
		return err
	}
	defer func() {
		if !committed {
			removeArchiveFile(archivePath)
		}
	}()
	trafficStage, err := s.stageArchiveTraffic(ctx, job, snapshot)
	if err != nil {
		return err
	}
	defer func() {
		if !committed && trafficStage != nil {
			runErr = errors.Join(runErr, trafficStage.Rollback())
		}
	}()
	s.archiveProgress(job.ID, "compact_database", 78)
	if completeErr := s.m.pg.CompleteTaskArchive(job.ID, snapshot, archivePath, checksum, originalSize, compressedSize); completeErr != nil {
		return completeErr
	}
	committed = true
	s.finishTaskArchive(ctx, job, taskID, trafficStage, fileStage)
	return nil
}

// quiesceTaskForArchive stops the chat and waits until no agent of the task
// runs. It gives the task row.
func (s *Server) quiesceTaskForArchive(ctx context.Context, job *pgdb.TaskArchive, taskID string) (*pgdb.Task, error) {
	s.cancelTaskChat(taskID, agent.AbortTaskDeleted)
	drainCtx, cancel := context.WithTimeout(ctx, taskDeleteDrainTimeout)
	defer cancel()
	if err := s.waitTaskQuiescent(drainCtx, taskID); err != nil {
		return nil, errors.New("task still has running agents; pause it first and retry the archive")
	}
	if err := s.drainTaskSideQuestions(drainCtx, taskID); err != nil {
		return nil, err
	}
	task, err := s.m.pg.GetTask(job.TaskID)
	if err != nil {
		return nil, err
	}
	if task == nil {
		return nil, pgdb.ErrTaskArchiveNotFound
	}
	return task, nil
}

// snapshotTaskArchive writes the database rows, the LLM records, the
// traffic, and the evidence of the task into payload. It gives the snapshot.
func (s *Server) snapshotTaskArchive(ctx context.Context, job *pgdb.TaskArchive, task *pgdb.Task, payload string) (*pgdb.TaskArchiveSnapshot, error) {
	streamPath := filepath.Join(payload, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))
	if err := os.MkdirAll(filepath.Dir(streamPath), archiveDirMode); err != nil {
		return nil, err
	}
	streamFile, err := os.OpenFile(filepath.Clean(streamPath), os.O_CREATE|os.O_EXCL|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return nil, err
	}
	s.archiveProgress(job.ID, "snapshot_database", 20)
	snapshot, snapshotErr := s.m.pg.WithContext(ctx).SnapshotTaskArchiveWithLLMRecords(job.TaskID, streamFile)
	var syncErr error
	if snapshotErr == nil {
		syncErr = streamFile.Sync()
	}
	if writeErr := errors.Join(snapshotErr, syncErr, streamFile.Close()); writeErr != nil {
		return nil, writeErr
	}
	if snapshot.ExplorationID != task.ExplorationID {
		return nil, errors.New("task exploration record changed during the archive snapshot")
	}
	if s.m.traffic != nil && len(snapshot.Hosts) > 0 {
		s.archiveProgress(job.ID, "snapshot_traffic", 38)
		trafficCount, exportErr := s.m.traffic.ExportHosts(ctx, snapshot.Hosts, filepath.Join(payload, "traffic"))
		if exportErr != nil {
			return nil, exportErr
		}
		snapshot.DataCounts["traffic"] = trafficCount
	}
	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		return nil, err
	}
	if copyErr := s.evidenceStore().CopySnapshots(ctx, evidenceSnapshots, filepath.Join(payload, "evidence")); copyErr != nil {
		return nil, copyErr
	}
	return snapshot, nil
}

// stageArchiveTraffic stages the delete of the traffic hosts that only this
// task uses. It gives nil when there is nothing to delete.
func (s *Server) stageArchiveTraffic(ctx context.Context, job *pgdb.TaskArchive, snapshot *pgdb.TaskArchiveSnapshot) (*traffic.HostDeleteStage, error) {
	if s.m.traffic == nil || len(snapshot.ExclusiveHosts) == 0 {
		return nil, nil
	}
	s.archiveProgress(job.ID, "compact_traffic", 68)
	return s.m.traffic.StageDeleteHostsExactForArchive(ctx, snapshot.ExclusiveHosts, job.ID, job.TaskID)
}

// finishTaskArchive cleans the stages after the commit of an archive and
// removes the task from memory. A failed clean only adds a warning.
func (s *Server) finishTaskArchive(ctx context.Context, job *pgdb.TaskArchive, taskID string, trafficStage *traffic.HostDeleteStage, fileStage *taskArchiveFileStage) {
	if trafficStage != nil {
		if err := trafficStage.Commit(ctx); err != nil {
			s.archiveWarning(job.ID, taskID, "Archive completed, but cleaning up the exclusive traffic hot storage failed (the archive package can still be restored): "+err.Error())
		}
	}
	if err := fileStage.commit(); err != nil {
		s.archiveWarning(job.ID, taskID, "Archive completed, but cleaning up the staging directory failed: "+err.Error())
	}
	s.engine.StopTask(taskID)
	s.taskAgentMu.Lock()
	delete(s.taskAgents, taskID)
	s.taskAgentMu.Unlock()
	s.m.forgetTask(taskID, job.TaskID)
}

// restoreTaskArchive unpacks the package of a cold archive and restores the
// task from it.
func (s *Server) restoreTaskArchive(ctx context.Context, job *pgdb.TaskArchive) (runErr error) {
	if err := validateArchivePath(s.m.dir, job.ArchivePath); err != nil {
		return err
	}
	// A previous try can commit PostgreSQL and the files, and then fail only
	// when it uses up the package. Finish that clean step, and do not write
	// the rows again.
	if restored, err := s.m.pg.IsTaskArchiveRestored(job.ID); err != nil {
		return err
	} else if restored {
		return s.completeTaskArchiveRestore(job)
	}
	s.archiveProgress(job.ID, "verify_package", 10)
	restoreParent := filepath.Join(taskArchiveRoot(s.m.dir), ".restore")
	if err := os.MkdirAll(restoreParent, archiveDirMode); err != nil {
		return err
	}
	extracted, err := os.MkdirTemp(restoreParent, fmt.Sprintf("%d-", job.ID))
	if err != nil {
		return err
	}
	defer func() {
		if removeErr := os.RemoveAll(extracted); removeErr != nil {
			log.Printf("[task-archive] job %d: remove extract folder: %v", job.ID, removeErr)
		}
	}()
	if extractErr := extractTaskArchivePackage(job.ArchivePath, job.SHA256, extracted); extractErr != nil {
		return extractErr
	}
	manifestRaw, err := os.ReadFile(filepath.Clean(filepath.Join(extracted, "manifest.json")))
	if err != nil {
		return err
	}
	var snapshot pgdb.TaskArchiveSnapshot
	if decodeErr := json.Unmarshal(manifestRaw, &snapshot); decodeErr != nil {
		return decodeErr
	}
	if snapshot.TaskID != job.TaskID || !pgdb.IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return pgdb.ErrTaskArchiveFormatMismatch
	}
	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshots(&snapshot)
	if err != nil {
		return err
	}
	return s.evidenceStore().WithInstalledSnapshots(ctx, evidenceSnapshots, filepath.Join(extracted, "evidence"), taskArchiveRestoreHook{
		server:    s,
		job:       job,
		snapshot:  &snapshot,
		extracted: extracted,
	})
}

// completeTaskArchiveRestore removes the used package, marks the restore as
// complete, and loads the restored task.
func (s *Server) completeTaskArchiveRestore(job *pgdb.TaskArchive) error {
	if err := os.Remove(job.ArchivePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := s.m.pg.CompleteTaskArchiveRestore(job.ID); err != nil {
		return err
	}
	s.loadRestoredTask(job.TaskID)
	return nil
}

type taskArchiveRestoreHook struct {
	server    *Server
	job       *pgdb.TaskArchive
	snapshot  *pgdb.TaskArchiveSnapshot
	extracted string
}

func (h taskArchiveRestoreHook) AfterInstall(ctx context.Context) error {
	return h.server.restoreTaskArchivePayload(ctx, h.job, h.snapshot, h.extracted)
}

// restoreTaskArchivePayload restores the traffic, the files, and the rows of
// an extracted package. If the rows fail, the files go back.
func (s *Server) restoreTaskArchivePayload(ctx context.Context, job *pgdb.TaskArchive, snapshot *pgdb.TaskArchiveSnapshot, extracted string) (runErr error) {
	llmRecordsFile, err := openArchiveLLMRecords(snapshot, extracted)
	if err != nil {
		return err
	}
	defer func() {
		if llmRecordsFile != nil {
			runErr = errors.Join(runErr, llmRecordsFile.Close())
		}
	}()
	if s.m.traffic != nil {
		s.archiveProgress(job.ID, "restore_traffic", 35)
		if _, importErr := s.m.traffic.ImportArchive(ctx, filepath.Join(extracted, "traffic")); importErr != nil {
			return importErr
		}
	}
	s.archiveProgress(job.ID, "restore_files", 55)
	files, err := installTaskArchiveFiles(s.m.dir, extracted, strconv.FormatInt(job.TaskID, 10), job.ID)
	if err != nil {
		return err
	}
	databaseRestored := false
	defer func() {
		if !databaseRestored {
			runErr = errors.Join(runErr, files.rollback())
		}
	}()
	s.archiveProgress(job.ID, "restore_database", 70)
	warnings, err := s.restoreArchiveRows(job, snapshot, llmRecordsFile)
	llmRecordsFile = nil // restoreArchiveRows closed it
	if err != nil {
		return err
	}
	s.recordRestoreWarnings(job, snapshot, warnings)
	databaseRestored = true
	if commitErr := files.commit(); commitErr != nil {
		return commitErr
	}
	s.archiveProgress(job.ID, "consume_package", 95)
	return s.completeTaskArchiveRestore(job)
}

// openArchiveLLMRecords checks the streamed tables of snapshot and opens the
// streamed LLM records file. It gives nil when the package has no such file.
func openArchiveLLMRecords(snapshot *pgdb.TaskArchiveSnapshot, extracted string) (*os.File, error) {
	relative, hasStreamedLLMRecords := snapshot.StreamedTables["llm_records"]
	if len(snapshot.StreamedTables) > 0 &&
		(snapshot.FormatVersion < 2 || !hasStreamedLLMRecords || len(snapshot.StreamedTables) != 1 ||
			relative != pgdb.TaskArchiveLLMRecordsPath) {
		return nil, pgdb.ErrTaskArchiveFormatMismatch
	}
	if !hasStreamedLLMRecords {
		return nil, nil
	}
	return os.Open(filepath.Clean(filepath.Join(extracted, filepath.FromSlash(relative))))
}

// restoreArchiveRows restores the database rows of snapshot. When
// llmRecordsFile is not nil, it reads the LLM records from it and closes it.
func (s *Server) restoreArchiveRows(job *pgdb.TaskArchive, snapshot *pgdb.TaskArchiveSnapshot, llmRecordsFile *os.File) ([]string, error) {
	if llmRecordsFile == nil {
		return s.m.pg.RestoreTaskArchive(job.ID, snapshot, job.RemainingTimeoutSeconds)
	}
	warnings, err := s.m.pg.RestoreTaskArchiveWithLLMRecords(
		job.ID, snapshot, job.RemainingTimeoutSeconds, llmRecordsFile,
	)
	return warnings, errors.Join(err, llmRecordsFile.Close())
}

// recordRestoreWarnings logs the warnings of a restore and saves them as one
// activity of the exploration.
func (s *Server) recordRestoreWarnings(job *pgdb.TaskArchive, snapshot *pgdb.TaskArchiveSnapshot, warnings []string) {
	for _, warning := range warnings {
		log.Printf("[task-archive] restored task %d with warning: %s", job.TaskID, warning)
	}
	if len(warnings) == 0 {
		return
	}
	if _, err := s.m.pg.Exploration(snapshot.ExplorationID).AppendActivity(pgdb.Activity{
		Worker: "system", Kind: "system", Summary: "Task restore completed, but some links were downgraded", Detail: strings.Join(warnings, "\n"),
	}); err != nil {
		log.Printf("[task-archive] persist restore warnings for task %d: %v", job.TaskID, err)
	}
}

func (s *Server) loadRestoredTask(taskID int64) {
	id := strconv.FormatInt(taskID, 10)
	var restored *Task
	for _, task := range s.m.LoadExisting() {
		if task.ID == id {
			restored = task
			break
		}
	}
	if restored == nil {
		if task, ok := s.m.Task(id); ok {
			restored = task
		}
	}
	if restored == nil {
		return
	}
	lifecycle := restored.lifecycleSnapshot()
	if lifecycle.Paused {
		s.engine.Pause(id, agent.AbortPausedOnReload)
	}
	if !isTerminalStatus(lifecycle.Status) {
		s.engine.startDeadlineCoordinator(s.ctx, restored)
	}
}

func (s *Server) deleteTaskArchive(job *pgdb.TaskArchive) error {
	if err := validateArchivePath(s.m.dir, job.ArchivePath); err != nil {
		return err
	}
	s.archiveProgress(job.ID, "stage_package_delete", 35)
	staged, moved, err := stageTaskArchivePackageDelete(job.ArchivePath, job.ID)
	if err != nil {
		return err
	}
	s.archiveProgress(job.ID, "delete_metadata", 70)
	if err = s.m.pg.DeleteTaskArchiveStub(job.ID); err != nil {
		if moved {
			s.unstageTaskArchivePackageDelete(job, staged)
		}
		return err
	}
	if moved {
		if err := os.Remove(staged); err != nil && !os.IsNotExist(err) {
			log.Printf("[task-archive] archived task %d metadata deleted; stale package cleanup failed: %v", job.TaskID, err)
		}
	}
	return nil
}

// unstageTaskArchivePackageDelete puts a staged package file back after a
// failed delete. A failure goes to the log, and the recovery at the next start
// tries again.
func (s *Server) unstageTaskArchivePackageDelete(job *pgdb.TaskArchive, staged string) {
	if err := os.Rename(staged, job.ArchivePath); err != nil {
		log.Printf("[task-archive] archive %d: put back the package after a failed delete: %v", job.ID, err)
	}
}

func validateArchivePath(dataDir, candidate string) error {
	if strings.TrimSpace(candidate) == "" {
		return errors.New("archive package path is empty")
	}
	root, err := filepath.Abs(taskArchiveRoot(dataDir))
	if err != nil {
		return err
	}
	path, err := filepath.Abs(candidate)
	if err != nil {
		return err
	}
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("archive package path is outside the managed directory")
	}
	return nil
}

func (s *Server) listTaskArchives(w http.ResponseWriter, r *http.Request) {
	page := atoiDefault(r.URL.Query().Get("page"), 0)
	size := atoiDefault(r.URL.Query().Get("size"), 0)
	result, err := s.m.pg.ListTaskArchives(r.URL.Query().Get("q"), r.URL.Query().Get("state"), page, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) getTaskArchive(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid archive id")
		return
	}
	item, err := s.m.pg.GetTaskArchive(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if item == nil {
		writeErr(w, 404, "archive not found")
		return
	}
	writeJSON(w, 200, item)
}

func (s *Server) queueTaskArchive(w http.ResponseWriter, r *http.Request) {
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	item, err := s.m.pg.QueueTaskArchive(parseInt64Default(id, 0))
	if err != nil {
		writeArchiveError(w, err)
		return
	}
	s.notifyTaskArchiveWorker()
	writeJSON(w, http.StatusAccepted, item)
}

func (s *Server) queueTaskArchiveRestore(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid archive id")
		return
	}
	item, err := s.m.pg.QueueTaskArchiveRestore(id)
	if err != nil {
		writeArchiveError(w, err)
		return
	}
	s.notifyTaskArchiveWorker()
	writeJSON(w, http.StatusAccepted, item)
}

func (s *Server) queueTaskArchiveDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid archive id")
		return
	}
	item, err := s.m.pg.QueueTaskArchiveDelete(id)
	if err != nil {
		writeArchiveError(w, err)
		return
	}
	s.notifyTaskArchiveWorker()
	writeJSON(w, http.StatusAccepted, item)
}

func (s *Server) queueTaskArchivesBatch(w http.ResponseWriter, r *http.Request) {
	var request archiveBatchRequest
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ArchiveBatchRequest", &request); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	parsed := normalizeBatchTaskIDs(request.TaskIDs)
	if len(parsed) == 0 {
		writeErr(w, 400, "task_ids must not be empty")
		return
	}
	if len(parsed) > 100 {
		writeErr(w, 400, "at most 100 tasks can be processed at a time")
		return
	}
	ids := make([]string, 0, len(parsed))
	items := make([]archiveBatchItem, 0, len(parsed))
	for _, item := range parsed {
		if !item.valid {
			items = append(items, archiveBatchItem{ID: item.id, Error: "invalid task id"})
			continue
		}
		ids = append(ids, item.id)
	}
	ids = s.orderLiveTaskArchiveBatch(ids)
	for _, id := range ids {
		archive, err := s.m.pg.QueueTaskArchive(parseInt64Default(id, 0))
		item := archiveBatchItem{ID: id, OK: err == nil, Queued: err == nil}
		if err != nil {
			item.Error = err.Error()
		} else {
			item.Archive = archive.ID
		}
		items = append(items, item)
	}
	s.notifyTaskArchiveWorker()
	writeJSON(w, http.StatusAccepted, map[string]any{"items": items})
}

func (s *Server) queueTaskArchiveActionBatch(w http.ResponseWriter, r *http.Request, action string) {
	var request archiveBatchRequest
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ArchiveBatchRequest", &request); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	ids, err := normalizeArchiveIDs(request.ArchiveIDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ids = s.orderColdTaskArchiveBatch(ids, action == "restore")
	items := make([]archiveBatchItem, 0, len(ids))
	for _, id := range ids {
		var archive *pgdb.TaskArchive
		if action == "restore" {
			archive, err = s.m.pg.QueueTaskArchiveRestore(id)
		} else {
			archive, err = s.m.pg.QueueTaskArchiveDelete(id)
		}
		item := archiveBatchItem{ID: strconv.FormatInt(id, 10), Archive: id, OK: err == nil, Queued: err == nil}
		if err != nil {
			item.Error = err.Error()
		} else if archive != nil {
			item.Archive = archive.ID
		}
		items = append(items, item)
	}
	s.notifyTaskArchiveWorker()
	writeJSON(w, http.StatusAccepted, map[string]any{"items": items})
}

func (s *Server) restoreTaskArchivesBatch(w http.ResponseWriter, r *http.Request) {
	s.queueTaskArchiveActionBatch(w, r, "restore")
}

func (s *Server) deleteTaskArchivesBatch(w http.ResponseWriter, r *http.Request) {
	s.queueTaskArchiveActionBatch(w, r, "delete")
}

func normalizeArchiveIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, errors.New("archive_ids must not be empty")
	}
	if len(ids) > 100 {
		return nil, errors.New("at most 100 archives can be processed at a time")
	}
	seen := map[int64]bool{}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("invalid archive id %d", id)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *Server) orderLiveTaskArchiveBatch(ids []string) []string {
	sources := map[string][]string{}
	for _, id := range ids {
		if task, ok := s.m.Task(id); ok {
			for _, sourceID := range task.lifecycleSnapshot().SourceTaskIDs {
				sources[id] = append(sources[id], strconv.FormatInt(sourceID, 10))
			}
		}
	}
	return topoTaskIDs(ids, sources, false)
}

func (s *Server) orderColdTaskArchiveBatch(ids []int64, restore bool) []int64 {
	taskToArchive := map[string]int64{}
	sources := map[string][]string{}
	var taskIDs []string
	for _, id := range ids {
		archive, err := s.m.pg.GetTaskArchive(id)
		if err != nil || archive == nil {
			continue
		}
		taskID := strconv.FormatInt(archive.TaskID, 10)
		taskToArchive[taskID] = id
		taskIDs = append(taskIDs, taskID)
		for _, sourceID := range archive.SourceTaskIDs {
			sources[taskID] = append(sources[taskID], strconv.FormatInt(sourceID, 10))
		}
	}
	orderedTasks := topoTaskIDs(taskIDs, sources, restore)
	ordered := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, taskID := range orderedTasks {
		id := taskToArchive[taskID]
		ordered = append(ordered, id)
		seen[id] = true
	}
	for _, id := range ids {
		if !seen[id] {
			ordered = append(ordered, id)
		}
	}
	return ordered
}

// topoTaskIDs puts ids in order: source before dependent for a restore, and
// dependent before source for an archive or a delete. A create cannot make a
// cycle. If a damaged database has one, the ids of the cycle go to the end in
// their input order, so the batch still runs.
func topoTaskIDs(ids []string, sources map[string][]string, restore bool) []string {
	adjacency, indegree := taskDependencyGraph(ids, sources, restore)
	queue := []string{}
	for _, id := range ids {
		if indegree[id] == 0 {
			queue = append(queue, id)
		}
	}
	ordered := make([]string, 0, len(ids))
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		ordered = append(ordered, id)
		for _, next := range adjacency[id] {
			indegree[next]--
			if indegree[next] == 0 {
				queue = append(queue, next)
			}
		}
	}
	if len(ordered) != len(ids) {
		ordered = appendMissingTaskIDs(ordered, ids)
	}
	return ordered
}

// taskDependencyGraph gives the edges and the in-degrees of the source links
// between ids. The edge direction follows the order that restore selects.
func taskDependencyGraph(ids []string, sources map[string][]string, restore bool) (adjacency map[string][]string, indegree map[string]int) {
	set := map[string]bool{}
	for _, id := range ids {
		set[id] = true
	}
	adjacency = map[string][]string{}
	indegree = map[string]int{}
	for id := range set {
		indegree[id] = 0
	}
	for dependent, sourceIDs := range sources {
		for _, source := range sourceIDs {
			if !set[dependent] || !set[source] {
				continue
			}
			from, to := dependent, source
			if restore {
				from, to = source, dependent
			}
			adjacency[from] = append(adjacency[from], to)
			indegree[to]++
		}
	}
	return adjacency, indegree
}

// appendMissingTaskIDs adds to ordered each id of ids that it does not have,
// in the order of ids.
func appendMissingTaskIDs(ordered, ids []string) []string {
	seen := map[string]bool{}
	for _, id := range ordered {
		seen[id] = true
	}
	for _, id := range ids {
		if !seen[id] {
			ordered = append(ordered, id)
		}
	}
	return ordered
}

func writeArchiveError(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	if errors.Is(err, pgdb.ErrTaskArchiveNotFound) {
		status = http.StatusNotFound
	} else if !errors.Is(err, pgdb.ErrTaskArchiveIneligible) &&
		!errors.Is(err, pgdb.ErrTaskArchiveQueued) &&
		!errors.Is(err, pgdb.ErrTaskArchiveDependent) &&
		!errors.Is(err, pgdb.ErrTaskArchiveState) &&
		!errors.Is(err, pgdb.ErrTaskArchiveDeleteBlocked) {
		status = http.StatusInternalServerError
	}
	writeErr(w, status, err.Error())
}
