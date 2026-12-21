package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

type taskMetadataRequest struct {
	Name              *string `json:"name"`
	Remark            *string `json:"remark"`
	Pinned            *bool   `json:"pinned"`
	ShareGlobalAssets *bool   `json:"share_global_assets"`
	WorkerCount       *int    `json:"worker_count"`
}

func validateTaskMetadataRequest(req *taskMetadataRequest) (status int, msg string) {
	assert.That(req != nil, "task metadata request must not be nil")
	if req.Name == nil && req.Pinned == nil && req.Remark == nil && req.ShareGlobalAssets == nil && req.WorkerCount == nil {
		return http.StatusBadRequest, "at least one of name, pinned, remark, share_global_assets or worker_count is required"
	}
	if req.WorkerCount != nil && (*req.WorkerCount < 0 || *req.WorkerCount > db.MaxTaskWorkerCount) {
		return http.StatusBadRequest, fmt.Sprintf("worker_count must be between 0 and %d", db.MaxTaskWorkerCount)
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			return http.StatusBadRequest, "task name must not be empty"
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			return http.StatusBadRequest, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes)
		}
		req.Name = &name
	}
	if req.Remark != nil {
		remark, err := normalizeRemark(*req.Remark)
		if err != nil {
			return http.StatusBadRequest, err.Error()
		}
		req.Remark = &remark
	}
	assert.That(req.Name != nil || req.Pinned != nil || req.Remark != nil || req.ShareGlobalAssets != nil || req.WorkerCount != nil, "validated request must update a field")
	return 0, ""
}

// updateTaskMetadata updates editable metadata and live task policies.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var request taskMetadataRequest
	if err := decodeBody(w, r, maxTaskMetadataRequestSize, "#TaskMetadataRequest", &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if status, msg := validateTaskMetadataRequest(&request); status != 0 {
		writeErr(w, status, msg)
		return
	}
	patch := db.TaskPatch{Name: request.Name, Pinned: request.Pinned, Remark: request.Remark, ShareGlobalAssets: request.ShareGlobalAssets, WorkerCount: request.WorkerCount}
	task, err := s.m.UpdateTaskMetadata(taskID, patch)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if request.WorkerCount != nil {
		s.engine.ReconcileWorkers(task)
	}
	dto := taskDTO(task, s.resolvedTaskStatus(task))
	dto.WorkerActualCount, dto.WorkerTargetCount = s.engine.WorkerCounts(task)
	assert.That(dto.ID != "", "task dto id must not be empty")
	writeJSON(w, http.StatusOK, dto)
}
