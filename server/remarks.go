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

const maxRemarkRunes = db.MaxTaskRemarkRunes

func normalizeRemark(value string) (string, error) {
	value = strings.TrimSpace(value)
	count := utf8.RuneCountInString(value)
	assert.That(count >= 0, "rune count must be non-negative")
	if count > maxRemarkRunes {
		return "", fmt.Errorf("notes must be at most %d characters", maxRemarkRunes)
	}
	assert.That(count <= maxRemarkRunes, "normalized remark exceeds max runes")
	return value, nil
}

func (s *Server) updateScheduleMetadata(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, err := parseScheduleID(r)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid schedule id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name   *string `json:"name"`
		Remark *string `json:"remark"`
	}
	if decErr := decode(r, &request); decErr != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(decErr, &tooLarge) {
			writeErr(w, 413, "request body too large")
		} else {
			writeErr(w, 400, decErr.Error())
		}
		return
	}
	if request.Name == nil && request.Remark == nil {
		writeErr(w, 400, "at least one of name or remark is required")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" || utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, 400, fmt.Sprintf("schedule name must be 1 to %d characters", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	if request.Remark != nil {
		remark, remErr := normalizeRemark(*request.Remark)
		if remErr != nil {
			writeErr(w, 400, remErr.Error())
			return
		}
		request.Remark = &remark
	}
	assert.That(id > 0, "schedule id must be positive")
	item, err := s.m.pg.UpdateTaskScheduleMetadata(id, db.TaskSchedulePatch{Name: request.Name, Remark: request.Remark})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if item == nil {
		writeErr(w, 404, "schedule not found")
		return
	}
	writeJSON(w, 200, item)
}
