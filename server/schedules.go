package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

type scheduleRequest struct {
	Name             string  `json:"name"`
	Enabled          *bool   `json:"enabled,omitempty"`
	TimezoneMode     string  `json:"timezone_mode"`
	ScheduleType     string  `json:"schedule_type"`
	RunDate          string  `json:"run_date"`
	EndDate          string  `json:"end_date"`
	Weekdays         []int   `json:"weekdays"`
	StartTime        string  `json:"start_time"`
	EndTime          string  `json:"end_time"`
	StartImmediately bool    `json:"start_immediately"`
	TaskIDs          []int64 `json:"task_ids"`
}

func (s *Server) scheduleInput(req scheduleRequest, existing *db.TaskSchedule) db.TaskScheduleInput {
	assert.That(s != nil, "server must not be nil")
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	} else if existing != nil {
		enabled = existing.Enabled
	}
	return db.TaskScheduleInput{Name: req.Name, Enabled: enabled, TimezoneMode: req.TimezoneMode, ScheduleType: req.ScheduleType,
		RunDate: req.RunDate, EndDate: req.EndDate, Weekdays: req.Weekdays, StartTime: req.StartTime, EndTime: req.EndTime,
		StartImmediately: req.StartImmediately, TaskIDs: req.TaskIDs}
}

func parseScheduleID(r *http.Request) (int64, error) {
	assert.That(r != nil, "request must not be nil")
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func (s *Server) scheduleDTO(item *db.TaskSchedule) map[string]any {
	assert.That(s != nil && item != nil, "server and schedule must not be nil")
	dto := map[string]any{}
	if raw, err := json.Marshal(item); err != nil {
		log.Printf("[schedule] marshal dto %d: %v", item.ID, err)
	} else if unmarshalErr := json.Unmarshal(raw, &dto); unmarshalErr != nil {
		log.Printf("[schedule] unmarshal dto %d: %v", item.ID, unmarshalErr)
	}
	window := evaluateScheduleWindow(item, time.Now())
	if stats, err := s.m.pg.ScheduleRunStats(item.ID); err == nil {
		dto["run_count"] = stats.RunCount
		if stats.LastRunAt != nil {
			dto["last_run_at"] = stats.LastRunAt
		}
	}
	dto["timezone"] = scheduleLocation(item.TimezoneMode).String()
	dto["server_time"] = time.Now()
	if item.Enabled && item.Status != "completed" {
		dto["next_start"] = window.nextStart
		dto["next_end"] = window.nextEnd
	}
	assert.That(dto["timezone"] != nil, "schedule dto timezone must be set")
	return dto
}

func (s *Server) listSchedules(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	items, err := s.m.pg.ListTaskSchedules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	dtos := make([]map[string]any, 0, len(items))
	for _, item := range items {
		dtos = append(dtos, s.scheduleDTO(item))
	}
	assert.That(len(dtos) == len(items), "schedule dto count must match items")
	writeJSON(w, 200, map[string]any{"schedules": dtos})
}

func (s *Server) getSchedule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, err := parseScheduleID(r)
	if err != nil {
		writeErr(w, 400, "invalid schedule id")
		return
	}
	item, err := s.m.pg.GetTaskSchedule(id)
	if err != nil {
		writeErr(w, 404, "schedule not found")
		return
	}
	history, err := s.m.pg.ListScheduleHistory(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	dto := s.scheduleDTO(item)
	dto["history"] = history
	assert.That(item.ID == id, "loaded schedule id mismatch")
	writeJSON(w, 200, dto)
}

func decodeSchedule(w http.ResponseWriter, r *http.Request) (scheduleRequest, error) {
	assert.That(r != nil, "request must not be nil")
	var req scheduleRequest
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ScheduleRequest", &req); err != nil {
		return req, fmt.Errorf("bad json: %w", err)
	}
	if req.Enabled == nil {
		v := true
		req.Enabled = &v
	}
	assert.That(req.Enabled != nil, "enabled flag must be initialized")
	return req, nil
}

func (s *Server) createSchedule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	req, err := decodeSchedule(w, r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	item, err := s.m.pg.CreateTaskSchedule(s.scheduleInput(req, nil))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.StartImmediately && item.Enabled {
		s.runScheduleTasks(context.WithoutCancel(r.Context()), item)
	}
	assert.That(item != nil, "created schedule must not be nil")
	writeJSON(w, 201, item)
}

func (s *Server) updateSchedule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, err := parseScheduleID(r)
	if err != nil {
		writeErr(w, 400, "invalid schedule id")
		return
	}
	old, err := s.m.pg.GetTaskSchedule(id)
	if err != nil {
		writeErr(w, 404, "schedule not found")
		return
	}
	req, err := decodeSchedule(w, r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	item, err := s.m.pg.UpdateTaskSchedule(id, s.scheduleInput(req, old))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	assert.That(item != nil, "updated schedule must not be nil")
	writeJSON(w, 200, item)
}

func (s *Server) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, err := parseScheduleID(r)
	if err != nil {
		writeErr(w, 400, "invalid schedule id")
		return
	}
	if delErr := s.m.pg.DeleteTaskSchedule(id); delErr != nil {
		writeErr(w, 500, delErr.Error())
		return
	}
	assert.That(id > 0, "deleted schedule id must be positive")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) setScheduleEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, err := parseScheduleID(r)
	if err != nil {
		writeErr(w, 400, "invalid schedule id")
		return
	}
	if setErr := s.m.pg.SetTaskScheduleEnabled(id, enabled); setErr != nil {
		writeErr(w, 500, setErr.Error())
		return
	}
	if enabled {
		if item, getErr := s.m.pg.GetTaskSchedule(id); getErr == nil && item.StartImmediately {
			s.runScheduleTasks(context.WithoutCancel(r.Context()), item)
		}
	}
	assert.That(id > 0, "schedule id must be positive")
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": enabled})
}

func (s *Server) pauseSchedule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil, "server must not be nil")
	s.setScheduleEnabled(w, r, false)
}
func (s *Server) resumeSchedule(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil, "server must not be nil")
	s.setScheduleEnabled(w, r, true)
}

func (s *Server) recordScheduleHistoryBestEffort(scheduleID, taskID int64, action string, ok bool, msg string) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	if err := s.m.pg.RecordScheduleHistory(scheduleID, taskID, action, ok, msg); err != nil {
		log.Printf("[schedule %d] record history (%s): %v", scheduleID, action, err)
	}
	assert.That(action != "", "schedule history action must not be empty")
}

func (s *Server) runScheduleNow(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, err := parseScheduleID(r)
	if err != nil {
		writeErr(w, 400, "invalid schedule id")
		return
	}
	item, err := s.m.pg.GetTaskSchedule(id)
	if err != nil {
		writeErr(w, 404, "schedule not found")
		return
	}
	if markErr := s.m.pg.MarkTaskScheduleManual(id); markErr != nil {
		writeErr(w, 500, "could not start schedule")
		return
	}
	s.recordScheduleHistoryBestEffort(id, 0, "running", true, "Manually started immediately")
	started, runErrors := s.runScheduleTasksNow(context.WithoutCancel(r.Context()), item)
	assert.That(started >= 0, "started task count must be non-negative")
	writeJSON(w, 200, map[string]any{"ok": true, "started": started, "errors": runErrors})
}

func (s *Server) runScheduleTasks(ctx context.Context, item *db.TaskSchedule) (started int, runErrors []string) {
	assert.That(s != nil && item != nil, "server and schedule must not be nil")
	return s.startScheduleTasks(ctx, item, false)
}

func (s *Server) runScheduleTasksNow(ctx context.Context, item *db.TaskSchedule) (started int, runErrors []string) {
	assert.That(s != nil && item != nil, "server and schedule must not be nil")
	return s.startScheduleTasks(ctx, item, true)
}

func (s *Server) startScheduleTasks(ctx context.Context, item *db.TaskSchedule, forceManualPause bool) (started int, runErrors []string) {
	assert.That(s != nil && item != nil, "server and schedule must not be nil")
	runErrors = []string{}
	for _, taskID := range item.TaskIDs {
		t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
		if !ok {
			runErrors = append(runErrors, fmt.Sprintf("Task #%d not found", taskID))
			continue
		}
		state := t.lifecycleSnapshot()
		if db.IsTerminal(state.Status) {
			runErrors = append(runErrors, fmt.Sprintf("Task #%d has ended and cannot run immediately", taskID))
			continue
		}
		if !state.Paused {
			started++
			continue
		}
		managed, err := s.m.pg.TaskPausedBySchedule(taskID)
		if err != nil {
			runErrors = append(runErrors, fmt.Sprintf("Could not read the state of task #%d", taskID))
			s.recordScheduleHistoryBestEffort(item.ID, taskID, "resume", false, "Could not read task state")
			continue
		}
		if !managed && !forceManualPause {
			runErrors = append(runErrors, fmt.Sprintf("Task #%d was paused manually and cannot be resumed by the schedule", taskID))
			s.recordScheduleHistoryBestEffort(item.ID, taskID, "resume", false, "Manual pause takes priority")
			continue
		}
		if _, ctrlErr := s.applyTaskControlWithCause(ctx, t, "resume", agent.AbortPausedByOrchestrator); ctrlErr != nil {
			runErrors = append(runErrors, fmt.Sprintf("Task #%d: %s", taskID, ctrlErr.Error()))
			s.recordScheduleHistoryBestEffort(item.ID, taskID, "resume", false, ctrlErr.Error())
			continue
		}
		started++
		if pauseErr := s.m.pg.SetSchedulePaused(item.ID, taskID, false); pauseErr != nil {
			log.Printf("[schedule %d] clear schedule pause for task %d: %v", item.ID, taskID, pauseErr)
		}
		message := "Run now"
		if !managed && forceManualPause {
			message = "Run now (explicitly resume manually paused tasks)"
		}
		s.recordScheduleHistoryBestEffort(item.ID, taskID, "resume", true, message)
	}
	assert.That(started >= 0, "started count must be non-negative")
	return started, runErrors
}
