package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
)

// remarkFixture holds the task, the schedule and the server that the remark
// checks share.
type remarkFixture struct {
	m                 *Manager
	s                 *Server
	task              *Task
	taskID            int64
	schedule          *db.TaskSchedule
	original          *db.TaskSchedule
	originalLifecycle taskLifecycleState
	token             string
	handler           http.Handler
}

// request sends a PATCH request to the server of the fixture.
func (f *remarkFixture) request(t *testing.T, path, body string, authenticated bool) *httptest.ResponseRecorder {
	t.Helper()
	req := newTestRequest(t, http.MethodPatch, path, strings.NewReader(body))
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+f.token)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

// sameCalendarState tells if got keeps the calendar state and the task
// binding of the original schedule.
func (f *remarkFixture) sameCalendarState(got *db.TaskSchedule) bool {
	o := f.original
	return got.Status == o.Status && got.Enabled == o.Enabled && got.LastWindowKey == o.LastWindowKey &&
		got.LastError == o.LastError && got.LastTransitionAt.Equal(*o.LastTransitionAt) &&
		len(got.TaskIDs) == 1 && got.TaskIDs[0] == f.taskID
}

// checkTaskRemark checks that the task, the task list and the task DTO show
// the remark, and that the remark did not change the task lifecycle.
func (f *remarkFixture) checkTaskRemark(t *testing.T, expected string) {
	t.Helper()
	persisted, err := f.m.pg.GetTask(f.taskID)
	if err != nil || persisted.Remark != expected {
		t.Fatalf("persisted task: %+v %v", persisted, err)
	}
	listed, err := f.m.pg.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range listed {
		if item.ID == f.taskID {
			found = item.Remark == expected
		}
	}
	if !found {
		t.Fatal("task list lost remark")
	}
	dto := taskDTO(f.task, f.s.resolvedTaskStatus(f.task))
	if dto.Remark != expected || dto.Goal != "original goal" || dto.Description != "remark test description" {
		t.Fatal("task DTO lost remark or changed goal")
	}
	state := f.task.lifecycleSnapshot()
	if state.Status != f.originalLifecycle.Status || state.Paused != f.originalLifecycle.Paused || state.Queued != f.originalLifecycle.Queued {
		t.Fatal("remark changed task lifecycle")
	}
}

// checkScheduleRemark checks that the schedule and the schedule list show the
// remark, and that the remark did not change the calendar state.
func (f *remarkFixture) checkScheduleRemark(t *testing.T, expected string) {
	t.Helper()
	persisted, err := f.m.pg.GetTaskSchedule(f.schedule.ID)
	if err != nil || persisted.Remark != expected {
		t.Fatalf("persisted schedule: %+v %v", persisted, err)
	}
	if !f.sameCalendarState(persisted) {
		t.Fatal("remark changed calendar state or bindings")
	}
	listed, err := f.m.pg.ListTaskSchedules()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range listed {
		if item.ID == f.schedule.ID {
			found = item.Remark == expected
		}
	}
	if !found {
		t.Fatal("schedule list lost remark")
	}
}

// checkRemarkPath saves remarks through path, checks where they show, and
// checks the validation of the endpoint.
func (f *remarkFixture) checkRemarkPath(t *testing.T, path string, isTask bool) {
	for _, remark := range []string{"  Multi-byte notes 📝\nsecond line <script>alert(1)</script>  ", strings.Repeat("📝", maxRemarkRunes), ""} {
		body := mustMarshal(t, map[string]string{"remark": remark})
		rec := f.request(t, path, string(body), true)
		if rec.Code != http.StatusOK {
			t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
		}
		var response struct {
			Remark string `json:"remark"`
		}
		if unmarshalErr := json.Unmarshal(rec.Body.Bytes(), &response); unmarshalErr != nil {
			t.Fatal(unmarshalErr)
		}
		expected := strings.TrimSpace(remark)
		if response.Remark != expected {
			t.Fatal("response remark mismatch")
		}
		if isTask {
			f.checkTaskRemark(t, expected)
		} else {
			f.checkScheduleRemark(t, expected)
		}
	}
	cases := []struct {
		body          string
		authenticated bool
		status        int
	}{
		{`{}`, true, 400}, {`{"remark":null}`, true, 400}, {`{"remark":123}`, true, 400}, {`{`, true, 400},
		{`{"remark":"` + strings.Repeat("文", maxRemarkRunes+1) + `"}`, true, 400},
		{`{"remark":"` + strings.Repeat("x", maxTaskMetadataRequestSize) + `"}`, true, 413},
		{`{"remark":"denied"}`, false, 401},
	}
	for _, tc := range cases {
		rec := f.request(t, path, tc.body, tc.authenticated)
		if rec.Code != tc.status {
			t.Fatalf("validation status=%d want=%d body=%s", rec.Code, tc.status, rec.Body.String())
		}
	}
}

// checkScheduleRename checks that a schedule rename keeps the remark and the
// calendar state, and that an invalid rename changes nothing.
func (f *remarkFixture) checkScheduleRename(t *testing.T, note string) {
	t.Helper()
	metadataPath := fmt.Sprintf("/api/schedules/%d/metadata", f.schedule.ID)
	rec := f.request(t, metadataPath, `{"name":"  inline rename  "}`, true)
	if rec.Code != 200 {
		t.Fatalf("schedule rename: %d %s", rec.Code, rec.Body.String())
	}
	renamed, err := f.m.pg.GetTaskSchedule(f.schedule.ID)
	if err != nil {
		t.Fatal(err)
	}
	if renamed.Name != "inline rename" || renamed.Remark != note || !f.sameCalendarState(renamed) {
		t.Fatalf("rename changed calendar state or metadata: %+v", renamed)
	}
	for _, body := range []string{`{}`, `{"name":null}`, `{"name":" "}`, `{"name":123}`, `{"name":"` + strings.Repeat("文", maxTaskNameRunes+1) + `"}`, `{"name":"must not apply","remark":"` + strings.Repeat("文", maxRemarkRunes+1) + `"}`} {
		if rec := f.request(t, metadataPath, body, true); rec.Code != 400 {
			t.Fatalf("invalid rename: %d %s", rec.Code, rec.Body.String())
		}
	}
	unchanged, err := f.m.pg.GetTaskSchedule(f.schedule.ID)
	if err != nil || unchanged.Name != "inline rename" || unchanged.Remark != note {
		t.Fatalf("invalid patch partially changed metadata: %+v %v", unchanged, err)
	}
	if rec := f.request(t, metadataPath, `{"name":"denied"}`, false); rec.Code != 401 {
		t.Fatalf("rename auth: %d", rec.Code)
	}
}

func TestRemarksRoundTripPreservesExecutionState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer closeManagerForTest(t, m)
	task, err := m.CreateTask("remark test description", "original goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustParseID(t, task.ID)
	defer func() { checkCleanup(t, "delete task", m.pg.DeleteTask(taskID)) }()
	scheduleInput := db.TaskScheduleInput{Name: "remark schedule", Enabled: false, ScheduleType: "once", RunDate: "2099-01-01", StartTime: "09:00", TaskIDs: []int64{taskID}}
	schedule, err := m.pg.CreateTaskSchedule(scheduleInput)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { checkCleanup(t, "delete schedule", m.pg.DeleteTaskSchedule(schedule.ID)) }()
	if _, execErr := m.pg.ExecContext(t.Context(), `UPDATE task_schedules SET status='completed',last_window_key='preserve-window',last_error='preserve-error',last_transition_at=now() WHERE id=$1`, schedule.ID); execErr != nil {
		t.Fatal(execErr)
	}
	original, err := m.pg.GetTaskSchedule(schedule.ID)
	if err != nil {
		t.Fatal(err)
	}
	originalLifecycle := task.lifecycleSnapshot()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), BuildInfo{})
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &remarkFixture{
		m: m, s: s, task: task, taskID: taskID, schedule: schedule, original: original,
		originalLifecycle: originalLifecycle, token: token, handler: s.Handler(),
	}
	taskPath := "/api/tasks/" + task.ID
	schedulePath := fmt.Sprintf("/api/schedules/%d/remark", schedule.ID)
	for _, path := range []string{taskPath, schedulePath} {
		t.Run(path, func(t *testing.T) {
			f.checkRemarkPath(t, path, path == taskPath)
		})
	}
	// A normal rename/pin patch must preserve a previously saved remark.
	note := "task notes to keep"
	if _, updateErr := m.UpdateTaskMetadata(task.ID, db.TaskPatch{Remark: &note}); updateErr != nil {
		t.Fatal(updateErr)
	}
	rec := f.request(t, taskPath, `{"name":"new name","pinned":true}`, true)
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(note)) {
		t.Fatalf("rename lost remark: %s", rec.Body.String())
	}
	note = "schedule notes to keep"
	if _, updateErr := m.pg.UpdateTaskScheduleRemark(schedule.ID, note); updateErr != nil {
		t.Fatal(updateErr)
	}
	f.checkScheduleRename(t, note)
	scheduleInput.Name = "new schedule name"
	updated, err := m.pg.UpdateTaskSchedule(schedule.ID, scheduleInput)
	if err != nil || updated.Remark != note {
		t.Fatalf("schedule edit lost remark: %+v %v", updated, err)
	}
	for _, path := range []string{"/api/tasks/9223372036854775807", "/api/schedules/9223372036854775807/remark"} {
		if rec := f.request(t, path, `{"remark":"missing"}`, true); rec.Code != 404 {
			t.Fatalf("missing record: %d %s", rec.Code, rec.Body.String())
		}
	}
}
