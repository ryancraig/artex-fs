package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const maxTaskTemplateRequestBytes = 512 << 10

// taskTemplateRequest uses pointers so PATCH requests tell omitted fields from
// explicit values.
type taskTemplateRequest struct {
	Name           *string                `json:"name"`
	Description    *string                `json:"description"`
	Goal           *string                `json:"goal"`
	Remark         *string                `json:"remark"`
	CategoryID     *int64                 `json:"category_id"`
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules"`
	WorkerCount    *int                   `json:"worker_count"`
}

// decodeTaskTemplateRequest decodes the body into req and returns top-level JSON keys.
func decodeTaskTemplateRequest(w http.ResponseWriter, r *http.Request, req *taskTemplateRequest) (map[string]struct{}, bool) {
	assert.That(w != nil && r != nil && req != nil, "writer, request, and target must not be nil")
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskTemplateRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return nil, false
	}
	var raw map[string]json.RawMessage
	if unmarshalErr := json.Unmarshal(body, &raw); unmarshalErr != nil {
		writeErr(w, http.StatusBadRequest, unmarshalErr.Error())
		return nil, false
	}
	if unmarshalErr := json.Unmarshal(body, req); unmarshalErr != nil {
		writeErr(w, http.StatusBadRequest, unmarshalErr.Error())
		return nil, false
	}
	present := make(map[string]struct{}, len(raw))
	for k := range raw {
		present[k] = struct{}{}
	}
	assert.That(len(present) == len(raw), "present key set size must match raw map")
	return present, true
}

func validateTaskTemplateRequest(req taskTemplateRequest) error {
	checks := []struct {
		name  string
		value *string
		limit int
	}{
		{name: "name", value: req.Name, limit: db.MaxTaskTemplateNameRunes},
		{name: "description", value: req.Description, limit: db.MaxTaskTemplateTextRunes},
		{name: "goal", value: req.Goal, limit: db.MaxTaskTemplateTextRunes},
		{name: "remark", value: req.Remark, limit: db.MaxTaskRemarkRunes},
	}
	for _, check := range checks {
		if check.value == nil {
			continue
		}
		value := strings.TrimSpace(*check.value)
		if check.name == "name" {
			value = strings.Join(strings.Fields(value), " ")
		}
		if utf8.RuneCountInString(value) > check.limit {
			if check.name == "remark" {
				return fmt.Errorf("remark must be at most %d characters", check.limit)
			}
			return fmt.Errorf("%s must be at most %d characters", check.name, check.limit)
		}
	}
	if req.WorkerCount != nil {
		if *req.WorkerCount < 0 {
			return fmt.Errorf("worker count must not be negative")
		}
		if *req.WorkerCount > db.MaxTaskWorkerCount {
			return fmt.Errorf("worker count must be at most %d", db.MaxTaskWorkerCount)
		}
	}
	assert.That(len(checks) == 4, "template check count mismatch")
	return nil
}

func writeTaskTemplateErr(w http.ResponseWriter, err error) {
	assert.That(w != nil && err != nil, "writer and error must not be nil")
	switch {
	case errors.Is(err, db.ErrTaskTemplateInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrTaskTemplateNameConflict):
		writeErr(w, http.StatusConflict, "template name already exists")
	case errors.Is(err, db.ErrTaskTemplateNotFound):
		writeErr(w, http.StatusNotFound, "task template not found")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
	assert.That(w != nil, "task template error written")
}

func (s *Server) pgListTaskTemplates(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	templates, err := pg.ListTaskTemplates()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	assert.That(templates != nil || len(templates) == 0, "templates slice must be valid")
	writeJSON(w, http.StatusOK, map[string]any{"templates": templates})
}

func (s *Server) pgCreateTaskTemplate(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req taskTemplateRequest
	if _, ok := decodeTaskTemplateRequest(w, r, &req); !ok {
		return
	}
	if err := validateTaskTemplateRequest(req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid intercept/allow rules: "+err.Error())
		return
	}
	workerCount := 0
	if req.WorkerCount != nil {
		workerCount = *req.WorkerCount
	}
	template, err := pg.CreateTaskTemplate(db.TaskTemplateInput{
		Name:           stringValue(req.Name),
		Description:    stringValue(req.Description),
		Goal:           stringValue(req.Goal),
		Remark:         stringValue(req.Remark),
		CategoryID:     req.CategoryID,
		InterceptRules: rules,
		WorkerCount:    workerCount,
	})
	if err != nil {
		writeTaskTemplateErr(w, err)
		return
	}
	assert.That(template != nil, "created template must not be nil")
	writeJSON(w, http.StatusCreated, template)
}

func buildTaskTemplatePatch(req taskTemplateRequest, present map[string]struct{}) (db.TaskTemplatePatch, string) {
	assert.That(present != nil, "present key set must not be nil")
	_, catPresent := present["category_id"]
	_, rulesPresent := present["intercept_rules"]
	_, remarkPresent := present["remark"]
	_, workerPresent := present["worker_count"]
	if req.Name == nil && req.Description == nil && req.Goal == nil && !catPresent && !rulesPresent && !remarkPresent && !workerPresent {
		return db.TaskTemplatePatch{}, "at least one of name, description, goal, remark, category_id, intercept_rules or worker_count is required"
	}
	patch := db.TaskTemplatePatch{Name: req.Name, Description: req.Description, Goal: req.Goal}
	if remarkPresent {
		if req.Remark == nil {
			empty := ""
			patch.Remark = &empty
		} else {
			patch.Remark = req.Remark
		}
	}
	if catPresent {
		patch.SetCategoryID = true
		patch.CategoryID = req.CategoryID
	}
	if rulesPresent {
		rules, err := buildTaskInterceptRules(req.InterceptRules)
		if err != nil {
			return db.TaskTemplatePatch{}, "invalid intercept/allow rules: " + err.Error()
		}
		patch.SetInterceptRules = true
		patch.InterceptRules = rules
	}
	if workerPresent {
		n := 0
		if req.WorkerCount != nil {
			n = *req.WorkerCount
		}
		patch.WorkerCount = &n
	}
	assert.That(len(present) > 0, "patch must have at least one present key")
	return patch, ""
}

func (s *Server) pgUpdateTaskTemplate(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad task template id")
		return
	}
	var req taskTemplateRequest
	present, ok := decodeTaskTemplateRequest(w, r, &req)
	if !ok {
		return
	}
	if err := validateTaskTemplateRequest(req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	patch, msg := buildTaskTemplatePatch(req, present)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	template, err := pg.PatchTaskTemplate(id, patch)
	if err != nil {
		writeTaskTemplateErr(w, err)
		return
	}
	assert.That(template != nil, "updated template must not be nil")
	writeJSON(w, http.StatusOK, template)
}

func (s *Server) pgDeleteTaskTemplate(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad task template id")
		return
	}
	deleted, err := pg.DeleteTaskTemplate(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "task template not found")
		return
	}
	assert.That(id > 0, "deleted template id must be positive")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
