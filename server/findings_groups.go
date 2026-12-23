package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const maxFindingFollowUpRunes = 4000

func findingPaginationParam(raw string, fallback, upperBound int) int {
	value := atoiDefault(raw, fallback)
	if value <= 0 {
		value = fallback
	}
	if upperBound > 0 && value > upperBound {
		value = upperBound
	}
	assert.That(value > 0 || fallback <= 0, "pagination value must respect fallback")
	return value
}

// findingFilterFromQuery builds the shared findings filter from query values.
func findingFilterFromQuery(q url.Values) db.FindingFilter {
	return db.FindingFilter{
		Severity:      normFilter(q.Get("severity")),
		Status:        normFilter(q.Get("status")),
		VulnClass:     normFilter(q.Get("vulnclass")),
		TaskID:        normFilter(q.Get("task_id")),
		Query:         q.Get("q"),
		Sort:          q.Get("sort"),
		TimeDirection: q.Get("time_direction"),
		From:          strings.TrimSpace(q.Get("from")),
		To:            strings.TrimSpace(q.Get("to")),
		AssetScope:    strings.TrimSpace(q.Get("asset_scope")),
	}
}

// findingAssetTree serves the asset tree for all assets that match the filter.
func (s *Server) findingAssetTree(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tree, err := s.m.pg.BuildFindingAssetTree(findingFilterFromQuery(r.URL.Query()))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(tree != nil, "finding asset tree must not be nil")
	writeJSON(w, 200, tree)
}

// findingGroups serves the paged task-group summary for the global findings list.
func (s *Server) findingGroups(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	q := r.URL.Query()
	page := findingPaginationParam(q.Get("page"), 1, 0)
	limit := findingPaginationParam(q.Get("limit"), 10, 100)
	groups, total, findingTotal, err := s.m.pg.ListFindingGroups(findingFilterFromQuery(q), page, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if s.engine != nil {
		for i := range groups {
			if groups[i].TaskID == nil {
				continue
			}
			if task, ok := s.m.Task(i64s(*groups[i].TaskID)); ok {
				state := task.lifecycleSnapshot()
				groups[i].TaskStatus = s.resolvedTaskStatusFromSnapshot(task, state)
				groups[i].TaskStopReason = state.StopReason
			}
		}
	}
	assert.That(total >= 0 && findingTotal >= 0, "group totals must be non-negative")
	writeJSON(w, 200, map[string]any{
		"items":         groups,
		"total":         total,
		"finding_total": findingTotal,
		"page":          page,
		"page_size":     limit,
	})
}

func decodeDeepenFindingRequest(w http.ResponseWriter, r *http.Request) (description string, status int, msg string) {
	assert.That(w != nil && r != nil, "writer and request must not be nil")
	var req struct {
		Description string `json:"description"`
	}
	if err := decodeBody(w, r, 32<<10, "#DeepenFindingRequest", &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return "", http.StatusRequestEntityTooLarge, "request body too large"
		}
		return "", http.StatusBadRequest, "bad json: " + err.Error()
	}
	description = strings.TrimSpace(req.Description)
	switch {
	case description == "":
		return "", 400, "description is required"
	case utf8.RuneCountInString(description) > maxFindingFollowUpRunes:
		return "", 400, fmt.Sprintf("description must be at most %d characters", maxFindingFollowUpRunes)
	}
	assert.That(description != "", "deepen description must not be empty")
	return description, 0, ""
}

func (s *Server) resolveFindingOriginTask(id int64) (finding *db.Finding, t *Task, status int, msg string) {
	assert.That(s != nil && id > 0, "server and finding id must be valid")
	finding, err := s.m.pg.GetFinding(id)
	if err != nil {
		return nil, nil, 500, err.Error()
	}
	if finding == nil {
		return nil, nil, 404, "finding not found"
	}
	if finding.TaskID == nil || finding.NodeID == nil {
		return nil, nil, 409, "finding origin task or node is no longer available"
	}
	t, ok := s.m.Task(i64s(*finding.TaskID))
	if !ok || t == nil {
		return nil, nil, 409, "finding origin task is no longer available"
	}
	assert.That(finding.NodeID != nil && t.ID != "", "finding origin task and node must be valid")
	return finding, t, 0, ""
}

// deepenFinding adds a high-priority follow-up worker intent under the finding's
// source task and revives or queues the task.
func (s *Server) deepenFinding(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	description, status, msg := decodeDeepenFindingRequest(w, r)
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	finding, t, taskStatus, taskMsg := s.resolveFindingOriginTask(id)
	if taskStatus != 0 {
		writeErr(w, taskStatus, taskMsg)
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted")
		return
	}
	defer s.engine.decInflight(t.ID)

	audit := db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: "Manually submitted intent to deepen finding exploitation",
		Detail:  description,
	}
	intentID, audit, err := t.Store.AddFindingFollowUpIntent(id, *finding.NodeID, description, audit)
	if errors.Is(err, db.ErrFindingOriginUnavailable) {
		writeErr(w, 409, "finding origin task or node is no longer available")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued, err := s.admitTask(context.WithoutCancel(r.Context()), t, "resume")
	if err != nil {
		if rollbackErr := t.Store.DiscardOpenIntent(intentID); rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("discard follow-up intent %d: %w", intentID, rollbackErr))
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.engine.Broadcaster().Publish(t.ID, audit)
	s.engine.touch(t.ID)
	state := "open"
	if current, stateErr := t.Store.GetNode(intentID); stateErr == nil && current != nil {
		state = current.State
	}
	assert.That(intentID > 0, "follow-up intent id must be positive")
	writeJSON(w, 200, map[string]any{
		"task_id":   t.ID,
		"intent_id": i64s(intentID),
		"state":     state,
		"queued":    queued,
	})
}
