package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// Manual goal CRUD endpoints write the same goal nodes as set_goals.
// Add and edit revive the task, and delete does not revive the task.

// listGoals returns all goals of the task.
func (s *Server) listGoals(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(t.ID != "", "task id must not be empty")
	writeJSON(w, 200, map[string]any{"goals": goalDTOs(goals)})
}

// addGoal saves a goal node, notifies the planner, and revives the task.
func (s *Server) addGoal(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot add a goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	var body struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#GoalRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "goal text must not be empty")
		return
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(body.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	id, err := t.Store.AddGoal(payload, "human")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if of, originErr := t.Store.OriginFactID(); originErr == nil && of > 0 && id > 0 {
		if linkErr := t.Store.Link(of, db.RelSpawns, id); linkErr != nil {
			log.Printf("[goals] link goal %d to origin fact %d: %v", id, of, linkErr)
		}
	}
	t.NotifyGoal([]string{text})
	s.reviveTask(context.WithoutCancel(r.Context()), t)
	node, readErr := t.Store.GetNode(id)
	if readErr != nil || node == nil {
		writeErr(w, 500, "failed to read the goal back after writing it")
		return
	}
	assert.That(node.ID == id, "read goal node id mismatch")
	writeJSON(w, 200, goalDTO(node))
}

// editGoal updates a goal node, notifies the planner, and revives the task.
func (s *Server) editGoal(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot edit the goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	var body struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	if decErr := decodeBody(w, r, defaultAPIMaxBodyBytes, "#GoalRequest", &body); decErr != nil {
		writeErr(w, bodyErrorStatus(decErr), "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "goal text must not be empty")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "goal not found")
		return
	}
	oldText := goalDTO(node).Text
	if updateErr := t.Store.UpdateGoalPayload(gid, text, strings.TrimSpace(body.VulnClass)); updateErr != nil {
		writeErr(w, 500, updateErr.Error())
		return
	}
	t.NotifyGoalEdited(oldText, text)
	s.reviveTask(context.WithoutCancel(r.Context()), t)
	updated, readErr := t.Store.GetNode(gid)
	if readErr != nil || updated == nil {
		writeErr(w, 500, "failed to read the goal back after updating it")
		return
	}
	assert.That(updated.ID == gid, "updated goal node id mismatch")
	writeJSON(w, 200, goalDTO(updated))
}

// deleteGoal deletes a goal node and notifies the planner without task revival.
func (s *Server) deleteGoal(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot delete the goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "goal not found")
		return
	}
	text := goalDTO(node).Text
	if delErr := t.Store.DeleteGoal(gid); delErr != nil {
		writeErr(w, 500, delErr.Error())
		return
	}
	t.NotifyGoalDeleted(text)
	assert.That(gid > 0, "deleted goal id must be positive")
	writeJSON(w, 200, map[string]bool{"ok": true})
}
