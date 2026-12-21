package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// Manual constraint CRUD endpoints and prompt-scope toggles.
// Changes to constraints do not wake the planner; the next round reads them.

// Settings keys for prompt scope switches. Both default to true.
const (
	settingConstraintsInjectPlanner = "constraints_inject_planner"
	settingConstraintsInjectWorker  = "constraints_inject_worker"
)

// constraintInjectPlanner reports if the planner prompt includes constraints.
func (s *Server) constraintInjectPlanner() bool {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	return s.m.pg.GetBool(settingConstraintsInjectPlanner, true)
}

func (s *Server) constraintInjectWorker() bool {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	return s.m.pg.GetBool(settingConstraintsInjectWorker, true)
}

// listConstraints returns all constraints of the task.
func (s *Server) listConstraints(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rows, err := t.Store.ListConstraints()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(t.ID != "", "task id must not be empty")
	writeJSON(w, 200, map[string]any{"constraints": constraintDTOs(rows)})
}

// addConstraint saves one constraint for the task.
func (s *Server) addConstraint(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot add a constraint")
		return
	}
	defer s.engine.decInflight(t.ID)

	var body struct {
		Text string `json:"text"`
		Kind string `json:"kind"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ConstraintRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "constraint text must not be empty")
		return
	}
	kind := normalizeConstraintKind(body.Kind)
	if kind == "" {
		writeErr(w, 400, "kind must be allow or deny")
		return
	}
	id, err := t.Store.AddConstraint(kind, text, "human")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(id > 0, "added constraint id must be positive")
	writeJSON(w, 200, ConstraintDTO{ID: strconv.FormatInt(id, 10), Kind: kind, Text: text, Origin: "human"})
}

// editConstraint updates one constraint for the task.
func (s *Server) editConstraint(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot edit the constraint")
		return
	}
	defer s.engine.decInflight(t.ID)

	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil || cid <= 0 {
		writeErr(w, 400, "bad constraint id")
		return
	}
	var body struct {
		Text string `json:"text"`
		Kind string `json:"kind"`
	}
	if decErr := decodeBody(w, r, defaultAPIMaxBodyBytes, "#ConstraintRequest", &body); decErr != nil {
		writeErr(w, bodyErrorStatus(decErr), "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "constraint text must not be empty")
		return
	}
	kind := normalizeConstraintKind(body.Kind)
	if kind == "" {
		writeErr(w, 400, "kind must be allow or deny")
		return
	}
	if updateErr := t.Store.UpdateConstraint(cid, kind, text); updateErr != nil {
		writeErr(w, 500, updateErr.Error())
		return
	}
	assert.That(cid > 0, "updated constraint id must be positive")
	writeJSON(w, 200, ConstraintDTO{ID: strconv.FormatInt(cid, 10), Kind: kind, Text: text})
}

// deleteConstraint deletes one constraint for the task.
func (s *Server) deleteConstraint(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot delete the constraint")
		return
	}
	defer s.engine.decInflight(t.ID)

	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil || cid <= 0 {
		writeErr(w, 400, "bad constraint id")
		return
	}
	if delErr := t.Store.DeleteConstraint(cid); delErr != nil {
		writeErr(w, 500, delErr.Error())
		return
	}
	assert.That(cid > 0, "deleted constraint id must be positive")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// normalizeConstraintKind trims and checks kind; it returns "" if invalid.
func normalizeConstraintKind(k string) string {
	k = strings.TrimSpace(strings.ToLower(k))
	if k == "allow" || k == "deny" {
		return k
	}
	return ""
}

// constraintDTOs converts db constraint rows into API DTOs.
func constraintDTOs(in []db.Constraint) []ConstraintDTO {
	out := make([]ConstraintDTO, 0, len(in))
	for _, c := range in {
		out = append(out, ConstraintDTO{
			ID:     strconv.FormatInt(c.ID, 10),
			Kind:   c.Kind,
			Text:   c.Text,
			Origin: c.Origin,
			TS:     rfc3339(c.CreatedAt),
		})
	}
	assert.That(len(out) == len(in), "dto slice length must match input")
	return out
}
