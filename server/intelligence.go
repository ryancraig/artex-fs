package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

func intelligenceError(w http.ResponseWriter, err error) {
	assert.That(w != nil && err != nil, "response writer and error must not be nil")
	switch {
	case errors.Is(err, db.ErrIntelligenceInvalid):
		writeErr(w, 400, err.Error())
	case errors.Is(err, db.ErrIntelligenceNotFound):
		writeErr(w, 404, "intelligence not found or outside the current scope")
	default:
		writeErr(w, 500, err.Error())
	}
	assert.That(w != nil, "intelligence error response written")
}

func (s *Server) intelligenceFilter(w http.ResponseWriter, r *http.Request) (db.IntelligenceFilter, bool) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	f := db.IntelligenceFilter{}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid id")
		return f, false
	}
	if r.PathValue("scope") == "assets" {
		f.AssetID = id
	} else {
		f.TaskID = id
	}
	var exists bool
	var err error
	if f.TaskID > 0 {
		err = s.m.pg.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists)
	} else {
		err = s.m.pg.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1)`, id).Scan(&exists)
	}
	if err != nil {
		intelligenceError(w, err)
		return f, false
	}
	if !exists {
		writeErr(w, 404, "task or asset not found")
		return f, false
	}
	q := r.URL.Query()
	f.Kind = q.Get("kind")
	f.Status = q.Get("status")
	f.Query = q.Get("q")
	if v, parseErr := strconv.Atoi(q.Get("limit")); parseErr == nil {
		f.Limit = v
	}
	if v, parseErr := strconv.Atoi(q.Get("offset")); parseErr == nil {
		f.Offset = v
	}
	if len(f.Query) > 500 {
		writeErr(w, 400, "search keyword too long")
		return f, false
	}
	assert.That(f.TaskID > 0 || f.AssetID > 0, "intelligence filter must target a task or asset")
	return f, true
}

func (s *Server) listIntelligence(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	f, ok := s.intelligenceFilter(w, r)
	if !ok {
		return
	}
	page, err := s.m.pg.ListIntelligence(r.Context(), f)
	if err != nil {
		intelligenceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	assert.That(page != nil, "intelligence page must not be nil")
	writeJSON(w, 200, page)
}

func (s *Server) getIntelligence(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	f, ok := s.intelligenceFilter(w, r)
	if !ok {
		return
	}
	id, ok := pathInt(r, "intelID")
	if !ok {
		writeErr(w, 400, "invalid intelligence id")
		return
	}
	item, err := s.m.pg.GetIntelligence(r.Context(), id)
	if err != nil {
		intelligenceError(w, err)
		return
	}
	allowed := false
	if f.TaskID > 0 {
		err = s.m.pg.QueryRowContext(r.Context(), `SELECT $1::bigint=$2::bigint OR EXISTS(SELECT 1 FROM task_relations WHERE task_id=$1 AND source_task_id=$2)`, f.TaskID, item.TaskID).Scan(&allowed)
	} else {
		for _, assetID := range item.AssetIDs {
			if assetID == f.AssetID {
				allowed = true
			}
		}
	}
	if err != nil {
		intelligenceError(w, err)
		return
	}
	if !allowed {
		intelligenceError(w, db.ErrIntelligenceNotFound)
		return
	}
	item.Inherited = f.TaskID > 0 && item.TaskID != f.TaskID
	w.Header().Set("Cache-Control", "no-store")
	assert.That(item.ID > 0, "intelligence item id must be positive")
	writeJSON(w, 200, item)
}

func (s *Server) updateIntelligence(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	taskID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	id, ok := pathInt(r, "intelID")
	if !ok {
		writeErr(w, 400, "invalid intelligence id")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := decodeBody(w, r, 4096, "#IntelligenceStatusRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid request")
		return
	}
	if err := s.m.pg.UpdateIntelligenceStatus(r.Context(), taskID, id, req.Status); err != nil {
		intelligenceError(w, err)
		return
	}
	assert.That(id > 0, "updated intelligence id must be positive")
	writeJSON(w, 200, map[string]bool{"updated": true})
}
