package server

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

// importTrafficHAR handles POST /api/traffic/import/har and loads a HAR 1.2 JSON
// capture into the traffic store.
func (s *Server) importTrafficHAR(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, traffic.MaxHARImportBytes+1)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "HAR payload exceeds 32 MiB limit")
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read HAR body: "+err.Error())
		return
	}
	res, err := tr.ImportHAR(context.WithoutCancel(r.Context()), raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	assert.That(res.Imported >= 0, "HAR import count must be non-negative")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) resolveHARScopeHosts(rawTaskID string) (hosts []string, scoped bool, status int, msg string) {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	if rawTaskID == "" {
		return nil, false, 0, ""
	}
	if s.m.Assets() == nil {
		return nil, true, http.StatusServiceUnavailable, "asset store unavailable"
	}
	taskID, err := strconv.ParseInt(rawTaskID, 10, 64)
	if err != nil || taskID <= 0 || s.m.ResolveTask(rawTaskID) == nil {
		return nil, true, http.StatusNotFound, "task not found"
	}
	hosts, err = s.m.Assets().HostsByTaskWithSources(taskID)
	if err != nil {
		return nil, true, http.StatusInternalServerError, err.Error()
	}
	assert.That(taskID > 0, "resolved task id must be positive")
	return hosts, true, 0, ""
}

func writeHARBytes(w http.ResponseWriter, exported, totalMatched int, truncated bool, truncatedReason string, data []byte) {
	assert.That(w != nil, "response writer must not be nil")
	stamp := time.Now().UTC().Format("20060102-150405")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="lantern-traffic-`+stamp+`.har"`)
	w.Header().Set("X-Lantern-HAR-Exported", strconv.Itoa(exported))
	w.Header().Set("X-Lantern-HAR-Total-Matched", strconv.Itoa(totalMatched))
	if truncated {
		w.Header().Set("X-Lantern-HAR-Truncated", "true")
		w.Header().Set("X-Lantern-HAR-Truncated-Reason", truncatedReason)
	}
	w.WriteHeader(http.StatusOK)
	assert.That(len(data) > 0, "HAR payload must not be empty")
	if _, err := w.Write(data); err != nil {
		log.Printf("[traffic] write HAR response: %v", err)
	}
}

// exportTrafficHAR handles GET /api/traffic/export/har and exports filtered
// traffic exchanges as a HAR 1.2 document.
func (s *Server) exportTrafficHAR(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store unavailable")
		return
	}
	q := r.URL.Query()
	taskHosts, taskScoped, status, msg := s.resolveHARScopeHosts(strings.TrimSpace(q.Get("task_id")))
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	if taskScoped && len(taskHosts) == 0 {
		emptyHAR := []byte(`{"log":{"version":"1.2","creator":{"name":"Lantern","version":"v0.3.32"},"entries":[]}}`)
		writeHARBytes(w, 0, 0, false, "", emptyHAR)
		return
	}
	pageQuery := traffic.PageQuery{
		Hosts:   taskHosts,
		Host:    q.Get("host"),
		Method:  q.Get("method"),
		Query:   q.Get("q"),
		Body:    q.Get("body"),
		Path:    q.Get("path"),
		Status:  q.Get("status"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)),
		RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
	}
	exp, err := tr.ExportHAR(r.Context(), pageQuery)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	assert.That(exp.Exported >= 0, "HAR export count must be non-negative")
	writeHARBytes(w, exp.Exported, exp.TotalMatched, exp.Truncated, exp.TruncatedReason, exp.Data)
}
