package server

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

// getTraffic returns one page of the recorded exchanges that match the filters.
func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}})
		return
	}
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 0)
	size := atoiDefault(q.Get("size"), 100)
	var taskHosts []string
	taskScoped := false
	if rawTaskID := strings.TrimSpace(q.Get("task_id")); rawTaskID != "" {
		taskScoped = true
		var ok bool
		if taskHosts, ok = s.trafficTaskHosts(w, rawTaskID); !ok {
			return
		}
	}
	if taskScoped && len(taskHosts) == 0 {
		writeJSON(w, 200, map[string]any{
			"enabled": s.m.TrafficEnabled(), "proxy": s.m.ProxyAddr(), "count": 0,
			"total": 0, "page": page, "size": size, "exchanges": []any{},
		})
		return
	}
	ex, matched, err := tr.Page(r.Context(), trafficPageQuery(q, taskHosts), page, size)
	if err != nil {
		log.Printf("[traffic] read the traffic page: %v", err)
	}
	count, err := tr.Count(r.Context()) // global total, for the stat card
	if err != nil {
		log.Printf("[traffic] count the traffic: %v", err)
	}
	if taskScoped {
		// matched already gives the scope of the task and all active filters.
		// Use it again, so each refresh does not do a second full SQLite scan.
		count = matched
	}
	writeJSON(w, 200, map[string]any{
		"enabled":   s.m.TrafficEnabled(), // the state of the capture switch
		"proxy":     s.m.ProxyAddr(),
		"count":     count,   // total recorded (unfiltered)
		"total":     matched, // rows that match the current filter (for the pages)
		"page":      page,
		"size":      size,
		"exchanges": trafficDTOs(ex),
	})
}

// trafficPageQuery makes the page filter from the URL query values.
func trafficPageQuery(q url.Values, taskHosts []string) traffic.PageQuery {
	assert.That(q != nil, "query values must not be nil")
	return traffic.PageQuery{
		Hosts:   taskHosts,
		Host:    q.Get("host"),
		Method:  q.Get("method"),
		Query:   q.Get("q"),
		Body:    q.Get("body"),
		Path:    q.Get("path"),
		Status:  q.Get("status"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)),
		RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
		Sort:    q.Get("sort"),
		Order:   q.Get("order"),
	}
}

// trafficTaskHosts returns the hosts of the task that rawTaskID names. It
// returns false after it writes an error answer.
func (s *Server) trafficTaskHosts(w http.ResponseWriter, rawTaskID string) (hosts []string, ok bool) {
	assert.That(s != nil && s.m != nil && rawTaskID != "", "server manager and task id must be set")
	taskID, err := strconv.ParseInt(rawTaskID, 10, 64)
	if err != nil || taskID <= 0 || s.m.ResolveTask(rawTaskID) == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return nil, false
	}
	hosts, err = s.m.Assets().HostsByTaskWithSources(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	return hosts, true
}

// getTrafficHosts returns the distinct recorded hosts with counts, for the
// target list of the page (select a host to filter the list, then delete it).
func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	var hosts []string
	if rawTaskID := strings.TrimSpace(r.URL.Query().Get("task_id")); rawTaskID != "" {
		var ok bool
		if hosts, ok = s.trafficTaskHosts(w, rawTaskID); !ok {
			return
		}
	}
	var result []traffic.HostCount
	var err error
	switch {
	case len(hosts) > 0:
		result, err = tr.HostsForScope(r.Context(), hosts)
	case r.URL.Query().Get("task_id") != "":
		result = []traffic.HostCount{}
	default:
		result, err = tr.Hosts(r.Context())
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": result})
}

// deleteTraffic deletes the recorded traffic of each host that contains the
// host text of the query. The host filter of the page also finds hosts by a
// part of the name, so the delete removes the hosts that the filter shows. It
// deletes the index rows and the file tree of each host. Then it deletes the
// blobs that no exchange uses now. An empty host gives 400. The answer has
// the number of deleted exchanges.
func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteHost(context.WithoutCancel(r.Context()), host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteTrafficHosts deletes the traffic of a set of EXACT hosts (JSON body
// {"hosts": [...]}). The page uses it to delete many selected hosts. The match
// is exact, so a delete of "api.example.com" keeps "api.example.com.cn".
// The answer has the number of deleted exchanges.
func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#DeleteTrafficHostsRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid body")
		return
	}
	hosts := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(context.WithoutCancel(r.Context()), hosts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteAllTraffic deletes each recorded exchange. Then it compacts the index,
// so the filesystem gets the space back. A full rewrite costs little only when
// the index is empty. The evidence of a finding is in the evidence store, and
// this function does not touch it. The answer has the number of deleted
// exchanges and the bytes that the index gave back.
func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil, "server and writer must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	n, reclaimed, err := tr.DeleteAll(context.WithoutCancel(r.Context()))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(r.Context(), id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"req": req, "resp": resp})
}

// getTrafficBlob streams one large body by its sha256. The exchange endpoint
// does not send a body that is larger than the inline limit. It sends a preview
// and an "@blob sha256:<hash>" pointer, and the UI gets the full body here.
// The function streams the body, because it is too large to keep in memory.
func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			log.Printf("[traffic] close blob %s: %v", strconv.Quote(hash), closeErr)
		}
	}()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[traffic] download of blob %s interrupted: %v", strconv.Quote(hash), err)
	}
}
