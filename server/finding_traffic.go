package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/evidence"
	"github.com/infrashift/lantern/internal/assert"
)

func (s *Server) evidenceStore() *evidence.Store {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	return evidence.New(s.m.pg, s.m.traffic, filepath.Join(s.m.dir, "evidence"))
}

// seedFindingTrafficTools adds only new optional properties. It keeps edited
// descriptions, the properties that are there, agent bindings and disabled
// flags. The one-time flag also keeps a later user unbind of the evidence
// reader.
func (s *Server) seedFindingTrafficTools(ctx context.Context) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	const flag = "finding_traffic_tools_v1"
	v, _, err := s.m.pg.GetSetting(flag)
	if err != nil {
		log.Printf("[evidence] read finding traffic tools flag: %v", err)
	}
	if v == "true" {
		return
	}
	for _, key := range []string{"report_finding", "update_finding_report"} {
		if !s.upgradeFindingTrafficToolSchema(ctx, key) {
			return
		}
	}
	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		log.Printf("[evidence] read reporter agent: %v", err)
	}
	if reporter != nil {
		if err := s.m.pg.AddAgentToToolBinding("reporter", []string{"get_finding_traffic"}); err != nil {
			log.Printf("[evidence] bind get_finding_traffic to reporter: %v", err)
			return
		}
	}
	assert.That(flag != "", "finding traffic tools flag must not be empty")
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[evidence] set finding traffic tools flag: %v", err)
	}
}

// findingTrafficToolSchema returns the input schema of the tool key.
func (s *Server) findingTrafficToolSchema(key string) any {
	assert.That(s != nil && key != "", "server and tool key must be valid")
	if key == "update_finding_report" {
		return s.toolUpdateFindingReport().InputSchema()
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == key {
			return seed.Schema
		}
	}
	return nil
}

// upgradeFindingTrafficToolSchema adds the evidence property of the tool key
// to the stored tool schema when that property is not there. It returns false
// when the seed must stop.
func (s *Server) upgradeFindingTrafficToolSchema(ctx context.Context, key string) bool {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	raw, err := json.Marshal(s.findingTrafficToolSchema(key))
	if err != nil {
		log.Printf("[evidence] tool schema: %v", err)
		return false
	}
	var obj map[string]json.RawMessage
	if err = json.Unmarshal(raw, &obj); err != nil {
		return false
	}
	// BuiltinToolSeeds stores Schema as RawMessage; both forms marshal as JSON.
	var properties map[string]json.RawMessage
	if err = json.Unmarshal(obj["properties"], &properties); err != nil {
		return false
	}
	name := "traffic_refs"
	if key == "update_finding_report" {
		name = "evidence_version"
	}
	if len(properties[name]) == 0 {
		return false
	}
	_, err = s.m.pg.ExecContext(context.WithoutCancel(ctx), `UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, key, name, string(properties[name]))
	if err != nil {
		log.Printf("[evidence] upgrade tool %s: %v", key, err)
		return false
	}
	return true
}

func (s *Server) registerFindingTraffic(mux *http.ServeMux) {
	assert.That(s != nil && mux != nil, "server and mux must not be nil")
	base := "/api/exploration/findings/{id}/traffic"
	mux.HandleFunc("GET "+base, s.getFindingTraffic)
	mux.HandleFunc("POST "+base, s.bindFindingTraffic)
	mux.HandleFunc("PATCH "+base+"/{binding_id}", s.editFindingTraffic)
	mux.HandleFunc("DELETE "+base+"/{binding_id}", s.editFindingTraffic)
	mux.HandleFunc("PUT "+base+"/order", s.editFindingTraffic)
	mux.HandleFunc("GET "+base+"/{binding_id}", s.getFindingTrafficDetail)
	mux.HandleFunc("GET "+base+"/{binding_id}/body", s.getFindingTrafficBody)
}

func evidenceError(w http.ResponseWriter, err error) {
	assert.That(w != nil && err != nil, "writer and error must not be nil")
	status := http.StatusUnprocessableEntity
	if errors.Is(err, db.ErrEvidenceConflict) || errors.Is(err, db.ErrTaskArchiveState) {
		status = http.StatusConflict
	}
	if errors.Is(err, db.ErrFindingNotFound) || errors.Is(err, db.ErrEvidenceNotFound) {
		status = http.StatusNotFound
	}
	writeErr(w, status, err.Error())
}

func (s *Server) findingTrafficAccess(w http.ResponseWriter, r *http.Request, write bool) (int64, bool) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return 0, false
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return 0, false
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return 0, false
	}
	if taskID := r.URL.Query().Get("context_task"); taskID != "" {
		task := s.m.ResolveTask(taskID)
		if task == nil {
			writeErr(w, 404, "context task not found")
			return 0, false
		}
		_, inherited, allowed := findingProvenanceInTask(task, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return 0, false
		}
		if write && inherited {
			writeErr(w, 403, "inherited finding is read-only; modify it in the source task")
			return 0, false
		}
	}
	return id, true
}

func trafficSummary(in *db.FindingTraffic) *db.FindingTraffic {
	assert.That(in != nil, "finding traffic must not be nil")
	out := *in
	out.Bindings = append([]db.FindingTrafficBinding{}, in.Bindings...)
	for i := range out.Bindings {
		out.Bindings[i].Snapshot.ReqHead = ""
		out.Bindings[i].Snapshot.RespHead = ""
	}
	return &out
}

func (s *Server) getFindingTraffic(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	out, err := s.m.pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, trafficSummary(out))
}

func (s *Server) bindFindingTraffic(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := decodeBody(w, r, 1<<20, "#BindTrafficRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid body")
		return
	}
	if len(body.Refs) == 0 {
		writeErr(w, 400, "select at least one traffic record")
		return
	}
	out, err := s.evidenceStore().Bind(r.Context(), id, body.Refs)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, trafficSummary(out))
}

func (s *Server) editFindingTraffic(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Version *int64   `json:"version"`
		Role    *string  `json:"role"`
		Note    *string  `json:"note"`
		Order   []string `json:"binding_ids"`
	}
	if err := decodeBody(w, r, 1<<20, "#EditTrafficRequest", &body); err != nil || body.Version == nil {
		writeErr(w, 400, "version and a valid request body are required")
		return
	}
	bindingID, order, msg := parseEditTrafficTarget(r, body.Order)
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	err := s.m.pg.EditFindingTraffic(r.Context(), id, bindingID, *body.Version, body.Role, body.Note, r.Method == http.MethodDelete, order)
	if err != nil {
		evidenceError(w, err)
		return
	}
	s.getFindingTraffic(w, r)
}

// parseEditTrafficTarget reads the target of an edit: the new binding order
// for PUT, or else the binding ID of the path. It returns a message for a bad
// request.
func parseEditTrafficTarget(r *http.Request, rawOrder []string) (bindingID int64, order []int64, msg string) {
	assert.That(r != nil, "request must not be nil")
	if r.Method == http.MethodPut {
		if rawOrder == nil {
			return 0, nil, "binding_ids is required"
		}
		order, ok := parseTrafficBindingOrder(rawOrder)
		if !ok {
			return 0, nil, "invalid binding id"
		}
		return 0, order, ""
	}
	bindingID, err := strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
	if err != nil || bindingID <= 0 {
		return 0, nil, "invalid binding id"
	}
	return bindingID, nil, ""
}

// parseTrafficBindingOrder parses the binding IDs of a new order. It returns
// false when an ID is not a positive integer.
func parseTrafficBindingOrder(raw []string) (order []int64, ok bool) {
	order = make([]int64, 0, len(raw))
	for _, item := range raw {
		v, err := strconv.ParseInt(item, 10, 64)
		if err != nil || v <= 0 {
			return nil, false
		}
		order = append(order, v)
	}
	assert.That(len(order) == len(raw), "parsed binding order must have one ID for each input")
	return order, true
}

type evidencePreview struct {
	Content    string `json:"content"`
	Offset     int64  `json:"offset"`
	Total      int64  `json:"total"`
	NextOffset int64  `json:"next_offset"`
	Truncated  bool   `json:"truncated"`
	Binary     bool   `json:"binary"`
}

func readEvidencePreview(store *evidence.Store, snapshot db.TrafficEvidenceSnapshot, side string, offset, length int64) (out evidencePreview, err error) {
	if offset < 0 || length < 0 {
		return out, errors.New("offset / length must not be negative")
	}
	if length == 0 || length > 8192 {
		length = 8192
	}
	assert.That(store != nil, "evidence store must not be nil")
	f, total, err := store.OpenBody(snapshot, side)
	if err != nil {
		return out, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if offset > total {
		return out, errors.New("offset exceeds body length")
	}
	if _, err = f.Seek(offset, io.SeekStart); err != nil {
		return out, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, length))
	if err != nil {
		return out, err
	}
	// Leave an incomplete UTF-8 rune at the end for the next page. Explicit byte
	// offsets stay accepted; complete downloads always keep the original bytes.
	if offset+int64(len(raw)) < total && len(raw) >= utf8.UTFMax {
		raw = trimPartialRune(raw)
	}
	out = evidencePreview{Offset: offset, Total: total, NextOffset: offset + int64(len(raw)), Truncated: offset+int64(len(raw)) < total,
		Binary: bytes.IndexByte(raw, 0) >= 0 || (offset == 0 && !utf8.Valid(raw))}
	if out.Binary {
		out.Content = fmt.Sprintf("[binary body, %d bytes; download to view]", total)
	} else {
		out.Content = string(bytes.ToValidUTF8(raw, []byte("�")))
	}
	return out, nil
}

// trimPartialRune removes an incomplete UTF-8 rune at the end of raw.
func trimPartialRune(raw []byte) []byte {
	assert.That(len(raw) > 0, "raw body page must not be empty")
	start := len(raw) - 1
	for start > 0 && raw[start]&0xc0 == 0x80 {
		start--
	}
	if !utf8.FullRune(raw[start:]) {
		raw = raw[:start]
	}
	return raw
}

func (s *Server) getFindingTrafficDetail(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	bid, err := strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
	if err != nil || bid <= 0 {
		writeErr(w, 400, "invalid binding id")
		return
	}
	store := s.evidenceStore()
	b, err := store.Binding(r.Context(), id, bid)
	if err != nil {
		evidenceError(w, err)
		return
	}
	req, err := readEvidencePreview(store, b.Snapshot, "request", 0, 8192)
	if err != nil {
		evidenceError(w, err)
		return
	}
	resp, err := readEvidencePreview(store, b.Snapshot, "response", 0, 8192)
	if err != nil {
		evidenceError(w, err)
		return
	}
	result := map[string]any{"binding": b, "request": req, "response": resp}
	writeJSON(w, 200, result)
}

func (s *Server) getFindingTrafficBody(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	bid, err := strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
	if err != nil || bid <= 0 {
		writeErr(w, 400, "invalid binding id")
		return
	}
	side := r.URL.Query().Get("side")
	store := s.evidenceStore()
	// Resolve the binding under the evidence lock, then read the blob without it.
	// Both paths below take more time for a larger body. With the lock,
	// they can stop each evidence write until the client gets all the data.
	b, err := store.Binding(r.Context(), id, bid)
	if err != nil {
		evidenceError(w, err)
		return
	}
	if r.URL.Query().Get("download") == "1" {
		writeEvidenceDownload(w, store, b.Snapshot, bid, side)
		return
	}
	offset, length := int64(0), int64(8192)
	for name, dst := range map[string]*int64{"offset": &offset, "length": &length} {
		if raw := r.URL.Query().Get(name); raw != "" {
			v, parseErr := strconv.ParseInt(raw, 10, 64)
			if parseErr != nil {
				evidenceError(w, parseErr)
				return
			}
			*dst = v
		}
	}
	preview, err := readEvidencePreview(store, b.Snapshot, side, offset, length)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, preview)
}

// writeEvidenceDownload sends one side of a bound body as a file download.
func writeEvidenceDownload(w http.ResponseWriter, store *evidence.Store, snapshot db.TrafficEvidenceSnapshot, bid int64, side string) {
	assert.That(w != nil && store != nil, "writer and evidence store must not be nil")
	f, length, err := store.OpenBody(snapshot, side)
	if err != nil {
		evidenceError(w, err)
		return
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Printf("[evidence] close body of binding %d: %v", bid, cerr)
		}
	}()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"evidence-%d-%s.bin\"", bid, side))
	w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[evidence] write body of binding %d: %v", bid, err)
	}
}

func (s *Server) toolGetFindingTraffic() actool.CoreTool {
	assert.That(s != nil, "server must not be nil")
	return roTool("get_finding_traffic", "Read the real traffic evidence already bound to a finding; does not depend on the capture switch. finding_id uses the standalone finding record ID returned in the report_finding JSON (not the exploration node ID on the first line). First call without binding_id to get the list and version; an empty list is normal: for non-HTTP findings such as TCP, or when nothing was captured, the report can still be written from text/command evidence, and binding is not mandatory. When bindings exist, read the body in segments by binding_id, side (request/response) and offset. When writing the report, pass the version you read as evidence_version to update_finding_report, whose finding_id still uses the exploration node ID.",
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID      json.RawMessage `json:"finding_id"`
				BindingID      json.RawMessage `json:"binding_id"`
				Side           string          `json:"side"`
				Offset, Length int64
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id, bid := parseProfileID(a.FindingID), parseProfileID(a.BindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, false); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(a.BindingID) == 0 {
				list, err := s.m.pg.GetFindingTraffic(ctx, id)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(trafficSummary(list))
			}
			if a.Side == "" {
				a.Side = "response"
			}
			store := s.evidenceStore()
			b, err := store.Binding(ctx, id, bid)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			preview, err := readEvidencePreview(store, b.Snapshot, a.Side, a.Offset, a.Length)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			head := b.Snapshot.ReqHead
			if a.Side == "response" {
				head = b.Snapshot.RespHead
			}
			result := map[string]any{"binding_id": strconv.FormatInt(bid, 10), "head": head, "body": preview}
			return jsonResult(result)
		})
}
