package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/traffic"
)

// A retest proves its verdict with traffic that it recorded itself (ADR-0014).
// replay_finding_request sends the original request of the finding again
// through the recording proxy. This proof costs no model tokens. The record
// tool then checks each proof ID. The exchange must exist, the proxy must have
// recorded it after the retest started, and it must go to a host of the
// finding.

const (
	// replayMatchWait is how long the replay waits for the proxy to index the
	// exchange that it sent.
	replayMatchWait = 3 * time.Second
	// replayBodyPreview is the largest response body that the replay shows to
	// the model.
	replayBodyPreview = 4096
)

// noReplay tells the agent why the replay failed and to test by hand.
func noReplay(why string) error {
	assert.That(why != "", "a replay failure has a reason")
	return errors.New(why + "; the original request cannot be sent again. Test by hand with the traffic tools, then give the IDs of the traffic that this retest recorded")
}

// activeRetest returns the running retest of the conversation in ctx.
func (s *Server) activeRetest(ctx context.Context) (*db.FindingRetest, error) {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errors.New("the current session is not linked to a retest record; start the retest from the finding details")
	}
	if r.Status != "running" || r.StartedAt == nil {
		return nil, db.ErrRetestNotRunning
	}
	return r, nil
}

// checkRetestProof checks each proof traffic ID of a verdict.
func (s *Server) checkRetestProof(ctx context.Context, r *db.FindingRetest, ids []string) error {
	assert.That(s != nil && ctx != nil && r != nil, "server, context and retest must not be nil")
	if len(ids) == 0 {
		return nil
	}
	tr := s.m.Traffic()
	if tr == nil {
		return errors.New("the traffic store is not available, so the proof cannot be checked")
	}
	hosts, err := s.findingHosts(ctx, r.FindingID)
	if err != nil {
		return err
	}
	since := r.StartedAt.Unix()
	for _, id := range ids {
		id = strings.TrimSpace(id)
		meta, ok, metaErr := tr.Meta(ctx, id)
		if metaErr != nil {
			return metaErr
		}
		if problem := proofProblem(id, meta, ok, since, hosts); problem != "" {
			return errors.New(problem)
		}
	}
	return nil
}

// proofProblem tells why one exchange cannot prove a retest. It returns ""
// when the exchange is proof. Proof exists, the proxy recorded it at or after
// since, and it goes to a host of the finding.
func proofProblem(id string, meta traffic.ExchangeMeta, ok bool, since int64, hosts map[string]bool) string {
	assert.That(since > 0, "a retest has a start time")
	switch {
	case !ok:
		return fmt.Sprintf("proof traffic %s is not in the traffic store", id)
	case meta.TS < since:
		return fmt.Sprintf("proof traffic %s was recorded before this retest started; give traffic that this retest recorded", id)
	case len(hosts) > 0 && !hosts[strings.ToLower(meta.Host)]:
		return fmt.Sprintf("proof traffic %s goes to %s, which is not a host of this finding", id, meta.Host)
	}
	return ""
}

// findingHosts returns the host names of a finding: the target of its
// location and the hosts of its traffic evidence.
func (s *Server) findingHosts(ctx context.Context, findingID int64) (map[string]bool, error) {
	assert.That(s != nil && findingID > 0, "server and finding id must be valid")
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return nil, err
	}
	hosts := map[string]bool{}
	if f == nil {
		return hosts, nil
	}
	if target := strings.TrimSpace(f.Location.Target); target != "" {
		host := target
		if h, _, splitErr := net.SplitHostPort(target); splitErr == nil {
			host = h
		}
		hosts[strings.ToLower(host)] = true
	}
	ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if ft != nil {
		for _, b := range ft.Bindings {
			if u, parseErr := url.Parse(b.Snapshot.URL); parseErr == nil && u.Hostname() != "" {
				hosts[strings.ToLower(u.Hostname())] = true
			}
		}
	}
	return hosts, nil
}

// replayFindingRequest is the run function of replay_finding_request.
func (s *Server) replayFindingRequest(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	var a struct {
		Binding int `json:"binding"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	r, err := s.activeRetest(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	snap, err := s.retestBinding(ctx, r.FindingID, a.Binding)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	send, err := s.replayRequest(ctx, snap)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	out, err := s.sendReplay(ctx, send)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	out["original"] = map[string]any{"traffic_id": snap.SourceTrafficID, "status": snap.Status, "response_bytes": snap.RespLen}
	return jsonResult(out)
}

// retestBinding returns the traffic evidence at position index of a finding.
func (s *Server) retestBinding(ctx context.Context, findingID int64, index int) (db.TrafficEvidenceSnapshot, error) {
	assert.That(s != nil && findingID > 0, "server and finding id must be valid")
	ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return db.TrafficEvidenceSnapshot{}, err
	}
	if ft == nil || len(ft.Bindings) == 0 {
		return db.TrafficEvidenceSnapshot{}, noReplay("the finding has no traffic evidence")
	}
	if index < 0 || index >= len(ft.Bindings) {
		return db.TrafficEvidenceSnapshot{}, fmt.Errorf("binding must be from 0 to %d", len(ft.Bindings)-1)
	}
	return ft.Bindings[index].Snapshot, nil
}

// replayRequest rebuilds the original request of a traffic evidence snapshot
// from the traffic store.
func (s *Server) replayRequest(ctx context.Context, snap db.TrafficEvidenceSnapshot) (repeaterSendRequest, error) {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	tr := s.m.Traffic()
	if tr == nil || snap.SourceTrafficID == "" {
		return repeaterSendRequest{}, noReplay("the traffic store or the source exchange of the evidence is not available")
	}
	meta, ok, err := tr.Meta(ctx, snap.SourceTrafficID)
	if err != nil {
		return repeaterSendRequest{}, err
	}
	if !ok {
		return repeaterSendRequest{}, noReplay("the original exchange " + snap.SourceTrafficID + " is no longer in the traffic store")
	}
	raw, _, err := tr.Get(ctx, snap.SourceTrafficID)
	if err != nil {
		return repeaterSendRequest{}, err
	}
	return parseRecordedRequest(meta, raw)
}

// parseRecordedRequest reads the method, headers and body of a recorded
// request. It refuses a request whose body the store keeps only as a blob,
// because its body text is not complete.
func parseRecordedRequest(meta traffic.ExchangeMeta, raw string) (repeaterSendRequest, error) {
	assert.That(meta.ID != "", "exchange ID must not be empty")
	head, body, found := strings.Cut(raw, "\n\n")
	if !found {
		body = ""
	}
	if strings.Contains(body, "…[truncated] @blob sha256:") {
		return repeaterSendRequest{}, noReplay("the original request body is too large to send again")
	}
	lines := strings.Split(head, "\n")
	method := meta.Method
	headers := map[string]string{}
	for _, line := range lines[1:] {
		name, value, found := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !found || name == "" || strings.EqualFold(name, "Host") || strings.EqualFold(name, "Content-Length") {
			continue
		}
		headers[name] = strings.TrimSpace(value)
	}
	assert.That(len(lines) >= 1, "a recorded request has a request line")
	useProxy := true
	return repeaterSendRequest{Method: &method, URL: meta.URL, Headers: headers, Body: body, UseRecordingProxy: &useProxy}, nil
}

// sendReplay sends one replay through the recording proxy and finds the
// exchange that the proxy recorded.
func (s *Server) sendReplay(ctx context.Context, in repeaterSendRequest) (map[string]any, error) {
	assert.That(s != nil && in.Method != nil, "server and method must not be nil")
	target, status, msg := s.repeaterTarget(in.URL)
	if status != 0 {
		return nil, errors.New(msg)
	}
	if err := s.checkReplayScope(ctx, target.origin); err != nil {
		return nil, err
	}
	timeout := time.Duration(repeaterTimeoutMs(0)) * time.Millisecond
	sendCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := newRepeaterRequest(sendCtx, *in.Method, target, in)
	if err != nil {
		return nil, fmt.Errorf("build the request: %w", err)
	}
	transport := s.repeaterTransport(true, false)
	applyRepeaterOpaqueTarget(transport, req, target)
	client := &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: s.repeaterCheckRedirect}
	defer client.CloseIdleConnections()
	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("send: " + repeaterRedactError(err))
	}
	out := readRepeaterResponse(resp, *in.Method, target)
	if closeErr := resp.Body.Close(); closeErr != nil {
		return nil, closeErr
	}
	result := map[string]any{"status": out.Status, "url": out.URL, "response_bytes": out.BodyBytes, "body_preview": previewText(out.Body, replayBodyPreview)}
	id, err := s.waitReplayTraffic(ctx, *in.Method, in.URL, started.Unix())
	if err != nil {
		return nil, err
	}
	result["traffic_id"] = id
	if id == "" {
		result["note"] = "the proxy did not record this exchange, so it cannot be proof"
	}
	return result, nil
}

// checkReplayScope refuses a target that is not in the scope of the task of the
// retest.
func (s *Server) checkReplayScope(ctx context.Context, target *url.URL) error {
	assert.That(s != nil && target != nil, "server and target must not be nil")
	scope, err := s.toolScope(ctx)
	if err != nil {
		return fmt.Errorf("scope: %w", err)
	}
	port := 443
	if target.Scheme == "http" {
		port = 80
	}
	if p, convErr := strconv.Atoi(target.Port()); convErr == nil && p > 0 {
		port = p
	}
	if reason := scope.CheckTarget(target.Hostname(), port); reason != "" {
		return errors.New(reason)
	}
	return nil
}

// waitReplayTraffic waits until the traffic store has the exchange of a
// replay, and returns its ID. It returns "" when the wait ends first.
func (s *Server) waitReplayTraffic(ctx context.Context, method, rawURL string, since int64) (string, error) {
	assert.That(s != nil && method != "" && rawURL != "", "server, method and URL must be set")
	tr := s.m.Traffic()
	if tr == nil {
		return "", nil
	}
	deadline := time.Now().Add(replayMatchWait)
	for attempt := 0; attempt < 30; attempt++ {
		id, err := tr.LatestMatch(ctx, method, rawURL, since)
		if err != nil || id != "" || time.Now().After(deadline) {
			return id, err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "", nil
}

// previewText cuts text to at most limit bytes at a rune boundary.
func previewText(text string, limit int) string {
	assert.That(limit > 0, "limit must be positive")
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "…"
}

// attachLatestRetests puts the last completed retest of each finding on it, for
// the SARIF and envelope exports.
func (s *Server) attachLatestRetests(ctx context.Context, fs []*db.Finding) error {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		if f != nil && f.ID > 0 {
			ids = append(ids, f.ID)
		}
	}
	latest, err := s.m.pg.LatestFindingRetests(ctx, ids)
	if err != nil {
		return err
	}
	for _, f := range fs {
		if f != nil {
			f.LatestRetest = latest[f.ID]
		}
	}
	return nil
}
