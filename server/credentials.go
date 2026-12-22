package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/llmrec"
	"github.com/infrashift/lantern/traffic"
)

// credentialPollInterval is the slow recovery scan of the credential queue.
const credentialPollInterval = 30 * time.Second

// seedCredentialProcessor makes the credential processor agent one time.
func (s *Server) seedCredentialProcessor() {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	const flag = "credential_processor_seed_v1"
	if s.m.pg.GetBool(flag, false) {
		return
	}
	a, err := s.m.pg.GetAgentByKey(db.CredentialAgentKey)
	if err != nil {
		return
	}
	if a == nil {
		a, err = s.m.pg.CreateAgent(db.CredentialAgentKey, "Credential processor", "Credential processing controlled by the Agent switch: splits accounts, passwords, tokens and cookies; analyzes only reported content and never logs in on its own. Can be bound to its own model; at most one model call per record.")
		if err != nil {
			return
		}
		if err = s.m.pg.SeedPromptIfEmpty(a.ID, agent.CredentialProcessorPrompt()); err != nil {
			return
		}
		if err = s.m.pg.SetAgentMaxTurns(db.CredentialAgentKey, 1); err != nil {
			log.Printf("[credentials] set the max turns of the processor: %v", err)
		}
	}
	if err = s.m.pg.SetBool(flag, true); err != nil {
		log.Printf("[credentials] save the seed flag: %v", err)
	}
}

// credentialAgentOn reports if both the task intelligence switch and the
// credential agent switch are on.
func (s *Server) credentialAgentOn() bool {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	return s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) && s.m.pg.GetBool(db.SettingCredentialAgent, false)
}

// runCredentialProcessor processes the credential queue until the server stops.
func (s *Server) runCredentialProcessor() {
	assert.That(s != nil && s.ctx != nil, "server context must not be nil")
	// An event wakes the worker at once. The slow ticker is only a recovery
	// scan for rows that came before a wake event or after a process restart.
	ticker := time.NewTicker(credentialPollInterval)
	defer ticker.Stop()
	for s.ctx.Err() == nil {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		case <-s.credentialWake:
		}
		s.processNextCredentialJob()
	}
}

// processNextCredentialJob claims one credential job and processes it, if the
// switches are on and an operator enabled the agent.
func (s *Server) processNextCredentialJob() {
	assert.That(s != nil && s.ctx != nil, "server context must not be nil")
	if !s.credentialAgentOn() {
		return
	}
	a, err := s.m.pg.GetAgentByKey(db.CredentialAgentKey)
	if err != nil || a == nil || !a.Enabled {
		return
	}
	item, err := s.m.pg.ClaimCredentialJob(s.ctx, s.m.pg.GetBool(db.SettingCredentialTraffic, false), 0)
	if err != nil {
		if s.ctx.Err() == nil {
			log.Printf("[credentials] queue: %v", err)
		}
		return
	}
	if item == nil {
		return
	}
	s.processCredentialJob(s.ctx, item)
}

// processCredentialJob extracts the accounts of one credential report, finds
// the traffic that holds them, and saves the result.
func (s *Server) processCredentialJob(parent context.Context, item *db.Intelligence) {
	assert.That(s != nil && parent != nil && item != nil && item.Credentials != nil, "server, context, and credential job must be set")
	if !s.credentialAgentOn() {
		if err := s.m.pg.FinishCredentialJob(parent, item, *item.Credentials); err != nil {
			log.Printf("[credentials] release record #%d: %v", item.ID, err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	// A switch that goes off cancels a model call that runs now too.
	go s.watchCredentialSwitch(ctx, cancel)
	result := *item.Credentials
	conversationID := s.ensureCredentialConversation(item, &result)
	needsExtract := result.ForceExtract || result.SourceHash != db.CredentialSourceHash(item.Content) || result.Method == "" || (result.Error != "" && len(result.Accounts) == 0)
	result.State = "ready"
	result.ForceExtract = false
	result.Error = ""
	result.TrafficNote = ""
	sourceHash := db.CredentialSourceHash(item.Content)
	if needsExtract {
		s.extractCredentials(ctx, item, &result, sourceHash)
	}
	setCredentialNotes(&result)
	if result.State == "ready" && s.m.pg.GetBool(db.SettingCredentialTraffic, false) && ctx.Err() == nil {
		s.applyCredentialTraffic(ctx, item, &result)
	} else if !s.m.pg.GetBool(db.SettingCredentialTraffic, false) {
		result.TrafficState = "off"
	}
	if ctx.Err() != nil && result.State == "ready" {
		result.State = "error"
		result.Error = "processing was interrupted; the original content is kept and you can retry manually"
	}
	s.saveCredentialResult(parent, item, result, conversationID)
}

// watchCredentialSwitch cancels the job when a switch goes off. It returns
// when ctx ends.
func (s *Server) watchCredentialSwitch(ctx context.Context, cancel context.CancelFunc) {
	assert.That(s != nil && ctx != nil && cancel != nil, "server, context, and cancel must be set")
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !s.credentialAgentOn() {
				cancel()
				return
			}
		}
	}
}

// ensureCredentialConversation returns the conversation of the job. It makes
// one if the job has none, and stores its ID in result.
func (s *Server) ensureCredentialConversation(item *db.Intelligence, result *db.CredentialAnalysis) int64 {
	assert.That(s != nil && item != nil && result != nil, "server, job, and result must not be nil")
	if result.ConversationID != 0 {
		return result.ConversationID
	}
	c, err := s.m.pg.CreateConversation(db.CredentialAgentKey, "Credential processing · "+firstLine(item.Title, 42), nil)
	if err != nil {
		log.Printf("[credentials] make the conversation of record #%d: %v", item.ID, err)
		return 0
	}
	result.ConversationID = c.ID
	if _, err := s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: db.CredentialAgentKey, Kind: "user", Summary: "Credential report received; processing started", Detail: item.Content}); err != nil {
		log.Printf("[credentials] conversation %d: append activity failed: %v", c.ID, err)
	}
	return c.ID
}

// extractCredentials parses the accounts of the report again. It uses the
// JSON rules first and the credential agent if the rules do not apply.
func (s *Server) extractCredentials(ctx context.Context, item *db.Intelligence, result *db.CredentialAnalysis, sourceHash string) {
	assert.That(s != nil && item != nil && result != nil && sourceHash != "", "server, job, result, and source hash must be set")
	result.Accounts = nil
	if result.SourceHash != sourceHash {
		result.Traffic = nil
	}
	result.InputTokens = 0
	result.OutputTokens = 0
	result.Model = ""
	result.Note = ""
	if accounts, parsed := agent.ParseCredentialJSON(item.Content); parsed {
		result.Method = "rules"
		result.Accounts = accounts
	} else {
		result.Method = "agent"
		s.extractCredentialsWithAgent(ctx, item, result, sourceHash)
	}
	result.SourceHash = sourceHash
}

// extractCredentialsWithAgent asks the model of the credential agent, or the
// global model, for the accounts of the report.
func (s *Server) extractCredentialsWithAgent(ctx context.Context, item *db.Intelligence, result *db.CredentialAnalysis, sourceHash string) {
	assert.That(s != nil && item != nil && result != nil && len(sourceHash) >= 12, "server, job, result, and source hash must be set")
	prov, cfg, ok := s.agentBindingProvider(db.CredentialAgentKey)
	if !ok {
		prov, cfg, ok = s.globalProvider()
	}
	if !ok {
		result.State = "error"
		result.Error = "no model is available; select a model for the credential processor in the Agent settings, or activate a global model and retry"
		return
	}
	prompt := agent.CredentialProcessorPrompt()
	if a, err := s.m.pg.GetAgentByKey(db.CredentialAgentKey); err == nil && a != nil {
		if p, err := s.m.pg.CurrentPrompt(a.ID); err == nil && strings.TrimSpace(p) != "" {
			prompt = p
		}
	}
	callCtx := llmrec.WithTaskID(ctx, strconv.FormatInt(item.TaskID, 10))
	callCtx = llmrec.WithWorker(callCtx, db.CredentialAgentKey)
	callCtx = transcript.WithSessionID(callCtx, "credential-"+strconv.FormatInt(item.ID, 10)+"-"+sourceHash[:12])
	accounts, usage, err := agent.ExtractCredentials(callCtx, prov, prompt, item.Content, cfg.MaxTokens)
	result.Model = cfg.Model
	result.InputTokens = usage.InputTokens
	result.OutputTokens = usage.OutputTokens
	if err != nil {
		result.State = "error"
		result.Error = err.Error()
		return
	}
	result.Accounts = accounts
}

// setCredentialNotes sets the note of a ready result that has 100 or no accounts.
func setCredentialNotes(result *db.CredentialAnalysis) {
	assert.That(result != nil, "result must not be nil")
	if result.State == "ready" && len(result.Accounts) == 100 {
		result.Note = "At most 100 credential sets are extracted per record; the full details remain available in the original report"
	}
	if result.State == "ready" && len(result.Accounts) == 0 {
		result.Note = "No credentials that can be shown separately were recognized; the original text is kept"
	}
}

// applyCredentialTraffic finds the captured traffic that holds the accounts
// and adds it to the traffic references of the result.
func (s *Server) applyCredentialTraffic(ctx context.Context, item *db.Intelligence, result *db.CredentialAnalysis) {
	assert.That(s != nil && item != nil && result != nil, "server, job, and result must not be nil")
	matched, state, note := s.matchCredentialTraffic(ctx, item, result.Accounts)
	// The binding only adds. A later retry must keep the saved evidence, also
	// when the disposable traffic is gone after a purge.
	seen := map[string]bool{}
	merged := []db.CredentialTraffic{}
	for _, ref := range append(append([]db.CredentialTraffic{}, result.Traffic...), matched...) {
		if !seen[ref.ID] && len(merged) < 12 {
			seen[ref.ID] = true
			merged = append(merged, ref)
		}
	}
	result.Traffic = merged
	result.TrafficState = state
	result.TrafficNote = note
	if len(merged) > 0 {
		result.TrafficState = "ready"
		if len(matched) == 0 {
			result.TrafficNote = "Existing traffic references and matched snippets are kept; the original traffic may have been deleted or be temporarily unavailable"
		}
	}
	assert.That(len(result.Traffic) <= 12, "the result must keep at most 12 traffic references")
}

// saveCredentialResult saves the result of the job and writes it to the
// conversation of the job.
func (s *Server) saveCredentialResult(parent context.Context, item *db.Intelligence, result db.CredentialAnalysis, conversationID int64) {
	assert.That(s != nil && parent != nil && item != nil, "server, context, and job must not be nil")
	// Use a new limited save context without the cancel of the parent, so a
	// cancel can release the lease.
	finish, stop := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer stop()
	if err := s.m.pg.FinishCredentialJob(finish, item, result); err != nil {
		log.Printf("[credentials] save record #%d: %v", item.ID, err)
	}
	if conversationID <= 0 {
		return
	}
	detail, err := json.Marshal(result)
	if err != nil {
		log.Printf("[credentials] encode record #%d: %v", item.ID, err)
	}
	kind, summary := "result", "Credential processing complete"
	isError := result.State == "error"
	if isError {
		kind, summary = "text", "Credential processing failed: "+result.Error
	}
	if _, err := s.m.pg.AppendConvActivity(conversationID, db.Activity{Worker: db.CredentialAgentKey, Kind: kind, IsError: isError, Summary: summary, Detail: string(detail), InputTokens: intPtr(result.InputTokens), OutputTokens: intPtr(result.OutputTokens)}); err != nil {
		log.Printf("[credentials] conversation %d: append activity failed: %v", conversationID, err)
	}
	if err := s.m.pg.TouchConversation(conversationID); err != nil {
		log.Printf("[credentials] conversation %d: touch failed: %v", conversationID, err)
	}
}

// intPtr returns a pointer to a copy of v.
func intPtr(v int) *int { return &v }

var credentialURLs = regexp.MustCompile(`https?://[^\s<>"'，；）)]+`) // semscope: allow(NASA-P10-06) compiled regexp constant
var credentialTrafficIDs = regexp.MustCompile(`\b\d{8,}-\d{3,}\b`) // semscope: allow(NASA-P10-06) compiled regexp constant

// credentialHosts returns the hosts of the assets and URLs of the report. The
// value is true if the subdomains of the host also match.
func (s *Server) credentialHosts(item *db.Intelligence) map[string]bool {
	hosts := map[string]bool{}
	add := func(raw string, children bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err == nil && u.Hostname() != "" {
			host := strings.ToLower(u.Hostname())
			hosts[host] = hosts[host] || children
		}
	}
	if assets, err := s.m.Assets().GetByIDs(item.AssetIDs); err == nil {
		for _, a := range assets {
			switch a.Type {
			case "root_domain":
				add(a.Domain, true)
			case "service", "endpoint":
				add(a.URL, false)
				add(a.Domain, false)
				add(a.IP, false)
			case "subdomain":
				add(a.Domain, false)
			case "ip":
				add(a.IP, false)
			}
		}
	}
	for _, raw := range credentialURLs.FindAllString(item.Content+"\n"+item.Evidence, 16) {
		add(raw, false)
	}
	return hosts
}

// matchesCredentialHost reports if the host of raw is one of the hosts, or a
// subdomain of a host that allows them.
func matchesCredentialHost(raw string, hosts map[string]bool) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for known, children := range hosts {
		if host == known || children && strings.HasSuffix(host, "."+known) {
			return true
		}
	}
	return false
}

// credentialMatches reports if raw holds the secret of the account.
func credentialMatches(raw string, a db.CredentialAccount) bool {
	source := agent.CredentialSourceText(raw)
	// A response can hold a token or a cookie without a username.
	for _, secret := range []string{a.Token, a.Cookie} {
		if len(secret) >= 8 && strings.Contains(source, secret) {
			return true
		}
	}
	if len(a.Password) < 6 || !strings.Contains(source, a.Password) {
		return false
	}
	if a.Username != "" {
		return strings.Contains(source, a.Username)
	}
	return len(a.Password) >= 8
}

// credentialExcerpt returns at most 600 runes of raw, from 100 runes before
// the first secret of the accounts.
func credentialExcerpt(raw string, accounts []db.CredentialAccount) string {
	index := 0
	found := false
	for _, a := range accounts {
		for _, secret := range []string{a.Token, a.Cookie, a.Password} {
			if secret != "" {
				if at := strings.Index(raw, secret); at >= 0 {
					index = at
					found = true
					break
				}
			}
		}
		if found {
			break
		}
	}
	runes := []rune(raw[:index])
	start := len(runes) - 100
	if start < 0 {
		start = 0
	}
	all := []rune(raw)
	end := start + 600
	if end > len(all) {
		end = len(all)
	}
	return string(all[start:end])
}

// matchCredentialTraffic finds the captured traffic of the report hosts that
// holds the accounts. It returns the references, the state, and a note.
func (s *Server) matchCredentialTraffic(ctx context.Context, item *db.Intelligence, accounts []db.CredentialAccount) (refs []db.CredentialTraffic, state, note string) {
	assert.That(s != nil && s.m != nil && ctx != nil && item != nil, "server, context, and job must not be nil")
	bound := []db.CredentialTraffic{}
	if s.m.traffic == nil {
		return bound, "unavailable", "Traffic capture is not enabled or no traffic store is available"
	}
	hosts := s.credentialHosts(item)
	if len(hosts) == 0 {
		return bound, "unavailable", "No associated asset or URL to check against; traffic ownership was not guessed"
	}
	m := &credentialTrafficMatch{tr: s.m.traffic, hosts: hosts, accounts: accounts, seen: map[string]bool{}, bound: bound}
	for _, id := range credentialTrafficIDs.FindAllString(item.Evidence, 8) {
		m.inspect(ctx, id)
	}
	m.searchSecrets(ctx, credentialHostNames(hosts))
	if ctx.Err() != nil {
		return m.bound, "error", "Traffic matching was interrupted; you can retry manually"
	}
	if len(m.bound) == 0 {
		return m.bound, "none", "No captured traffic containing the matching credentials was found; the credential verification state is not changed because of this"
	}
	return m.bound, "ready", "Checked against the asset domains and the original credential text; traffic references and snippets are saved, and the snippets stay viewable after the original traffic is deleted"
}

// credentialHostNames returns at most 8 of the hosts, in sort order.
func credentialHostNames(hosts map[string]bool) []string {
	names := make([]string, 0, len(hosts))
	for host := range hosts {
		names = append(names, host)
	}
	sort.Strings(names)
	if len(names) > 8 {
		names = names[:8]
	}
	assert.That(len(names) <= 8, "the host list must hold at most 8 hosts")
	return names
}

// credentialTrafficMatch holds the state of one traffic match of a report.
// It reads only captured data. It sends no network request and does not try
// to log in.
type credentialTrafficMatch struct {
	tr        *traffic.Traffic
	hosts     map[string]bool
	accounts  []db.CredentialAccount
	seen      map[string]bool
	bound     []db.CredentialTraffic
	inspected int
	queries   int
}

// inspect reads the evidence of one exchange and binds it if it holds an
// account. It stops after 32 exchanges or 12 bound references.
func (m *credentialTrafficMatch) inspect(ctx context.Context, id string) {
	assert.That(m != nil && m.tr != nil && m.seen != nil, "match state must be set")
	if m.seen[id] || m.inspected >= 32 || len(m.bound) >= 12 || ctx.Err() != nil {
		return
	}
	m.seen[id] = true
	m.inspected++
	consumer := &credentialEvidenceConsumer{hosts: m.hosts, accounts: m.accounts, bound: &m.bound}
	if err := m.tr.ReadEvidence(ctx, []string{id}, consumer); err != nil {
		log.Printf("[credentials] read the evidence of traffic %s: %v", id, err)
	}
}

// searchSecrets searches the traffic of each host for each secret of the
// accounts, and inspects the exchanges that it finds.
func (m *credentialTrafficMatch) searchSecrets(ctx context.Context, names []string) {
	assert.That(m != nil && ctx != nil, "match state and context must not be nil")
	for _, a := range m.accounts {
		for _, secret := range []string{a.Token, a.Cookie, a.Password} {
			if len(secret) >= 6 {
				m.searchSecret(ctx, secret, names)
			}
		}
	}
}

// searchSecret searches the traffic of each host for one secret. It stops
// after 24 searches, 12 bound references, or the end of ctx.
func (m *credentialTrafficMatch) searchSecret(ctx context.Context, secret string, names []string) {
	assert.That(m != nil && m.tr != nil && secret != "", "match state and secret must be set")
	for _, host := range names {
		if m.queries >= 24 || len(m.bound) >= 12 || ctx.Err() != nil {
			return
		}
		m.queries++
		rows, _, err := m.tr.Page(ctx, traffic.PageQuery{Host: host, Body: secret, RespMin: -1, RespMax: -1}, 0, 4)
		if err != nil {
			continue
		}
		for _, row := range rows {
			m.inspect(ctx, row.ID)
		}
	}
}

// retryCredentials puts one credential report in the queue again.
func (s *Server) retryCredentials(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	if !s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) || !s.m.pg.GetBool(db.SettingCredentialAgent, false) {
		writeErr(w, 409, "enable the Agent switch first")
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok {
		return
	}
	id, ok := pathInt(r, "intelID")
	if !ok {
		return
	}
	item, err := s.m.pg.GetIntelligence(r.Context(), id)
	if err != nil || item.TaskID != taskID || item.Kind != "credential" {
		intelligenceError(w, db.ErrIntelligenceNotFound)
		return
	}
	if item.Credentials != nil && item.Credentials.State == "processing" {
		writeErr(w, 409, "this credential is being processed; please retry later")
		return
	}
	if err = s.m.pg.RetryCredentialJob(r.Context(), taskID, id); err != nil {
		intelligenceError(w, err)
		return
	}
	writeJSON(w, 202, map[string]bool{"queued": true})
}

// credentialTrafficDetail returns one bound traffic reference of a credential.
// The scope check uses the intelligence API before it shows a live flow. A
// bound excerpt stays visible also after a purge of the original exchange.
func (s *Server) credentialTrafficDetail(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	f, ok := s.intelligenceFilter(w, r)
	if !ok {
		return
	}
	id, ok := pathInt(r, "intelID")
	if !ok {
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
		for _, a := range item.AssetIDs {
			if a == f.AssetID {
				allowed = true
			}
		}
	}
	if err != nil || !allowed || item.Credentials == nil {
		intelligenceError(w, db.ErrIntelligenceNotFound)
		return
	}
	var ref *db.CredentialTraffic
	for i := range item.Credentials.Traffic {
		if item.Credentials.Traffic[i].ID == r.PathValue("trafficID") {
			ref = &item.Credentials.Traffic[i]
			break
		}
	}
	if ref == nil {
		intelligenceError(w, db.ErrIntelligenceNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if s.m.traffic == nil {
		writeJSON(w, 200, map[string]any{"reference": ref, "unavailable": true})
		return
	}
	req, resp, err := s.m.traffic.Get(r.Context(), ref.ID)
	if err != nil {
		writeJSON(w, 200, map[string]any{"reference": ref, "unavailable": true})
		return
	}
	writeJSON(w, 200, map[string]any{"reference": ref, "req": req, "resp": resp, "unavailable": false})
}

// credentialEvidenceConsumer binds the exchanges that hold an account.
type credentialEvidenceConsumer struct {
	hosts    map[string]bool
	accounts []db.CredentialAccount
	bound    *[]db.CredentialTraffic
}

// Consume binds the exchange if its request or response holds an account.
func (c *credentialEvidenceConsumer) Consume(e traffic.EvidenceExchange) error {
	assert.That(c != nil && c.bound != nil, "consumer and bound list must not be nil")
	if !matchesCredentialHost(e.URL, c.hosts) {
		return nil
	}
	req, err := io.ReadAll(io.LimitReader(e.Request, 128<<10))
	if err != nil {
		return err
	}
	resp, err := io.ReadAll(io.LimitReader(e.Response, 128<<10))
	if err != nil {
		return err
	}
	head := func(s string) string {
		if len(s) > 8192 {
			return s[:8192]
		}
		return s
	}
	for _, side := range []struct{ name, raw string }{{"request", head(e.ReqHead) + "\n" + string(req)}, {"response", head(e.RespHead) + "\n" + string(resp)}} {
		matches := []int{}
		for i, a := range c.accounts {
			if credentialMatches(side.raw, a) {
				matches = append(matches, i)
			}
		}
		if len(matches) > 0 {
			*c.bound = append(*c.bound, db.CredentialTraffic{ID: e.ID, URL: e.URL, Method: e.Method, Status: e.Status, Side: side.name, Excerpt: credentialExcerpt(side.raw, c.accounts), Accounts: matches})
			break
		}
	}
	return nil
}
