package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/mcphttp"
)

// Asset sync (ScopeSentry data source).
//
// ScopeSentry is an ASM platform that maps assets. Its MCP interface gives assets such as
// subdomains, web apps and services. The sync gets them by [project] or by [task], and maps
// them onto the company and asset model of Lantern. The data source is an MCP row with the
// http transport and the name "ScopeSentry". mcp_servers keeps its URL and X-API-Key header.
//
// The agent tool layer asks the user for permission. This code does not: it calls the MCP
// tools directly with mcphttp.Client.Call and reads the raw JSON (background batch sync).

const (
	scopeSentryMCPName = "ScopeSentry"
	syncMaxPerType     = 5000 // protective ingest cap per target per asset type
	syncDefaultPage    = 100
)

// findMCPByName returns the MCP server row with the given name, or nil.
func (s *Server) findMCPByName(name string) (*db.MCPServer, error) {
	assert.That(s != nil && s.m != nil && name != "", "server manager and name must be set")
	all, err := s.m.pg.ListMCP()
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		if m.Name == name {
			return m, nil
		}
	}
	return nil, nil
}

// scopeSentryClient dials the configured ScopeSentry MCP (http transport). The env
// map doubles as HTTP headers (X-API-Key). Callers must Close the client.
func (s *Server) scopeSentryClient(ctx context.Context) (*mcphttp.Client, error) {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	m, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("data source %s not found; create it first", scopeSentryMCPName)
	}
	if m.URL == "" {
		return nil, fmt.Errorf("data source %s has no URL configured; configure it first", scopeSentryMCPName)
	}
	return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
}

// ssReachable reports if the data source answers a tool list request.
func ssReachable(ctx context.Context, m *db.MCPServer) bool {
	assert.That(ctx != nil && m != nil, "context and data source must not be nil")
	cl, err := mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	if err != nil {
		return false
	}
	defer closeSyncClient(cl)
	_, err = cl.Tools(ctx)
	return err == nil
}

// closeSyncClient closes the data source client and logs a failed close.
func closeSyncClient(c io.Closer) {
	assert.That(c != nil, "client must not be nil")
	if err := c.Close(); err != nil {
		log.Printf("[sync] close the %s client: %v", scopeSentryMCPName, err)
	}
}

// envHasValue reports whether the env/header map has a value that is not empty
// (that is, the operator gave an API key or an Authorization header).
func envHasValue(raw json.RawMessage) bool {
	for _, v := range jsonStrMap(raw) {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// ---------- GET /api/sync/scopesentry/status ----------

// syncSSStatus returns the state of the ScopeSentry data source.
func (s *Server) syncSSStatus(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	if s.pg(w) == nil {
		return
	}
	m, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resp := map[string]any{
		"exists":     m != nil,
		"configured": false,
		"enabled":    false,
		"reachable":  false,
		"tools":      []string{},
	}
	if m == nil {
		writeJSON(w, 200, resp)
		return
	}
	configured := m.URL != "" && envHasValue(m.Env)
	resp["configured"] = configured
	resp["enabled"] = m.Enabled
	resp["url"] = m.URL
	if m.Tools != nil {
		resp["tools"] = m.Tools
	}
	// A light probe, only when a client can connect.
	if configured && m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		if ssReachable(ctx, m) {
			resp["reachable"] = true
		}
	}
	writeJSON(w, 200, resp)
}

// ---------- POST /api/sync/scopesentry/datasource ----------
// Makes the placeholder row if it is not there, and/or sets the URL and API key and enables it.

// syncSSDatasource saves the ScopeSentry data source.
func (s *Server) syncSSDatasource(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		URL    string `json:"url"`
		APIKey string `json:"api_key"`
	}
	// An empty body only creates the placeholder.
	if err := decodeOptionalBody(w, r, defaultAPIMaxBodyBytes, "#SyncDatasourceRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	body.URL = strings.TrimSpace(body.URL)
	body.APIKey = strings.TrimSpace(body.APIKey)

	m, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if m == nil {
		m = &db.MCPServer{Name: scopeSentryMCPName, Transport: "http", Env: json.RawMessage(`{"X-API-Key":""}`)}
	}
	if body.URL != "" {
		m.URL = body.URL
	}
	if body.APIKey != "" {
		env, merr := json.Marshal(map[string]string{"X-API-Key": body.APIKey})
		if merr != nil {
			writeErr(w, 500, merr.Error())
			return
		}
		m.Env = env
	}
	// Enable it only when a client can use it.
	m.Enabled = m.URL != "" && envHasValue(m.Env)

	id, err := pg.SaveMCP(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	// Try to find the tools now, so the status card shows them at once.
	if m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		if derr := s.discoverAndCacheMCP(ctx, m); derr != nil {
			log.Printf("[sync] find the tools of %s: %v", scopeSentryMCPName, derr)
		}
		cancel()
	}
	writeJSON(w, 200, map[string]any{"id": id, "enabled": m.Enabled})
}

// ---------- GET /api/sync/scopesentry/projects ----------

// syncSSProjects returns one page of the ScopeSentry projects.
func (s *Server) syncSSProjects(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	if s.pg(w) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl, err := s.scopeSentryClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer closeSyncClient(cl)

	args := map[string]any{
		"pageIndex": queryInt(r, "page", 1),
		"pageSize":  queryInt(r, "size", 50),
	}
	if q := r.URL.Query().Get("search"); q != "" {
		args["search"] = q
	}
	text, err := cl.Call(ctx, "list_projects_data", args)
	if err != nil {
		writeErr(w, 502, "list_projects_data failed: "+err.Error())
		return
	}
	// {result:{All:[{id,name,logo,AssetCount,tag}], <tag>:[...]}, tag:{...}}
	var env struct {
		Result map[string]json.RawMessage `json:"result"`
		Tag    map[string]int             `json:"tag"`
	}
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		writeErr(w, 502, "failed to parse project list: "+err.Error())
		return
	}
	projects := json.RawMessage("[]")
	if raw, ok := env.Result["All"]; ok && len(raw) > 0 {
		projects = raw
	}
	writeJSON(w, 200, map[string]any{"projects": projects, "tag": env.Tag})
}

// ---------- GET /api/sync/scopesentry/tasks ----------

// syncSSTasks returns one page of the ScopeSentry tasks.
func (s *Server) syncSSTasks(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	if s.pg(w) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl, err := s.scopeSentryClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer closeSyncClient(cl)

	args := map[string]any{
		"pageIndex": queryInt(r, "page", 1),
		"pageSize":  queryInt(r, "size", 50),
	}
	if q := r.URL.Query().Get("search"); q != "" {
		args["search"] = q
	}
	text, err := cl.Call(ctx, "list_tasks", args)
	if err != nil {
		writeErr(w, 502, "list_tasks failed: "+err.Error())
		return
	}
	var env struct {
		List json.RawMessage `json:"list"`
	}
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		writeErr(w, 502, "failed to parse task list: "+err.Error())
		return
	}
	tasks := env.List
	if len(tasks) == 0 {
		tasks = json.RawMessage("[]")
	}
	writeJSON(w, 200, map[string]any{"tasks": tasks})
}

// ---------- POST /api/sync/scopesentry/sync ----------

// ssSyncReq is the body of a ScopeSentry sync request.
type ssSyncReq struct {
	Dimension     string   `json:"dimension"`   // "project" | "task"
	Targets       []string `json:"targets"`     // project ObjectIDs, or task names
	AssetTypes    []string `json:"asset_types"` // subdomain | app | service
	CreateCompany bool     `json:"create_company"`
	PageSize      int      `json:"page_size"`
}

// ssSyncResult collects the result of one sync run.
type ssSyncResult struct {
	synced      map[string]int
	companies   []string
	warnings    []string
	errs        []string
	madeCompany bool
}

// syncSSRun syncs the assets of the selected ScopeSentry projects or tasks.
func (s *Server) syncSSRun(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	if s.pg(w) == nil {
		return
	}
	as := s.assetStore()
	cs := s.companyStore()
	if as == nil || cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	req, pageSize, ok := decodeSSSyncRequest(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	cl, err := s.scopeSentryClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer closeSyncClient(cl)

	res := &ssSyncResult{synced: map[string]int{"subdomain": 0, "app": 0, "service": 0, "ip": 0}}
	for _, target := range req.Targets {
		s.ssSyncTarget(ctx, cl, as, cs, req, target, pageSize, res)
	}

	// Compute the company attribution again, so the new assets join their
	// company (the code above wrote the scope before the assets came).
	if res.madeCompany {
		if aerr := cs.RecomputeAttribution(); aerr != nil {
			log.Printf("[sync] compute the company attribution again: %v", aerr)
		}
	}

	writeJSON(w, 200, map[string]any{
		"synced":    res.synced,
		"companies": res.companies,
		"warnings":  res.warnings,
		"errors":    res.errs,
	})
}

// decodeSSSyncRequest reads and checks a sync request, and returns its page
// size. It writes the error answer and returns false if the request is bad.
func decodeSSSyncRequest(w http.ResponseWriter, r *http.Request) (req ssSyncReq, pageSize int, ok bool) {
	assert.That(w != nil && r != nil, "writer and request must not be nil")
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#SyncRunRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid JSON: "+err.Error())
		return req, 0, false
	}
	if req.Dimension != "project" && req.Dimension != "task" {
		writeErr(w, 400, "dimension must be project or task")
		return req, 0, false
	}
	if len(req.Targets) == 0 {
		writeErr(w, 400, "targets must not be empty")
		return req, 0, false
	}
	if len(req.AssetTypes) == 0 {
		req.AssetTypes = []string{"subdomain", "service", "app"}
	}
	pageSize = req.PageSize
	if pageSize <= 0 || pageSize > 500 {
		pageSize = syncDefaultPage
	}
	assert.That(pageSize > 0 && pageSize <= 500, "page size must be in 1..500")
	return req, pageSize, true
}

// ssSyncTarget syncs the assets of one project or task into res. For a
// project, it can also make the company and its scope.
func (s *Server) ssSyncTarget(ctx context.Context, cl *mcphttp.Client, as *db.AssetStore, cs *db.CompanyStore, req ssSyncReq, target string, pageSize int, res *ssSyncResult) {
	assert.That(s != nil && cl != nil && as != nil && cs != nil && res != nil, "server, client, stores, and result must not be nil")
	filter := map[string]any{}
	switch req.Dimension {
	case "project":
		filter["project"] = []string{target}
		if req.CreateCompany {
			s.ssEnsureCompany(ctx, cl, cs, target, res)
		}
	case "task":
		filter["task"] = []string{target}
	}

	for _, at := range req.AssetTypes {
		ssType, ok := map[string]string{"subdomain": "subdomain", "service": "asset", "app": "app"}[at]
		if !ok {
			res.warnings = append(res.warnings, "unknown asset type, skipped: "+at)
			continue
		}
		items, truncated, ferr := s.ssPageAll(ctx, cl, ssType, filter, pageSize)
		if ferr != nil {
			res.errs = append(res.errs, fmt.Sprintf("%s(%s) fetch failed: %v", at, target, ferr))
			continue
		}
		if truncated {
			res.warnings = append(res.warnings, fmt.Sprintf("%s(%s) reached the %d-item cap and was truncated", at, target, syncMaxPerType))
		}
		for _, raw := range items {
			if e := s.ssIngest(as, at, raw, res.synced); e != "" {
				res.errs = append(res.errs, e)
			}
		}
	}
}

// ssEnsureCompany makes the company of a project and adds the root domains of
// the project to its scope.
func (s *Server) ssEnsureCompany(ctx context.Context, cl *mcphttp.Client, cs *db.CompanyStore, target string, res *ssSyncResult) {
	assert.That(s != nil && cl != nil && cs != nil && res != nil, "server, client, store, and result must not be nil")
	name, roots, perr := s.ssProjectMeta(ctx, cl, target)
	if perr != nil {
		res.warnings = append(res.warnings, fmt.Sprintf("failed to fetch details for project %s: %v", target, perr))
		return
	}
	if name == "" {
		return
	}
	cid, cerr := cs.UpsertByName(name)
	if cerr != nil {
		res.warnings = append(res.warnings, fmt.Sprintf("failed to create company %s: %v", name, cerr))
		return
	}
	res.companies = append(res.companies, name)
	res.madeCompany = true
	if len(roots) > 0 {
		cs.AddScope(cid, roots, "scopesentry:"+name)
	}
}

// ssProjectMeta gets the display name of a project and its target root
// domains (get_project.target is a list with one domain on each line). The
// sync uses them to make the company and its scope.
func (s *Server) ssProjectMeta(ctx context.Context, cl *mcphttp.Client, projectID string) (name string, roots []string, err error) {
	assert.That(s != nil && cl != nil && ctx != nil, "server, client, and context must not be nil")
	text, err := cl.Call(ctx, "get_project", map[string]any{"id": projectID})
	if err != nil {
		return "", nil, err
	}
	var p struct {
		Name   string `json:"name"`
		Target string `json:"target"`
	}
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		return "", nil, err
	}
	for _, line := range strings.Split(p.Target, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			roots = append(roots, t)
		}
	}
	return p.Name, roots, nil
}

// ssPageAll reads the pages of list_assets for one asset_type and filter. It
// stops at a short or empty page, or at the cap that protects the store. The
// {list:[...]} envelope has no total, so it stops when a page gives fewer than
// pageSize items.
func (s *Server) ssPageAll(ctx context.Context, cl *mcphttp.Client, ssType string, filter map[string]any, pageSize int) (items []json.RawMessage, truncated bool, err error) {
	assert.That(s != nil && cl != nil && pageSize > 0, "server, client, and page size must be valid")
	// Each full page adds pageSize items, so the cap stops the loop before this bound.
	maxPages := syncMaxPerType/pageSize + 1
	for page := 1; page <= maxPages; page++ {
		args := map[string]any{"asset_type": ssType, "pageIndex": page, "pageSize": pageSize}
		if len(filter) > 0 {
			args["filter"] = filter
		}
		text, cerr := cl.Call(ctx, "list_assets", args)
		if cerr != nil {
			return items, truncated, cerr
		}
		var env struct {
			List []json.RawMessage `json:"list"`
		}
		if uerr := json.Unmarshal([]byte(text), &env); uerr != nil {
			return items, truncated, uerr
		}
		if len(env.List) == 0 {
			break
		}
		items = append(items, env.List...)
		if len(items) >= syncMaxPerType {
			items = items[:syncMaxPerType]
			truncated = true
			break
		}
		if len(env.List) < pageSize {
			break
		}
	}
	return items, truncated, nil
}

// ssIngest maps one ScopeSentry asset JSON to the Lantern asset store and
// writes it. It returns an error text if this fails. It adds 1 to the synced
// count of each kind that it writes.
func (s *Server) ssIngest(as *db.AssetStore, assetType string, raw json.RawMessage, synced map[string]int) string {
	assert.That(s != nil && as != nil && synced != nil, "server, asset store, and counts must not be nil")
	switch assetType {
	case "subdomain":
		return ssIngestSubdomain(as, raw, synced)
	case "app":
		return ssIngestApp(as, raw, synced)
	case "service":
		return ssIngestService(as, raw, synced)
	}
	return ""
}

// ssIngestSubdomain writes one subdomain and its IPs.
func ssIngestSubdomain(as *db.AssetStore, raw json.RawMessage, synced map[string]int) string {
	assert.That(as != nil && synced != nil, "asset store and counts must not be nil")
	var it struct {
		Host  string   `json:"host"`
		Type  string   `json:"type"`
		Value []string `json:"value"`
		IP    []string `json:"ip"`
	}
	if err := json.Unmarshal(raw, &it); err != nil {
		return "failed to parse subdomain: " + err.Error()
	}
	if it.Host == "" {
		return ""
	}
	if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: it.Host, RecordType: it.Type, RecordValue: it.Value}); err != nil {
		return "subdomain " + it.Host + ": " + err.Error()
	}
	synced["subdomain"]++
	for _, ip := range it.IP {
		if ip != "" {
			if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: []string{it.Host}}); err == nil {
				synced["ip"]++
			}
		}
	}
	return ""
}

// ssIngestApp writes one app.
func ssIngestApp(as *db.AssetStore, raw json.RawMessage, synced map[string]int) string {
	assert.That(as != nil && synced != nil, "asset store and counts must not be nil")
	var it struct {
		Name        string `json:"name"`
		Category    string `json:"category"`
		Description string `json:"description"`
		ICP         string `json:"icp"`
	}
	if err := json.Unmarshal(raw, &it); err != nil {
		return "failed to parse app: " + err.Error()
	}
	if it.Name == "" {
		return ""
	}
	if _, err := as.UpsertApp(db.UpsertAppReq{Name: it.Name, Category: it.Category, Description: it.Description, ICP: it.ICP}); err != nil {
		return "app " + it.Name + ": " + err.Error()
	}
	synced["app"]++
	return ""
}

// ssService is one ScopeSentry service asset.
type ssService struct {
	Domain   string   `json:"domain"`
	IP       string   `json:"ip"`
	Port     string   `json:"port"`
	Service  string   `json:"service"`
	URL      string   `json:"url"`
	Title    string   `json:"title"`
	Status   *int     `json:"status"`
	Products []string `json:"products"`
	Icon     string   `json:"icon"`
}

// ssIngestService writes one HTTP service or one other service.
func ssIngestService(as *db.AssetStore, raw json.RawMessage, synced map[string]int) string {
	assert.That(as != nil && synced != nil, "asset store and counts must not be nil")
	var it ssService
	if err := json.Unmarshal(raw, &it); err != nil {
		return "failed to parse service: " + err.Error()
	}
	if (it.Service == "http" || it.URL != "") && it.URL == "" {
		return ""
	}
	if msg := ssUpsertService(as, it); msg != "" {
		return msg
	}
	synced["service"]++
	return ""
}

// ssUpsertService writes a service with a URL as an HTTP service, and other
// services by IP and port. It returns an error text if this fails.
func ssUpsertService(as *db.AssetStore, it ssService) string {
	assert.That(as != nil, "asset store must not be nil")
	if it.URL != "" {
		if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: it.URL, Technologies: it.Products, StatusCode: it.Status,
			PageTitle: it.Title, FaviconMMH3: it.Icon, IP: it.IP,
		}); err != nil {
			return "service " + it.URL + ": " + err.Error()
		}
		return ""
	}
	port, err := strconv.Atoi(it.Port)
	if err != nil {
		port = 0 // a service without a number port keeps port 0
	}
	if _, err := as.UpsertOtherService(db.UpsertOtherServiceReq{
		Domain: it.Domain, IP: it.IP, Port: port, ServiceName: it.Service,
	}); err != nil {
		return "service " + it.IP + ":" + it.Port + ": " + err.Error()
	}
	return ""
}

// queryInt reads an int query param with a default fallback.
func queryInt(r *http.Request, key string, def int) int {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}
