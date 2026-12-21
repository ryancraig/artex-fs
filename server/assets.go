package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// companyScopeInputs accepts both the new [{kind,value}] contract and the
// historical ["example.com","203.0.113.10"] contract.
type companyScopeInputs []db.ScopeInput

const maxCompanyMutationBodyBytes = 2 << 20

func decodeCompanyMutationRequest(w http.ResponseWriter, r *http.Request, definition string, value any) bool {
	assert.That(w != nil && r != nil, "writer and request must not be nil")
	assert.That(definition != "" && value != nil, "contract name and target must be set")
	if err := decodeBody(w, r, maxCompanyMutationBodyBytes, definition, value); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		}
		return false
	}
	return true
}

func (items *companyScopeInputs) UnmarshalJSON(data []byte) error {
	assert.That(items != nil, "scope input target must not be nil")
	var rawItems []json.RawMessage
	if err := json.Unmarshal(data, &rawItems); err != nil {
		return err
	}
	out := make([]db.ScopeInput, 0, len(rawItems))
	for i, raw := range rawItems {
		var legacy string
		if err := json.Unmarshal(raw, &legacy); err == nil {
			out = append(out, db.ScopeInput{Value: legacy})
			continue
		}
		var structured db.ScopeInput
		if err := json.Unmarshal(raw, &structured); err != nil {
			return fmt.Errorf("scope[%d] must be a string or {kind,value}", i)
		}
		out = append(out, structured)
	}
	assert.That(len(out) == len(rawItems), "each raw scope item must give one input")
	*items = out
	return nil
}

// assetStore returns the asset store.
func (s *Server) assetStore() *db.AssetStore {
	assert.That(s != nil && s.m != nil, "server and manager must not be nil")
	if s.m.pg == nil {
		return nil
	}
	return s.m.pg.Assets()
}

// companyStore returns the company store.
func (s *Server) companyStore() *db.CompanyStore {
	assert.That(s != nil && s.m != nil, "server and manager must not be nil")
	if s.m.pg == nil {
		return nil
	}
	return s.m.pg.Companies()
}

// =====================================================================
// GET /api/companies
// =====================================================================

func (s *Server) listCompanies(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	assert.That(cs != nil, "company store must not be nil")
	companies, err := cs.ListCompanies()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// The console edits company credentials, so this response carries them.
	if err := cs.LoadCompanyAuth(companies); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, companies)
}

// =====================================================================
// POST /api/companies
// =====================================================================

func (s *Server) createCompany(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Name  string             `json:"name"`
		Logo  string             `json:"logo"`
		Scope companyScopeInputs `json:"scope"`
	}
	if !decodeCompanyMutationRequest(w, r, "#CreateCompanyRequest", &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeErr(w, 400, "name required")
		return
	}
	if err := db.ValidateCompanyScopeInputBounds(req.Scope); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	assert.That(cs != nil, "company store must not be nil")
	res, err := cs.CreateCompanyWithScope(req.Name, req.Logo, req.Scope, "api")
	if err != nil {
		if errors.Is(err, db.ErrCompanyNameConflict) {
			writeErr(w, http.StatusConflict, "company name already exists")
			return
		}
		var validationErr *db.CompanyScopeValidationError
		if errors.As(err, &validationErr) {
			writeErr(w, http.StatusBadRequest, validationErr.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{
		"id":            res.ID,
		"created":       true,
		"scope_added":   res.Added,
		"scope_skipped": res.Skipped,
		"scope_invalid": res.Invalid,
	}
	if len(res.ValidationErrors) > 0 {
		out["scope_errors"] = res.ValidationErrors
	}
	writeJSON(w, 201, out)
}

// =====================================================================
// GET /api/companies/{id}
// =====================================================================

func (s *Server) getCompany(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	assert.That(cs != nil, "company store must not be nil")
	c, err := cs.GetCompany(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "company not found")
		return
	}
	scope, err := cs.GetScope(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	auth, err := cs.CompanyAuth(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"company": c, "scope": scope, "auth": auth})
}

// =====================================================================
// PUT /api/companies/{id}/auth
// =====================================================================

// setCompanyAuth replaces the credentials stored on a company: the ones that the
// client gave the operator for the test. The body has the full list, so to
// remove an entry, the operator sends the list without it. Only the operator writes
// here, so each entry gets the operator-supplied source.
func (s *Server) setCompanyAuth(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Auth []map[string]any `json:"auth"`
	}
	if !decodeCompanyMutationRequest(w, r, "#SetAuthRequest", &req) {
		return
	}
	assert.That(cs != nil, "company store must not be nil")
	items, err := db.NormalizeAuth(req.Auth, db.AuthSourceOperator, true)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch err := cs.SetCompanyAuth(id, items); {
	case errors.Is(err, db.ErrCompanyNotFound):
		writeErr(w, 404, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 200, map[string]any{"auth": items})
	}
}

// =====================================================================
// POST /api/companies/{id}/scope
// =====================================================================

func (s *Server) addCompanyScope(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid company id")
		return
	}
	var req struct {
		Scope  companyScopeInputs `json:"scope"`
		Reason string             `json:"reason"`
		Reset  bool               `json:"reset"` // if true, replace the current scope
	}
	if !decodeCompanyMutationRequest(w, r, "#AddCompanyScopeRequest", &req) {
		return
	}
	if err := db.ValidateCompanyScopeInputBounds(req.Scope); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	assert.That(cs != nil, "company store must not be nil")
	var added, skipped, invalid int
	var errs []string
	var mutationErr error
	if req.Reset {
		added, invalid, errs, mutationErr = cs.UpdateScopeInputsChecked(id, req.Scope, req.Reason)
	} else {
		added, skipped, invalid, errs, mutationErr = cs.AddScopeInputsChecked(id, req.Scope, req.Reason)
	}
	if mutationErr != nil {
		writeCompanyScopeError(w, mutationErr)
		return
	}
	out := map[string]any{
		"added":   added,
		"skipped": skipped,
		"invalid": invalid,
	}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	// The response gives this apart from errors: it is bad data from before, not a fault
	// in the submitted rules. But the operator must see it, or the IP/CIDR rules
	// seem to never match those assets. A failure to build the
	// warning must not fail the scope write that already committed.
	warning, warnErr := cs.MalformedIPAssetWarning()
	if warnErr != nil {
		log.Printf("[assets] company %d malformed IP asset warning: %v", id, warnErr)
	} else if warning != "" {
		out["warnings"] = []string{warning}
	}
	writeJSON(w, 200, out)
}

// writeCompanyScopeError writes the HTTP error for a failed company scope change.
func writeCompanyScopeError(w http.ResponseWriter, mutationErr error) {
	assert.That(w != nil && mutationErr != nil, "writer and error must not be nil")
	if errors.Is(mutationErr, db.ErrCompanyNotFound) {
		writeErr(w, http.StatusNotFound, "company not found")
		return
	}
	var validationErr *db.CompanyScopeValidationError
	if errors.As(mutationErr, &validationErr) {
		writeErr(w, http.StatusBadRequest, validationErr.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, mutationErr.Error())
}

// =====================================================================
// DELETE /api/companies/{id}
// =====================================================================

func (s *Server) deleteCompany(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		DeleteAssets bool `json:"delete_assets"`
	}
	if decErr := decodeOptionalBody(w, r, defaultAPIMaxBodyBytes, "#DeleteCompanyRequest", &req); decErr != nil {
		writeErr(w, bodyErrorStatus(decErr), "invalid JSON: "+decErr.Error())
		return
	}

	assert.That(cs != nil, "company store must not be nil")
	assetsDeleted, err := s.m.DeleteCompanyWithAssets(id, req.DeleteAssets)
	if err != nil {
		if errors.Is(err, db.ErrCompanyNotFound) {
			writeErr(w, http.StatusNotFound, "company not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(assetsDeleted >= 0, "deleted asset count must not be negative")
	writeJSON(w, 200, map[string]any{"deleted": 1, "assets_deleted": assetsDeleted})
}

// =====================================================================
// POST /api/companies/reattribute
// =====================================================================

func (s *Server) reattribute(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and writer must not be nil")
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	assert.That(cs != nil, "company store must not be nil")
	if err := cs.RecomputeAttribution(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// =====================================================================
// GET /api/assets
// =====================================================================

const (
	defaultAssetPageSize = 50
	maxAssetPageSize     = 200
)

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	typ := q.Get("type")
	limit := atoiDefault(q.Get("limit"), 0)
	offset := atoiDefault(q.Get("offset"), 0)
	if limit <= 0 {
		limit = defaultAssetPageSize
	} else if limit > maxAssetPageSize {
		limit = maxAssetPageSize
	}
	if offset < 0 {
		offset = 0
	}

	var assets []*db.Asset
	var total int
	var err error
	if dsl := q.Get("dsl"); dsl != "" {
		if dslErr := db.ValidateDSL(dsl); dslErr != nil {
			writeErr(w, http.StatusBadRequest, dslErr.Error())
			return
		}
		// task_id limits the DSL search to the assets of a task (the task detail
		// "Test assets" search); 0 means the global asset view.
		assets, total, err = queryAssetsDSL(as, dsl, typ, parseInt64Default(q.Get("task_id"), 0), limit, offset)
	} else {
		companyID := parseInt64Default(q.Get("company_id"), 0)
		taskID := parseInt64Default(q.Get("task_id"), 0)
		assets, total, err = queryAssetsFiltered(as, companyID, taskID, typ, limit, offset)
	}

	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"count":  len(assets),
		"total":  total,
		"assets": assets,
	})
}

// parseInt64Default gives the decimal integer in s, or d when s is not a decimal integer.
func parseInt64Default(s string, d int64) int64 {
	assert.That(d >= 0, "default must not be negative")
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return d
	}
	return n
}

// queryAssetsDSL gives one page of the assets that match dsl, and the full match count.
// total is the full match count, with no limit or offset. The count comes first, so an
// offset after the last row gives an empty page without an expensive scan.
func queryAssetsDSL(as *db.AssetStore, dsl, typ string, taskID int64, limit, offset int) (assets []*db.Asset, total int, err error) {
	assert.That(as != nil && limit > 0 && offset >= 0, "asset store and page must be valid")
	assets = []*db.Asset{}
	total, err = as.CountDSL(dsl, typ, taskID)
	if err == nil && offset < total {
		assets, err = as.QueryDSL(dsl, typ, taskID, limit, offset)
	}
	return assets, total, err
}

// queryAssetsFiltered gives one page of the assets of a company, of a task, or of a type,
// and the full match count. The count comes first, as in queryAssetsDSL.
func queryAssetsFiltered(as *db.AssetStore, companyID, taskID int64, typ string, limit, offset int) (assets []*db.Asset, total int, err error) {
	assert.That(as != nil && limit > 0 && offset >= 0, "asset store and page must be valid")
	assets = []*db.Asset{}
	switch {
	case companyID > 0:
		total, err = as.CountByCompany(companyID, typ)
		if err == nil && offset < total {
			assets, err = as.QueryByCompany(companyID, typ, limit, offset)
		}
	case taskID > 0:
		total, err = as.CountByTask(taskID, typ)
		if err == nil && offset < total {
			assets, err = as.QueryByTask(taskID, typ, limit, offset)
		}
	default:
		if typ == "" {
			typ = "root_domain"
		}
		total, err = as.CountByType(typ)
		if err == nil && offset < total {
			assets, err = as.QueryByType(typ, limit, offset)
		}
	}
	return assets, total, err
}

// =====================================================================
// GET /api/assets/counts
// =====================================================================

func (s *Server) assetCounts(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	assert.That(as != nil, "asset store must not be nil")
	var counts map[string]int
	var err error
	if taskID := parseInt64Default(r.URL.Query().Get("task_id"), 0); taskID > 0 {
		counts, err = as.CountsByTypeForTask(taskID)
	} else {
		counts, err = as.CountsByType()
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, counts)
}

// =====================================================================
// DELETE /api/assets
// =====================================================================

func (s *Server) deleteAssets(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#DeleteAssetsRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid JSON: "+err.Error())
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, 400, "ids required")
		return
	}
	assert.That(as != nil, "asset store must not be nil")
	deleted, err := as.DeleteByIDs(req.IDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assert.That(len(req.IDs) > 0, "delete request must name assets")
	writeJSON(w, 200, map[string]any{"deleted": deleted})
}

// =====================================================================
// POST /api/assets
// =====================================================================

// insertAssetItem is one asset of a POST /api/assets request.
type insertAssetItem struct {
	Type string `json:"type"`
	// root_domain / subdomain
	Domain      string   `json:"domain"`
	ICP         string   `json:"icp"`
	RecordType  string   `json:"record_type"`
	RecordValue []string `json:"record_value"`
	// ip
	IP           string           `json:"ip"`
	BoundDomains []string         `json:"bound_domains"`
	OpenPorts    []db.PortService `json:"open_ports"`
	// app
	AppName     string `json:"app_name"`
	BundleID    string `json:"bundle_id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	AppICP      string `json:"app_icp"`
	// service http
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceIP     string           `json:"service_ip"`
	// service other
	Port        int    `json:"port"`
	ServiceName string `json:"service_name"`
	// endpoint
	Method string           `json:"method"`
	Params []map[string]any `json:"params"`
}

// insertAssetResult is one saved asset of a POST /api/assets response.
type insertAssetResult struct {
	Index int    `json:"index"`
	ID    int64  `json:"id"`
	Type  string `json:"type"`
}

// insertAssetError is one failed asset of a POST /api/assets response.
type insertAssetError struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

func (s *Server) insertAssets(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		TaskID int64             `json:"task_id"`
		Assets []insertAssetItem `json:"assets"`
	}
	if err := decodeBody(w, r, maxFileBodyBytes, "#InsertAssetsRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "invalid JSON: "+err.Error())
		return
	}

	var results []insertAssetResult
	var errs []insertAssetError
	for i := range req.Assets {
		a := &req.Assets[i]
		id, err := upsertInsertAsset(as, req.TaskID, a)
		if err != nil {
			errs = append(errs, insertAssetError{Index: i, Error: err.Error()})
			continue
		}
		if req.TaskID > 0 {
			if srcErr := as.SetTaskAssetSource(req.TaskID, id, "api", "recorded via the asset API", nil); srcErr != nil {
				log.Printf("[assets] task %d asset %d source: %v", req.TaskID, id, srcErr)
			}
		}
		results = append(results, insertAssetResult{Index: i, ID: id, Type: a.Type})
	}
	assert.That(len(results)+len(errs) == len(req.Assets), "each asset must have one result or one error")
	writeJSON(w, 200, map[string]any{"results": results, "errors": errs})
}

// upsertInsertAsset saves one asset of a POST /api/assets request and gives its id.
func upsertInsertAsset(as *db.AssetStore, taskID int64, a *insertAssetItem) (int64, error) {
	assert.That(as != nil && a != nil, "asset store and asset must not be nil")
	switch a.Type {
	case "root_domain":
		return as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: a.Domain, ICP: a.ICP, TaskID: taskID})
	case "ip":
		return upsertInsertIPAsset(as, taskID, a)
	case "subdomain":
		return as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: a.Domain, RecordType: a.RecordType, RecordValue: a.RecordValue, ICP: a.ICP, TaskID: taskID})
	case "app":
		return as.UpsertApp(db.UpsertAppReq{Name: a.AppName, BundleID: a.BundleID, Category: a.Category, Description: a.Description, ICP: a.AppICP, TaskID: taskID})
	case "service":
		return upsertInsertServiceAsset(as, taskID, a)
	case "endpoint":
		svcIP := a.ServiceIP
		if svcIP == "" {
			svcIP = a.IP
		}
		return as.UpsertEndpoint(db.UpsertEndpointReq{URL: a.URL, Method: a.Method, Params: a.Params, IP: svcIP, TaskID: taskID})
	default:
		return 0, errors.New("unknown type: " + a.Type)
	}
}

// upsertInsertIPAsset saves an ip asset. Host credentials (a local administrator, a
// domain account) get a check before the host write, and the merge comes after it.
func upsertInsertIPAsset(as *db.AssetStore, taskID int64, a *insertAssetItem) (int64, error) {
	assert.That(as != nil && a != nil, "asset store and asset must not be nil")
	var err error
	a.Auth, err = db.NormalizeAuth(a.Auth, db.AuthSourceOperator, false)
	if err != nil {
		return 0, err
	}
	id, err := as.UpsertIP(db.UpsertIPReq{IP: a.IP, BoundDomains: a.BoundDomains, OpenPorts: a.OpenPorts, TaskID: taskID})
	if err != nil {
		return id, err
	}
	return id, as.AppendAssetAuth(id, a.Auth)
}

// upsertInsertServiceAsset saves an HTTP service, or another service when the asset has no URL.
// The API is the path of the operator, so each entry gets the operator-supplied source.
func upsertInsertServiceAsset(as *db.AssetStore, taskID int64, a *insertAssetItem) (int64, error) {
	assert.That(as != nil && a != nil, "asset store and asset must not be nil")
	var err error
	a.Auth, err = db.NormalizeAuth(a.Auth, db.AuthSourceOperator, false)
	if err != nil {
		return 0, err
	}
	assert.That(a.Type == "service", "asset must be a service")
	if a.URL == "" {
		return as.UpsertOtherService(db.UpsertOtherServiceReq{Domain: a.Domain, IP: a.IP, Port: a.Port, ServiceName: a.ServiceName, Auth: a.Auth, TaskID: taskID})
	}
	svcIP := a.ServiceIP
	if svcIP == "" {
		svcIP = a.IP
	}
	return as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: a.URL, Technologies: a.Technologies, StatusCode: a.StatusCode, ContentLength: a.ContentLength, PageTitle: a.PageTitle, FaviconMMH3: a.FaviconMMH3, Auth: a.Auth, IP: svcIP, TaskID: taskID})
}

// =====================================================================
// PUT /api/assets/{id}/auth
// =====================================================================

// setAssetAuth replaces the credentials stored on one service or ip asset. It is
// the edit path of the console. The body has the full list, so to remove an entry,
// the console sends the list without it. Entries without a source get the
// operator-supplied source. An entry that an agent recorded keeps its source after an edit.
func (s *Server) setAssetAuth(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Auth []map[string]any `json:"auth"`
	}
	if !decodeCompanyMutationRequest(w, r, "#SetAuthRequest", &req) {
		return
	}
	assert.That(as != nil, "asset store must not be nil")
	items, err := db.NormalizeAuth(req.Auth, db.AuthSourceOperator, false)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch err := as.SetAssetAuth(id, items); {
	case errors.Is(err, db.ErrAssetNotFound):
		writeErr(w, 404, err.Error())
	case errors.Is(err, db.ErrAssetAuthUnsupported):
		writeErr(w, 400, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 200, map[string]any{"auth": items})
	}
}
