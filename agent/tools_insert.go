package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

func assetInterceptCandidates(item assetInputItem) (domains, ips, urls []string) {
	addNonEmpty(&domains, item.Domain)
	for _, d := range item.BoundDomains {
		addNonEmpty(&domains, d)
	}
	addNonEmpty(&ips, item.IP)
	addNonEmpty(&ips, item.ServiceIP)
	addNonEmpty(&urls, item.URL)
	addURLHost(&domains, &ips, item.URL)
	assert.That(len(urls) <= 1, "single asset item yields at most one URL")
	assert.That(len(ips) <= 3, "single asset item yields at most three IP candidates")
	return domains, ips, urls
}

func addURLHost(domains, ips *[]string, rawURL string) {
	assert.That(domains != nil, "domains slice pointer must not be nil")
	assert.That(ips != nil, "IPs slice pointer must not be nil")
	if rawURL == "" {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	h := u.Hostname()
	if h == "" {
		return
	}
	if net.ParseIP(h) != nil {
		addNonEmpty(ips, h)
		return
	}
	addNonEmpty(domains, h)
}

func addNonEmpty(dst *[]string, s string) {
	assert.That(dst != nil, "destination slice pointer must not be nil")
	before := len(*dst)
	if s = strings.TrimSpace(s); s != "" {
		*dst = append(*dst, s)
	}
	assert.That(len(*dst) >= before, "destination slice cannot shrink")
}

func assetInputLabel(item assetInputItem) string {
	typ := strings.TrimSpace(item.Type)
	var target string
	switch {
	case strings.TrimSpace(item.Domain) != "":
		target = strings.TrimSpace(item.Domain)
	case strings.TrimSpace(item.URL) != "":
		target = strings.TrimSpace(item.URL)
	case strings.TrimSpace(item.IP) != "":
		target = strings.TrimSpace(item.IP)
	case strings.TrimSpace(item.ServiceIP) != "":
		target = strings.TrimSpace(item.ServiceIP)
	default:
		target = "(unknown)"
	}
	assert.That(target != "", "asset target label must not be empty")
	if typ != "" {
		out := fmt.Sprintf("[%s] %s", typ, target)
		assert.That(out != "", "formatted asset label must not be empty")
		return out
	}
	return target
}

// SetAssetStore attaches the asset and company stores to t.
func (t *ToolSet) SetAssetStore(as *db.AssetStore, cs *db.CompanyStore) {
	assert.That(t != nil, "tool set must not be nil")
	t.as = as
	t.cs = cs
	assert.That(t.as == as && t.cs == cs, "asset and company store assignment mismatch")
}

type assetInputItem struct {
	Type          string           `json:"type"`
	Domain        string           `json:"domain"`
	ICP           string           `json:"icp"`
	RecordType    string           `json:"record_type"`
	RecordValue   []string         `json:"record_value"`
	IP            string           `json:"ip"`
	BoundDomains  []string         `json:"bound_domains"`
	OpenPorts     []db.PortService `json:"open_ports"`
	AppName       string           `json:"app_name"`
	BundleID      string           `json:"bundle_id"`
	Category      string           `json:"category"`
	Description   string           `json:"description"`
	AppICP        string           `json:"app_icp"`
	CompanyID     *int64           `json:"company_id"`
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceName   string           `json:"service_name"`
	ServiceIP     string           `json:"service_ip"`
	Port          int              `json:"port"`
	Proto         string           `json:"proto"`
	Method        string           `json:"method"`
	Params        []map[string]any `json:"params"`
}

func insertAssetsItemSchema() map[string]any {
	return obj(map[string]any{
		"type": map[string]any{
			"type":        "string",
			"enum":        []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"},
			"description": "Asset type",
		},
		"domain":      str("Root domain or subdomain (required for root_domain/subdomain)"),
		"icp":         str("ICP filing number (optional)"),
		"record_type": str("DNS record type: A/AAAA/CNAME/MX, etc. (optional for subdomain)"),
		"record_value": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "List of DNS record values (optional for subdomain, e.g. [\"1.2.3.4\",\"2.3.4.5\"])",
		},
		"ip": str("IP address; must be an IPv4/IPv6 address, never a hostname (for a hostname use the domain field with type=subdomain); required for type ip; optional for types service/endpoint, where it links the IP"),
		"bound_domains": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "List of domains bound to this IP (optional for type ip)",
		},
		"open_ports": map[string]any{
			"type":        "array",
			"description": "List of open ports (optional for type ip)",
			"items": obj(map[string]any{
				"port":    intp("Port number"),
				"service": str("Service name, e.g. http/ssh/mysql (optional)"),
			}, "port"),
		},
		"app_name":       str("App name (required for type app)"),
		"bundle_id":      str("Bundle ID (optional for type app)"),
		"category":       str("App category (optional)"),
		"description":    str("App description (optional)"),
		"app_icp":        str("App ICP filing (optional)"),
		"company_id":     intp("Id of the owning company (optional for type app; an app cannot be attributed automatically through scope, so it must be specified explicitly. The id is returned by add_company_scope)"),
		"url":            str("Full URL including scheme and port (required for an HTTP service; service_type is set to http automatically)"),
		"status_code":    intp("HTTP response status code, e.g. 200/301/403/404 (optional)"),
		"content_length": map[string]any{"type": "integer", "description": "HTTP response body size in bytes (optional)"},
		"page_title":     str("Content of the page <title> (optional)"),
		"favicon_mmh3":   str("favicon MMH3 hash (optional)"),
		"technologies": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "List of fingerprints / tech stack, e.g. [\"Nginx\",\"Vue\",\"Bootstrap\"] (optional)",
		},
		"auth":         insertAssetsAuthSchema(),
		"service_name": str("Service name, e.g. ssh/mysql/redis (required for a non-HTTP service)"),
		"port":         intp("Port number (required for a non-HTTP service)"),
		"method":       str("HTTP method: GET/POST/PUT/PATCH/DELETE, etc. (required for endpoint)"),
		"params": map[string]any{
			"type":        "array",
			"description": "List of request parameters; each entry has location(query/body/header/path)/name/value/type (optional; appended, not overwritten)",
			"items":       map[string]any{"type": "object"},
		},
	}, "type")
}

func insertAssetsAuthSchema() map[string]any {
	return map[string]any{
		"type": "array",
		"description": "Credentials you found that work on, or belong to, this service (optional, type service only). Record every credential here, in these fields, and nowhere else in a different shape. " +
			"Appended to what is stored; a credential already stored is not duplicated.",
		"items": obj(map[string]any{
			"type": map[string]any{
				"type":        "string",
				"enum":        db.AuthTypes(),
				"description": "What the secret is. password: an account password; token: a bearer/session/JWT token; api_key; cookie; ssh_key: a private key; hash: e.g. an NT hash; other.",
			},
			"username":    str("Account name, including any domain or realm (alice@corp.example). Leave out for a bare token or key."),
			"password":    str("The password (type password)."),
			"token":       str("Any secret that is not a password: token, API key, cookie value, private key, hash."),
			"description": str("Where you found it and what it gives access to, in one sentence."),
			"status": map[string]any{
				"type":        "string",
				"enum":        db.AuthStatuses(),
				"description": "valid = you logged in with it in this run; invalid = you tried and it was rejected; unverified = not tried (default).",
			},
		}),
	}
}

func (t *ToolSet) insertAssets() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	schema := obj(map[string]any{
		"assets": map[string]any{
			"type":        "array",
			"description": "Array of assets; each element is one asset record",
			"items":       insertAssetsItemSchema(),
		},
	}, "assets")
	tool := writeTool(
		"insert_assets",
		"Record newly discovered assets in bulk; one call may mix several types (see the type enum).\n"+
			"Required fields per type: root_domain→domain; ip→ip (must be IPv4/IPv6, not a hostname); subdomain→domain; app→app_name; service(HTTP)→url; service(non-HTTP)→service_name+port (at least one of ip/domain); endpoint→url+method. See each field's own description for the rest.\n"+
			"auth/technologies/params are merged by appending and do not overwrite existing values.\n"+
			"Returns: {results:[{index,id,type}], errors:[{index,error}]}",
		schema,
		insertAssetsRunner{ts: t},
	)
	assert.That(tool != nil, "insert_assets tool must not be nil")
	return tool
}

type assetInsertResult struct {
	Index int    `json:"index"`
	ID    int64  `json:"id"`
	Type  string `json:"type"`
}

type assetInsertError struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

type taskCompanyCache struct {
	loaded bool
	ids    map[int64]bool
}

type insertAssetsRunner struct{ ts *ToolSet }

func (r insertAssetsRunner) Run(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if r.ts.as == nil {
		return actool.Errorf("insert_assets not enabled: AssetStore is not initialized"), nil
	}
	var a struct {
		Assets []assetInputItem `json:"assets"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid input: " + err.Error())
	}
	blockRules, allowRules := r.ts.loadScanInterceptRules()
	var results []assetInsertResult
	var errs []assetInsertError
	var linkedCompanies taskCompanyCache
	for i, item := range a.Assets {
		domains, ips, urls := assetInterceptCandidates(item)
		if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			errs = append(errs, assetInsertError{Index: i, Error: fmt.Sprintf("asset %s %s; insertion forbidden", assetInputLabel(item), d.Reason)})
			continue
		}
		typ := strings.TrimSpace(item.Type)
		id, err := r.ts.upsertSingleAssetItem(&item, typ, &linkedCompanies)
		if err != nil {
			errs = append(errs, assetInsertError{Index: i, Error: err.Error()})
			continue
		}
		r.ts.afterAssetInserted(ctx, i, id, typ, item, &errs)
		results = append(results, assetInsertResult{Index: i, ID: id, Type: typ})
	}
	assert.That(len(results) <= len(a.Assets), "inserted asset results cannot exceed input")
	return jsonResult(map[string]any{"results": results, "errors": errs})
}

func (t *ToolSet) upsertSingleAssetItem(item *assetInputItem, typ string, linkedCompanies *taskCompanyCache) (int64, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(item != nil, "asset item must not be nil")
	assert.That(linkedCompanies != nil, "company cache must not be nil")
	switch typ {
	case "root_domain":
		return t.as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: item.Domain, ICP: item.ICP, TaskID: t.taskID})
	case "ip":
		return t.as.UpsertIP(db.UpsertIPReq{IP: item.IP, BoundDomains: item.BoundDomains, OpenPorts: item.OpenPorts, TaskID: t.taskID})
	case "subdomain":
		return t.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain: item.Domain, RecordType: item.RecordType, RecordValue: item.RecordValue, ICP: item.ICP, TaskID: t.taskID,
		})
	case "app":
		return t.upsertAppItem(item, linkedCompanies)
	case "service":
		return t.upsertServiceItem(item)
	case "endpoint":
		return t.as.UpsertEndpoint(db.UpsertEndpointReq{URL: item.URL, Method: item.Method, Params: item.Params, IP: item.ServiceIP, TaskID: t.taskID})
	default:
		return 0, fmt.Errorf("unknown type: %s", typ)
	}
}

func (t *ToolSet) verifyAppCompanyLink(companyID int64, cache *taskCompanyCache) error {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(cache != nil, "company cache must not be nil")
	if !cache.loaded {
		ids, err := t.as.TaskCompanyIDs(t.taskID)
		if err != nil {
			return fmt.Errorf("failed to read the task scope: %w", err)
		}
		cache.ids = ids
		cache.loaded = true
	}
	assert.That(cache.loaded, "company cache must be loaded")
	if !cache.ids[companyID] {
		return fmt.Errorf("company_id %d is not linked to this task; an app can only be attributed to a company the operator linked to the task, or leave company_id out", companyID)
	}
	return nil
}

func (t *ToolSet) upsertAppItem(item *assetInputItem, linkedCompanies *taskCompanyCache) (int64, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(item != nil, "app item must not be nil")
	assert.That(linkedCompanies != nil, "company cache must not be nil")
	if t.taskID > 0 && item.CompanyID != nil && *item.CompanyID > 0 {
		if err := t.verifyAppCompanyLink(*item.CompanyID, linkedCompanies); err != nil {
			return 0, err
		}
	}
	return t.as.UpsertApp(db.UpsertAppReq{
		Name: item.AppName, BundleID: item.BundleID, Category: item.Category,
		Description: item.Description, ICP: item.AppICP, CompanyID: item.CompanyID, TaskID: t.taskID,
	})
}

func (t *ToolSet) upsertServiceItem(item *assetInputItem) (int64, error) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(item != nil, "service item must not be nil")
	var err error
	item.Auth, err = db.NormalizeAuth(item.Auth, db.AuthSourceAgent, true)
	if err != nil {
		return 0, err
	}
	if item.URL != "" {
		svcIP := item.ServiceIP
		if svcIP == "" {
			svcIP = item.IP
		}
		return t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: item.URL, Technologies: item.Technologies, StatusCode: item.StatusCode,
			ContentLength: item.ContentLength, PageTitle: item.PageTitle, FaviconMMH3: item.FaviconMMH3,
			Auth: item.Auth, IP: svcIP, TaskID: t.taskID,
		})
	}
	return t.as.UpsertOtherService(db.UpsertOtherServiceReq{
		Domain: item.Domain, IP: item.IP, Port: item.Port, ServiceName: item.ServiceName, Auth: item.Auth, TaskID: t.taskID,
	})
}

func (t *ToolSet) afterAssetInserted(ctx context.Context, idx int, id int64, typ string, item assetInputItem, errs *[]assetInsertError) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(errs != nil, "errors slice pointer must not be nil")
	if intelligenceEnabled(ctx) && typ == "service" && t.taskID > 0 {
		for _, auth := range item.Auth {
			raw, mErr := json.Marshal(auth)
			if mErr != nil {
				*errs = append(*errs, assetInsertError{Index: idx, Error: "asset saved, credential intelligence marshal failed: " + mErr.Error()})
				continue
			}
			input := db.IntelligenceInput{
				Kind:       "credential",
				Title:      fmt.Sprintf("Authentication info for service #%d", id),
				Content:    string(raw),
				Evidence:   fmt.Sprintf("reported via insert_assets, service asset #%d, source intent #%d", id, t.ownerNode),
				Confidence: "observed",
				Status:     "unverified",
				AssetIDs:   []int64{id},
			}
			if _, err := t.saveIntelligence(ctx, 0, input); err != nil {
				*errs = append(*errs, assetInsertError{Index: idx, Error: "asset saved, credential intelligence not saved: " + err.Error()})
			}
		}
	}
	t.writes.Assets++
	t.anchorOwner(id)
	t.recordAssetTaskMetadata(id, typ, item)
}

func (t *ToolSet) recordAssetTaskMetadata(id int64, typ string, item assetInputItem) {
	assert.That(t != nil, "tool set must not be nil")
	assert.That(t.as != nil, "asset store must not be nil")
	if t.taskID > 0 {
		var sourceNodeID *int64
		summary := "Recorded by an agent via insert_assets"
		if t.ownerNode > 0 {
			nodeID := t.ownerNode
			sourceNodeID = &nodeID
			summary = fmt.Sprintf("Recorded by Worker intent #%d via insert_assets", t.ownerNode)
		}
		if err := t.as.SetTaskAssetSource(t.taskID, id, "agent", summary, sourceNodeID); err != nil {
			log.Printf("[assets] set task asset source task=%d asset=%d: %v", t.taskID, id, err)
		}
	}
	svcIP := item.ServiceIP
	if svcIP == "" {
		svcIP = item.IP
	}
	if err := t.as.AddAutoScope(t.taskID, typ, item.Domain, item.URL, svcIP); err != nil {
		log.Printf("[assets] add auto scope task=%d asset=%d: %v", t.taskID, id, err)
	}
}

func (t *ToolSet) addCompanyScope() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := writeTool(
		"add_company_scope",
		"Add a domain/IP/CIDR/ICP filing/company keyword to a company's ASSET SCOPE - domains, networks and ICPs automatically claim matching assets, while keywords are only given to agents as scope hints.\n"+
			"Company names are unique: if company does not exist it is created, otherwise it is reused (the scope is simply merged in).\n"+
			"scope has one entry per line, recognized automatically by the system: root domain / URL / single IP / CIDR range / ICP filing / company keyword.\n"+
			"Always give a reason stating the basis for ownership (whois/certificate/ASN, etc.).\n"+
			"Guardrails: bare TLDs and over-wide ranges are rejected (IPv4 prefix must be /16-/32, IPv6 prefix must be /32-/128); invalid lines are skipped and returned in errors.\n"+
			"Inside a task: only a company the operator linked to this task can be changed (no company is created), and each line must be something this task found "+
			"(recorded as an asset by this task) or that the task goal/description names; other lines are rejected and returned in errors.",
		obj(map[string]any{
			"company": str("Company name (created if missing, reused if it exists; names are unique)"),
			"scope":   str("Asset scope, one entry per line: domain / URL / IP / CIDR / ICP filing / company keyword"),
			"reason":  str("Basis for ownership (evidence/source); always fill this in"),
			"logo":    str("Company logo URL (optional; only takes effect when a new company is created)"),
		}, "company", "scope"),
		addCompanyScopeRunner{ts: t},
	)
	assert.That(tool != nil, "add_company_scope tool must not be nil")
	return tool
}

type addCompanyScopeRunner struct{ ts *ToolSet }

func (r addCompanyScopeRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	if r.ts.cs == nil {
		return actool.Errorf("add_company_scope not enabled: CompanyStore is not initialized"), nil
	}
	var a struct {
		Company string `json:"company"`
		Scope   string `json:"scope"`
		Reason  string `json:"reason"`
		Logo    string `json:"logo"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if strings.TrimSpace(a.Company) == "" {
		return actool.Errorf("company must not be empty"), nil
	}
	lines, rejected, errMsg := r.ts.filterCompanyScopeLines(a.Company, splitLines(a.Scope))
	if errMsg != "" {
		return actool.Errorf(errMsg), nil
	}
	companyID, _, err := r.ts.cs.UpsertCompany(a.Company, a.Logo)
	if err != nil {
		return toolErr("failed to create/get company: " + err.Error())
	}
	added, skipped, invalid, errMsgs := 0, 0, 0, []string(nil)
	if len(lines) > 0 {
		added, skipped, invalid, errMsgs = r.ts.cs.AddScope(companyID, lines, a.Reason)
	}
	errMsgs = append(errMsgs, rejected...)
	out := map[string]any{"company_id": companyID, "added": added, "skipped": skipped, "invalid": invalid}
	if len(rejected) > 0 {
		out["rejected"] = len(rejected)
	}
	if len(errMsgs) > 0 {
		out["errors"] = errMsgs
	}
	return jsonResult(out)
}

func (t *ToolSet) filterCompanyScopeLines(company string, lines []string) (allowed, rejected []string, errMsg string) {
	assert.That(t != nil, "tool set must not be nil")
	if t.taskID <= 0 || t.as == nil {
		return lines, nil, ""
	}
	linked, err := t.as.TaskCompanyIDs(t.taskID)
	if err != nil {
		return nil, nil, "failed to read the task scope: " + err.Error()
	}
	comp, err := t.cs.GetCompanyByName(company)
	if err != nil {
		return nil, nil, "failed to look up the company: " + err.Error()
	}
	if comp == nil || !linked[comp.ID] {
		return nil, nil, "add_company_scope: inside a task, scope can only be added to a company the operator linked to this task; creating a company or changing another company's scope is not available here. Use add_task_scope for targets this task has found"
	}
	allowed = make([]string, 0, len(lines))
	for _, line := range lines {
		if checkErr := t.as.CheckAgentScopeLine(t.taskID, line); checkErr != nil {
			rejected = append(rejected, checkErr.Error())
			continue
		}
		allowed = append(allowed, line)
	}
	assert.That(len(allowed)+len(rejected) == len(lines), "filtered scope lines count mismatch")
	return allowed, rejected, ""
}

func (t *ToolSet) addTaskScope() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := writeTool(
		"add_task_scope",
		"Add test scope to THIS TASK - this is the task's authorization boundary and also the denominator of asset test coverage.\n"+
			"Supported kind values: root_domain (the whole root domain, including every subdomain) / subdomain (one exact subdomain) / ip / cidr / icp / keyword.\n"+
			"Note: hosts that workers touch one by one are added to the scope AUTOMATICALLY by the system (exact subdomain); this tool is for DELIBERATELY WIDENING it - bringing in a whole root domain, or adding a specific subdomain/IP.\n"+
			"Scope can only grow from what THIS TASK has a basis for: a target named in the task goal/description, or one this task has already recorded as an asset (insert_assets). "+
			"Anything else is rejected - have a Worker confirm and record the target first. A range added from a discovered address may be at most /24 (IPv4) or /64 (IPv6).\n"+
			"Companies cannot be added with this tool: a company is linked to the task by the operator.\n"+
			"value: for root_domain/subdomain pass the domain; for ip/cidr pass the IP or range; for icp/keyword pass the ICP filing number or company keyword.\n"+
			"Always give a reason stating the basis (auditable). For several entries use the entries array.",
		obj(map[string]any{
			"entries": map[string]any{"type": "array", "description": "Batch: [{kind, value}]. kind is one of root_domain/subdomain/ip/cidr/icp/keyword.", "items": map[string]any{"type": "object"}},
			"kind":    str("[Single] root_domain / subdomain / ip / cidr / icp / keyword"),
			"value":   str("[Single] domain / IP / CIDR / ICP / keyword"),
			"reason":  str("Basis for adding it (for auditing); always fill this in"),
		}),
		addTaskScopeRunner{ts: t},
	)
	assert.That(tool != nil, "add_task_scope tool must not be nil")
	return tool
}

type addTaskScopeRunner struct{ ts *ToolSet }

func (r addTaskScopeRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	if r.ts.as == nil {
		return actool.Errorf("add_task_scope not enabled: AssetStore is not initialized"), nil
	}
	if r.ts.taskID <= 0 {
		return actool.Errorf("add_task_scope requires a task context (there is no current task)"), nil
	}
	type scopeEntry struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}
	var a struct {
		Entries []scopeEntry `json:"entries"`
		scopeEntry
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return toolErr("invalid add_task_scope arguments: " + err.Error())
	}
	items := a.Entries
	if len(items) == 0 {
		items = []scopeEntry{a.scopeEntry}
	}
	var added []map[string]any
	errs := map[string]string{}
	for i, e := range items {
		ts, err := r.ts.as.AddAgentScope(r.ts.taskID, strings.TrimSpace(e.Kind), e.Value, a.Reason, "agent")
		if err != nil {
			errs[strconv.Itoa(i)] = err.Error()
			continue
		}
		added = append(added, map[string]any{"kind": ts.Kind, "domain": ts.Domain, "net": ts.Net, "value": ts.Value, "company_id": ts.CompanyID})
	}
	out := map[string]any{"added": added}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	return jsonResult(out)
}

func (t *ToolSet) listUntestedAssets() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := readTool(
		"list_untested_assets",
		"Query assets within the scope of THIS TASK AND DIRECTLY LINKED TASKS that are not yet covered by a fact anchor (linked scope is read-only; this is for you to judge whether to test them and does not decide for you).\n"+
			"Optionally filter by asset type: root_domain/subdomain/service/app/endpoint/ip.\n"+
			"Pagination: page starts at 1, page_size defaults to 10. Returns {assets:[{id,type,label}], total, page, page_size}. Available in a task context only.",
		obj(map[string]any{
			"type":      str("Asset type filter (optional): root_domain/subdomain/service/app/endpoint/ip"),
			"page":      intp("Page number, starting at 1 (default 1)"),
			"page_size": intp("Items per page (default 10)"),
		}),
		listUntestedAssetsRunner{ts: t},
	)
	assert.That(tool != nil, "list_untested_assets tool must not be nil")
	return tool
}

type listUntestedAssetsRunner struct{ ts *ToolSet }

func (r listUntestedAssetsRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	if r.ts.as == nil {
		return actool.Errorf("list_untested_assets not enabled: AssetStore is not initialized"), nil
	}
	if r.ts.taskID <= 0 || r.ts.ts == nil {
		return actool.Errorf("list_untested_assets requires a task context"), nil
	}
	var a struct {
		Type     string `json:"type"`
		Page     int    `json:"page"`
		PageSize int    `json:"page_size"`
	}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &a); err != nil {
			return toolErr("invalid arguments: " + err.Error())
		}
	}
	if a.Page <= 0 {
		a.Page = 1
	}
	if a.PageSize <= 0 {
		a.PageSize = 10
	}
	offset := (a.Page - 1) * a.PageSize
	assets, total, err := r.ts.as.ListUntestedAssetsWithSources(r.ts.taskID, strings.TrimSpace(a.Type), a.PageSize, offset)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return jsonResult(map[string]any{"assets": assets, "total": total, "page": a.Page, "page_size": a.PageSize})
}

func (t *ToolSet) listAssets() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := readTool(
		"list_assets",
		"Query the asset store: search with a DSL expression, or fetch directly by id/ids; pagination is supported. By default returns only the assets of this task and directly linked tasks; once the user enables \"Share global assets\", global assets can be queried.\n"+
			"Credentials: service and ip assets carry an auth array. Entries with source=operator were supplied for this test; entries with source=agent were found during testing. Use them where they apply: on the asset they are stored on, or on another target inside the test scope. Find them with has_auth==true.\n"+
			"DSL: field=value fuzzy (ILIKE) | field==value exact | field!=value exclude | numeric fields support > >= < <= | bare word = full-text fuzzy; combine with AND/OR (AND binds tighter), parentheses may be used for grouping. The asset type goes in the separate type parameter, not in the DSL.\n"+
			"When id/ids is not passed, dsl must be non-empty (an unconditional full query is not allowed).\n"+
			"Available fields: domain (root/sub/service domain), root_domain, ip, url, page_title, icp, service_name, app_name, method (e.g. GET/POST), service_type (http|other), record_type (e.g. A/CNAME), technology (array; = fuzzy, == exact), port/status_code/company_id (integers), has_auth (true|false: whether the asset has credentials).\n"+
			"Examples: status_code>=400 AND technology=shiro ; (port==80 OR port==443) AND technology=nginx",
		obj(map[string]any{
			"dsl":    str(`DSL query expression (see the tool description for syntax/fields). Must be non-empty when id/ids is not passed.`),
			"type":   str("Asset type filter: root_domain|ip|subdomain|app|service|endpoint (a separate field that can be combined with dsl; type alone is not enough to query, dsl is still required)"),
			"id":     intp("Fetch directly by a single asset id (optional; mutually exclusive with dsl/type)"),
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Fetch directly by several asset ids (optional; mutually exclusive with dsl/type)"},
			"limit":  intp("Maximum number of results, default 10 (optional)"),
			"offset": intp("Pagination offset, default 0 (optional)"),
		}),
		listAssetsRunner{ts: t},
	)
	assert.That(tool != nil, "list_assets tool must not be nil")
	return tool
}

type listAssetsRunner struct{ ts *ToolSet }

func (r listAssetsRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	if r.ts.as == nil {
		return actool.Errorf("list_assets not enabled: AssetStore is not initialized"), nil
	}
	var a struct {
		DSL    string  `json:"dsl"`
		Type   string  `json:"type"`
		ID     int64   `json:"id"`
		IDs    []int64 `json:"ids"`
		Limit  int     `json:"limit"`
		Offset int     `json:"offset"`
	}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &a); err != nil {
			return toolErr("invalid arguments: " + err.Error())
		}
	}
	if a.Limit <= 0 {
		a.Limit = 10
	}
	var assets []*db.Asset
	var err error
	switch {
	case a.ID > 0:
		assets, err = r.ts.as.GetByIDsInScope(r.ts.taskID, []int64{a.ID})
	case len(a.IDs) > 0:
		assets, err = r.ts.as.GetByIDsInScope(r.ts.taskID, a.IDs)
	case a.DSL != "":
		assets, err = r.ts.as.QueryDSLInScope(a.DSL, a.Type, r.ts.taskID, a.Limit, a.Offset)
	default:
		return actool.Errorf("dsl must not be empty when id/ids is not passed: querying all assets unconditionally is not allowed, please provide a query condition"), nil
	}
	if err != nil {
		return toolErr("DSL error: " + err.Error())
	}
	return jsonResult(map[string]any{"count": len(assets), "assets": assets})
}

func (t *ToolSet) listCompanies() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := readTool(
		"list_companies",
		"List the COMPANIES visible to the current task together with their asset scope and the number of visible assets; once \"Share global assets\" is enabled, global companies can be queried. Use it to see which companies exist and "+
			"to get a company_id (used when insert_assets links an app, or when list_assets filters by company_id). "+
			"Seeing a company here does not put it in the test scope: scope tools only work on a company the operator linked to the task. "+
			"Optionally search does a fuzzy filter on the company name (case-insensitive); leave it empty to return all.",
		obj(map[string]any{
			"search": str("Fuzzy filter on the company name (optional, case-insensitive); leave empty to return all"),
		}),
		listCompaniesRunner{ts: t},
	)
	assert.That(tool != nil, "list_companies tool must not be nil")
	return tool
}

type listCompaniesRunner struct{ ts *ToolSet }

func (r listCompaniesRunner) Run(_ context.Context, in json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil, "tool set must not be nil")
	if r.ts.cs == nil {
		return actool.Errorf("list_companies not enabled: CompanyStore is not initialized"), nil
	}
	var a struct {
		Search string `json:"search"`
	}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &a); err != nil {
			return toolErr("invalid arguments: " + err.Error())
		}
	}
	cos, err := r.ts.cs.ListCompaniesForTask(r.ts.taskID)
	if err != nil {
		return toolErr("failed to query companies: " + err.Error())
	}
	q := strings.ToLower(strings.TrimSpace(a.Search))
	type companyOut struct {
		ID         int64    `json:"id"`
		Name       string   `json:"name"`
		AssetCount int      `json:"asset_count"`
		Scope      []string `json:"scope"`
	}
	out := make([]companyOut, 0, len(cos))
	for _, c := range cos {
		if q != "" && !strings.Contains(strings.ToLower(c.Name), q) {
			continue
		}
		scope := make([]string, 0, len(c.Scope))
		for _, rule := range c.Scope {
			scope = append(scope, rule.Raw)
		}
		out = append(out, companyOut{ID: c.ID, Name: c.Name, AssetCount: c.AssetCount, Scope: scope})
	}
	return jsonResult(map[string]any{"count": len(out), "companies": out})
}

func splitLines(s string) []string {
	raw := strings.Split(s, "\n")
	var out []string
	for _, line := range raw {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	assert.That(len(out) <= len(raw), "non-empty lines cannot exceed raw line count")
	return out
}

// WorkerTools returns the domain tool set for worker runs.
func (t *ToolSet) WorkerTools() []actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tools := []actool.CoreTool{
		t.listFindings(),
		t.addFinding(), t.recordFact(), t.recordIntelligence(),
		t.insertAssets(), t.ingestScanOutput(), t.listAssets(),
		t.listCredentials(),
		t.searchAllWorkerTraces(), t.getWorkerTrace(),
		t.nodeDetail(),
	}
	assert.That(len(tools) > 0, "worker tools must not be empty")
	return tools
}

// MainAgentTools returns the domain tool set for main-agent runs.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tools := []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(),
		t.steerWorkTool(),
		t.setGoals(),
		t.setConstraints(),
		t.insertAssets(), t.addCompanyScope(), t.listAssets(),
		t.addFinding(), t.recordFact(), t.recordIntelligence(),
		t.addTaskScope(),
		t.listUntestedAssets(),
	}
	assert.That(len(tools) > 0, "main agent tools must not be empty")
	return tools
}

// AllDomainTools returns the deduplicated union of domain tools across all roles.
func (t *ToolSet) AllDomainTools() []actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	seen := map[string]bool{}
	var out []actool.CoreTool
	all := append(append(t.MainAgentTools(), t.PlannerTools()...), t.WorkerTools()...)
	for _, tool := range all {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	assert.That(len(out) > 0, "domain tools union must not be empty")
	return out
}
