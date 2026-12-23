package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// Asset is a row in the assets table.
type Asset struct {
	ID                int64            `json:"id"`
	Type              string           `json:"type"`
	CompanyID         *int64           `json:"company_id,omitempty"`
	TaskIDs           []int64          `json:"task_ids"`
	Domain            string           `json:"domain,omitempty"`
	RootDomain        string           `json:"root_domain,omitempty"`
	IP                string           `json:"ip,omitempty"`
	CSegment          string           `json:"c_segment,omitempty"`
	Port              *int             `json:"port,omitempty"`
	ICP               string           `json:"icp,omitempty"`
	BoundDomains      []string         `json:"bound_domains,omitempty"`
	OpenPorts         []map[string]any `json:"open_ports,omitempty"`
	RecordType        string           `json:"record_type,omitempty"`
	RecordValue       []string         `json:"record_value,omitempty"`
	BundleID          string           `json:"bundle_id,omitempty"`
	AppName           string           `json:"app_name,omitempty"`
	Category          string           `json:"category,omitempty"`
	AppDescription    string           `json:"app_description,omitempty"`
	AppICP            string           `json:"app_icp,omitempty"`
	URL               string           `json:"url,omitempty"`
	ServiceType       string           `json:"service_type,omitempty"`
	ServiceName       string           `json:"service_name,omitempty"`
	FaviconMMH3       string           `json:"favicon_mmh3,omitempty"`
	StatusCode        *int             `json:"status_code,omitempty"`
	ContentLength     *int64           `json:"content_length,omitempty"`
	PageTitle         string           `json:"page_title,omitempty"`
	Technologies      []string         `json:"technologies,omitempty"`
	Auth              []map[string]any `json:"auth,omitempty"`
	Method            string           `json:"method,omitempty"`
	Params            []map[string]any `json:"params,omitempty"`
	Extra             map[string]any   `json:"extra,omitempty"`
	LastSeen          string           `json:"last_seen"`
	TaskSource        string           `json:"task_source,omitempty"`
	TaskSourceSummary string           `json:"task_source_summary,omitempty"`
	TaskSourceNodeID  *int64           `json:"task_source_node_id,omitempty"`
}

// AuthItem is one entry in the auth array.
type AuthItem struct {
	Type        string `json:"type,omitempty"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	Token       string `json:"token,omitempty"`
	Description string `json:"description,omitempty"`
}

// ParamItem is one entry in the params array.
type ParamItem struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	Type     string `json:"type,omitempty"`
}

// PortService is one entry in the open_ports array.
type PortService struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// AssetStore operates on the assets table.
type AssetStore struct {
	db      *DB
	company *CompanyStore
	tx      *sql.Tx
}

// Assets returns the asset store.
func (d *DB) Assets() *AssetStore {
	assert.That(d != nil, "DB must not be nil")
	return &AssetStore{db: d, company: d.Companies()}
}

// Companies returns the company store linked to this asset store.
func (s *AssetStore) Companies() *CompanyStore {
	assert.That(s != nil, "asset store must not be nil")
	return s.company
}

type scopeMutationTx struct {
	tx *sql.Tx
}

func (m scopeMutationTx) rollback() {
	if m.tx != nil {
		rollbackTx(m.tx)
	}
}

func (m scopeMutationTx) commit() error {
	if m.tx == nil {
		return nil
	}
	return m.tx.Commit()
}

func (s *AssetStore) beginScopeMutation() (scoped *AssetStore, mut scopeMutationTx, err error) {
	assert.That(s != nil, "asset store must not be nil")
	if s.tx != nil {
		return s, scopeMutationTx{}, nil
	}
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return nil, scopeMutationTx{}, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	if lockErr := lockCompanyScopeMutation(s.db.reqCtx, tx); lockErr != nil {
		rollbackTx(tx)
		return nil, scopeMutationTx{}, lockErr
	}
	return &AssetStore{db: s.db, company: s.company, tx: tx}, scopeMutationTx{tx: tx}, nil
}

func (s *AssetStore) resolveCompanyWithICP(rootDomain, ipStr, icp string) (*int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	if s.tx != nil {
		assert.That(s.db != nil && s.db.reqCtx != nil, "asset store DB and context must not be nil")
		return resolveCompanyWithICP(s.db.reqCtx, s.tx, rootDomain, ipStr, icp)
	}
	assert.That(s.company != nil, "company store must not be nil")
	return s.company.ResolveCompanyWithICP(rootDomain, ipStr, icp)
}

func logBestEffortAssetErr(op string, err error) {
	if err != nil {
		log.Printf("[assets] best-effort %s failed: %v", op, err)
	}
}

func calcCSegment(ipStr string) string {
	if ipStr == "" {
		return ""
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	if ip.To4() != nil {
		parts := strings.Split(ipStr, ".")
		if len(parts) == 4 {
			return parts[0] + "." + parts[1] + "." + parts[2] + ".0/24"
		}
		return ""
	}
	_, ipnet, err := net.ParseCIDR(ipStr + "/48")
	if err != nil {
		return ""
	}
	return ipnet.String()
}

func normalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	s := u.String()
	if strings.HasSuffix(s, "/") && u.Path == "/" && u.RawQuery == "" {
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

func parseURL(raw string) (domain string, port int, serviceName string) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, ""
	}
	domain = strings.ToLower(u.Hostname())
	port = defaultPort(strings.ToLower(u.Scheme), u.Port())
	switch strings.ToLower(u.Scheme) {
	case "https":
		serviceName = "HTTPS"
	case "http":
		serviceName = "HTTP"
	default:
		serviceName = strings.ToUpper(u.Scheme)
	}
	return domain, port, serviceName
}

func marshalJSONBArray(items []map[string]any) (string, error) {
	if len(items) == 0 {
		return "{}", nil
	}
	assert.That(len(items) > 0, "items must not be empty")
	parts := make([]string, len(items))
	for i, m := range items {
		b, err := json.Marshal(m)
		if err != nil {
			return "", err
		}
		assert.That(len(b) > 0, "marshaled JSON must not be empty")
		s := strings.ReplaceAll(string(b), `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		parts[i] = `"` + s + `"`
	}
	assert.That(len(parts) == len(items), "marshaled JSONB elements must match input count")
	return "{" + strings.Join(parts, ",") + "}", nil
}

func marshalStringArray(items []string) string {
	if len(items) == 0 {
		return "{}"
	}
	assert.That(len(items) > 0, "items must not be empty")
	escaped := make([]string, len(items))
	for i, s := range items {
		escaped[i] = `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	assert.That(len(escaped) == len(items), "marshaled string elements must match input count")
	return "{" + strings.Join(escaped, ",") + "}"
}

func marshalPortServices(ps []PortService) (string, error) {
	items := make([]map[string]any, len(ps))
	for i, p := range ps {
		items[i] = map[string]any{"port": p.Port, "service": p.Service}
	}
	return marshalJSONBArray(items)
}

func nullableInt(v int) any {
	if v == 0 {
		return nil
	}
	return v
}

func nullableString(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func taskIDsArrayLiteral(taskID int64) string {
	if taskID > 0 {
		return fmt.Sprintf("{%d}", taskID)
	}
	return "{}"
}

func rootDomainOrSelf(domain string) string {
	if domain == "" {
		return ""
	}
	// The second result tells if domain is the apex. It is not a success flag.
	root, isApex := RootDomain(domain)
	if isApex || root != "" {
		return root
	}
	return domain
}

func parseURLHost(raw string) string {
	host, port, serviceName := parseURL(raw)
	if port < 0 && serviceName == "" {
		return ""
	}
	return host
}

func parseURLHostPort(raw string) (host string, port int) {
	host, port, serviceName := parseURL(raw)
	if port < 0 && serviceName == "" {
		return "", 0
	}
	return host, port
}

// UpsertRootDomainReq is the input for UpsertRootDomain.
type UpsertRootDomainReq struct {
	Domain string
	ICP    string
	TaskID int64
}

// UpsertRootDomain inserts or merges a root domain asset.
func (s *AssetStore) UpsertRootDomain(req UpsertRootDomainReq) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	domain := DomainKey(req.Domain)
	if domain == "" {
		return 0, fmt.Errorf("domain is required")
	}
	scoped, mut, err := s.beginScopeMutation()
	if err != nil {
		return 0, err
	}
	defer mut.rollback()
	companyID, err := scoped.resolveCompanyWithICP(domain, "", req.ICP)
	if err != nil {
		return 0, err
	}
	var id int64
	err = scoped.db.txQueryRow(scoped.tx, `
INSERT INTO assets(type, domain, root_domain, icp, company_id, company_source, task_ids)
VALUES ('root_domain', $1, $1, $2, $3, 'scope', $4::bigint[])
ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
    icp        = COALESCE(EXCLUDED.icp, assets.icp),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    extra      = assets.extra || EXCLUDED.extra,
    last_seen  = now()
RETURNING id`, domain, nullableString(req.ICP), companyID, taskIDsArrayLiteral(req.TaskID)).Scan(&id)
	if err != nil {
		return 0, err
	}
	if commitErr := mut.commit(); commitErr != nil {
		return 0, commitErr
	}
	assert.That(id > 0, "upserted root domain ID must be positive")
	return id, nil
}

// ErrAssetIPInvalid marks a non-address value in an asset IP field.
const ErrAssetIPInvalid = sentinelError("invalid asset ip")

// ValidateAssetIP rejects hostnames in the IP column and accepts empty values or valid IPs.
func ValidateAssetIP(value string) error {
	if value == "" || net.ParseIP(value) != nil {
		return nil
	}
	return fmt.Errorf(
		"%w: ip must be an IPv4/IPv6 address, got %q. If this is a hostname, use type=subdomain and fill in the domain field instead; "+
			"if you really want to record an address, resolve the A/AAAA record first, then put the resolved address in ip",
		ErrAssetIPInvalid, value)
}

// UpsertIPReq is the input for UpsertIP.
type UpsertIPReq struct {
	IP           string
	BoundDomains []string
	OpenPorts    []PortService
	TaskID       int64
}

// UpsertIP inserts or merges an IP asset.
func (s *AssetStore) UpsertIP(req UpsertIPReq) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	if req.IP == "" {
		return 0, fmt.Errorf("ip is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	scoped, mut, err := s.beginScopeMutation()
	if err != nil {
		return 0, err
	}
	defer mut.rollback()
	companyID, err := scoped.resolveCompanyWithICP("", req.IP, "")
	if err != nil {
		return 0, err
	}
	openPortsJSON, err := marshalPortServices(req.OpenPorts)
	if err != nil {
		return 0, err
	}
	var id int64
	err = scoped.db.txQueryRow(scoped.tx, `
INSERT INTO assets(type, ip, c_segment, bound_domains, open_ports, company_id, company_source, task_ids)
VALUES ('ip', $1, $2::cidr, $3::text[], $4::jsonb[], $5, 'scope', $6::bigint[])
ON CONFLICT (ip) WHERE type = 'ip' DO UPDATE SET
    bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(assets.bound_domains || EXCLUDED.bound_domains))),
    open_ports    = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'port')::int) elem
            FROM unnest(assets.open_ports || EXCLUDED.open_ports) AS elem
            ORDER BY (elem->>'port')::int,
                     CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END
        )
    ),
    c_segment  = COALESCE(assets.c_segment, EXCLUDED.c_segment),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    last_seen  = now()
RETURNING id`, req.IP, nullableString(calcCSegment(req.IP)), marshalStringArray(req.BoundDomains), openPortsJSON, companyID, taskIDsArrayLiteral(req.TaskID)).Scan(&id)
	if err != nil {
		return 0, err
	}
	if commitErr := mut.commit(); commitErr != nil {
		return 0, commitErr
	}
	assert.That(id > 0, "upserted IP asset ID must be positive")
	return id, nil
}

// AppendIPPort appends a port-service entry to an IP asset open_ports list.
func (s *AssetStore) AppendIPPort(ipStr string, port int, serviceName string) error {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if ipStr == "" || port == 0 {
		return nil
	}
	entry, err := json.Marshal(map[string]any{"port": port, "service": serviceName})
	if err != nil {
		return err
	}
	assert.That(len(entry) > 0, "marshaled JSON must not be empty")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	_, err = s.db.execBG(`
UPDATE assets SET
    open_ports = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'port')::int) elem
            FROM unnest(open_ports || ARRAY[$1::jsonb]) AS elem
            ORDER BY (elem->>'port')::int,
                     CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END
        )
    ),
    last_seen = now()
WHERE type = 'ip' AND ip = $2`, string(entry), ipStr)
	return err
}

// AppendIPBoundDomain appends a domain to an IP asset bound_domains list.
func (s *AssetStore) AppendIPBoundDomain(ipStr, domain string) error {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if ipStr == "" || domain == "" {
		return nil
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	_, err := s.db.execBG(`
UPDATE assets SET
    bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(bound_domains || ARRAY[$1::text]))),
    last_seen = now()
WHERE type = 'ip' AND ip = $2`, domain, ipStr)
	return err
}

// UpsertSubdomainReq is the input for UpsertSubdomain.
type UpsertSubdomainReq struct {
	Domain      string
	RecordType  string
	RecordValue []string
	ICP         string
	TaskID      int64
}

// UpsertSubdomain inserts or merges a subdomain asset and links its root domain and IPs.
func (s *AssetStore) UpsertSubdomain(req UpsertSubdomainReq) (id int64, err error) {
	assert.That(s != nil, "asset store must not be nil")
	domain := DomainKey(req.Domain)
	if domain == "" {
		return 0, fmt.Errorf("domain is required")
	}
	scoped, mut, err := s.beginScopeMutation()
	if err != nil {
		return 0, err
	}
	defer mut.rollback()
	rootDomain := rootDomainOrSelf(domain)
	companyID, err := scoped.resolveCompanyWithICP(rootDomain, "", req.ICP)
	if err != nil {
		return 0, err
	}
	_, rootErr := scoped.UpsertRootDomain(UpsertRootDomainReq{Domain: rootDomain, TaskID: req.TaskID})
	logBestEffortAssetErr("upsert root domain", rootErr)
	ipStr := scoped.linkSubdomainIPs(domain, req)
	if companyID == nil && ipStr != "" {
		resolvedID, resolveErr := scoped.resolveCompanyWithICP("", ipStr, "")
		logBestEffortAssetErr("resolve subdomain IP company", resolveErr)
		companyID = resolvedID
	}
	err = scoped.db.txQueryRow(scoped.tx, `
INSERT INTO assets(type, domain, root_domain, record_type, record_value, ip, c_segment, icp, company_id, company_source, task_ids)
VALUES ('subdomain', $1, $2, $3, $4::text[], $5, $6::cidr, $7, $8, 'scope', $9::bigint[])
ON CONFLICT (domain, COALESCE(record_type,'')) WHERE type = 'subdomain' DO UPDATE SET
    ip           = COALESCE(EXCLUDED.ip, assets.ip),
    c_segment    = COALESCE(EXCLUDED.c_segment, assets.c_segment),
    icp          = COALESCE(EXCLUDED.icp, assets.icp),
    company_id   = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids     = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    record_value = (SELECT ARRAY(SELECT DISTINCT unnest(assets.record_value || EXCLUDED.record_value))),
    extra        = assets.extra || EXCLUDED.extra,
    last_seen    = now()
RETURNING id`, domain, rootDomain, req.RecordType, marshalStringArray(req.RecordValue),
		nullableString(ipStr), nullableString(calcCSegment(ipStr)), nullableString(req.ICP), companyID, taskIDsArrayLiteral(req.TaskID)).Scan(&id)
	if err != nil {
		return 0, err
	}
	if commitErr := mut.commit(); commitErr != nil {
		return 0, commitErr
	}
	assert.That(id > 0, "upserted subdomain ID must be positive")
	return id, nil
}

func (s *AssetStore) linkSubdomainIPs(domain string, req UpsertSubdomainReq) string {
	assert.That(s != nil, "asset store must not be nil")
	if req.RecordType != "A" && req.RecordType != "AAAA" {
		return ""
	}
	var firstIP string
	for _, rv := range req.RecordValue {
		for _, part := range strings.Split(rv, ",") {
			candidate := strings.TrimSpace(part)
			if candidate == "" || net.ParseIP(candidate) == nil {
				continue
			}
			if firstIP == "" {
				firstIP = candidate
			}
			_, ipErr := s.UpsertIP(UpsertIPReq{
				IP:           candidate,
				BoundDomains: []string{domain},
				TaskID:       req.TaskID,
			})
			logBestEffortAssetErr("upsert subdomain IP", ipErr)
		}
	}
	return firstIP
}

// UpsertAppReq is the input for UpsertApp.
type UpsertAppReq struct {
	Name        string
	BundleID    string
	Category    string
	Description string
	ICP         string
	CompanyID   *int64
	TaskID      int64
}

// UpsertApp inserts or merges an app asset.
func (s *AssetStore) UpsertApp(req UpsertAppReq) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	if req.Name == "" {
		return 0, fmt.Errorf("app name is required")
	}
	scoped, mut, err := s.beginScopeMutation()
	if err != nil {
		return 0, err
	}
	defer mut.rollback()
	companyIDVal, companySource, err := scoped.resolveAppCompany(req)
	if err != nil {
		return 0, err
	}
	id, err := upsertAppTx(s.db.reqCtx, scoped.tx, req, companyIDVal, companySource)
	if err != nil {
		return 0, err
	}
	if commitErr := mut.commit(); commitErr != nil {
		return 0, commitErr
	}
	assert.That(id > 0, "upserted app ID must be positive")
	return id, nil
}

func (s *AssetStore) resolveAppCompany(req UpsertAppReq) (companyIDVal any, companySource string, err error) {
	assert.That(s != nil, "asset store must not be nil")
	if req.CompanyID != nil {
		return *req.CompanyID, "explicit", nil
	}
	companyID, err := s.resolveCompanyWithICP("", "", req.ICP)
	if err != nil {
		return nil, "", err
	}
	if companyID != nil {
		return *companyID, "scope", nil
	}
	return nil, "scope", nil
}

func upsertAppTx(ctx context.Context, tx *sql.Tx, req UpsertAppReq, companyIDVal any, companySource string) (int64, error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	assert.That(companySource != "", "company source must not be empty")
	var id int64
	var err error
	if req.BundleID != "" {
		err = tx.QueryRowContext(ctx, `
INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
VALUES ('app', $1, $2, $3, $4, $5, $6, $7, $8::bigint[])
ON CONFLICT (bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL DO UPDATE SET
    app_name        = COALESCE(EXCLUDED.app_name, assets.app_name),
    category        = COALESCE(EXCLUDED.category, assets.category),
    app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
    app_icp         = COALESCE(EXCLUDED.app_icp, assets.app_icp),
    company_id      = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN EXCLUDED.company_id
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source  = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN 'explicit'
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids        = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    last_seen       = now()
RETURNING id`, nullableString(req.BundleID), req.Name, nullableString(req.Category), nullableString(req.Description),
			nullableString(req.ICP), companyIDVal, companySource, taskIDsArrayLiteral(req.TaskID)).Scan(&id)
		return id, err
	}
	err = tx.QueryRowContext(ctx, `
INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
VALUES ('app', NULL, $1, $2, $3, $4, $5, $6, $7::bigint[])
ON CONFLICT (app_name) WHERE type = 'app' AND bundle_id IS NULL DO UPDATE SET
    category        = COALESCE(EXCLUDED.category, assets.category),
    app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
    app_icp         = COALESCE(EXCLUDED.app_icp, assets.app_icp),
    company_id      = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN EXCLUDED.company_id
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source  = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN 'explicit'
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    task_ids        = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    last_seen       = now()
RETURNING id`, req.Name, nullableString(req.Category), nullableString(req.Description),
		nullableString(req.ICP), companyIDVal, companySource, taskIDsArrayLiteral(req.TaskID)).Scan(&id)
	return id, err
}

// UpsertHTTPServiceReq is the input for UpsertHTTPService.
type UpsertHTTPServiceReq struct {
	URL           string
	Technologies  []string
	StatusCode    *int
	ContentLength *int64
	PageTitle     string
	FaviconMMH3   string
	Auth          []map[string]any
	IP            string
	TaskID        int64
}

func upsertHTTPServiceSQL() string {
	return `
INSERT INTO assets(
    type, url, service_type, service_name, domain, ip, port, root_domain,
    c_segment, favicon_mmh3, technologies, status_code, content_length, page_title,
    auth, company_id, company_source, task_ids
)
VALUES (
    'service', $1, 'http', $2, $3, $4, $5, $6,
    $7::cidr, $8, $9::text[], $10, $11, $12,
    $13::jsonb[], $14, 'scope', $15::bigint[]
)
ON CONFLICT (url) WHERE type = 'service' AND service_type = 'http' DO UPDATE SET
    status_code    = COALESCE(EXCLUDED.status_code,    assets.status_code),
    content_length = COALESCE(EXCLUDED.content_length, assets.content_length),
    page_title     = COALESCE(EXCLUDED.page_title,     assets.page_title),
    favicon_mmh3   = COALESCE(EXCLUDED.favicon_mmh3,   assets.favicon_mmh3),
    ip             = COALESCE(EXCLUDED.ip,             assets.ip),
    c_segment      = COALESCE(EXCLUDED.c_segment,      assets.c_segment),
    technologies   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.technologies || EXCLUDED.technologies))),
    auth           = ` + authMergeExcludedSQL() + `,
    task_ids       = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    company_id     = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    last_seen      = now()
RETURNING id`
}

// UpsertHTTPService inserts or merges an HTTP service asset and its host assets.
func (s *AssetStore) UpsertHTTPService(req UpsertHTTPServiceReq) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	if req.URL == "" {
		return 0, fmt.Errorf("url is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	scoped, mut, err := s.beginScopeMutation()
	if err != nil {
		return 0, err
	}
	defer mut.rollback()
	normURL := normalizeURL(req.URL)
	domain, port, serviceName := parseURL(normURL)
	rootDomain := rootDomainOrSelf(domain)
	companyID, err := scoped.resolveCompanyWithICP(rootDomain, req.IP, "")
	if err != nil {
		return 0, err
	}
	authJSON, err := marshalJSONBArray(req.Auth)
	if err != nil {
		return 0, err
	}
	var id int64
	err = scoped.db.txQueryRow(scoped.tx, upsertHTTPServiceSQL(),
		normURL, serviceName, nullableString(domain), nullableString(req.IP), nullableInt(port), rootDomain,
		nullableString(calcCSegment(req.IP)), nullableString(req.FaviconMMH3), marshalStringArray(req.Technologies),
		req.StatusCode, req.ContentLength, nullableString(req.PageTitle), authJSON, companyID, taskIDsArrayLiteral(req.TaskID),
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	scoped.linkHTTPServiceSideEffects(domain, rootDomain, req.IP, port, serviceName, req.TaskID)
	if commitErr := mut.commit(); commitErr != nil {
		return 0, commitErr
	}
	assert.That(id > 0, "upserted HTTP service ID must be positive")
	return id, nil
}

func (s *AssetStore) linkHTTPServiceSideEffects(domain, rootDomain, ip string, port int, serviceName string, taskID int64) {
	assert.That(s != nil, "asset store must not be nil")
	s.linkHostAssets(domain, rootDomain, taskID)
	if ip == "" {
		return
	}
	var boundDomains []string
	if domain != "" {
		boundDomains = []string{domain}
	}
	var openPorts []PortService
	if port > 0 {
		openPorts = []PortService{{Port: port, Service: serviceName}}
	}
	_, ipErr := s.UpsertIP(UpsertIPReq{
		IP:           ip,
		BoundDomains: boundDomains,
		OpenPorts:    openPorts,
		TaskID:       taskID,
	})
	logBestEffortAssetErr("upsert HTTP service IP", ipErr)
}

// UpsertOtherServiceReq is the input for UpsertOtherService.
type UpsertOtherServiceReq struct {
	Domain      string
	IP          string
	Port        int
	ServiceName string
	Auth        []map[string]any
	TaskID      int64
}

// UpsertOtherService inserts or merges a non-HTTP service asset.
func (s *AssetStore) UpsertOtherService(req UpsertOtherServiceReq) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	if err := validateOtherServiceReq(req); err != nil {
		return 0, err
	}
	scoped, mut, err := s.beginScopeMutation()
	if err != nil {
		return 0, err
	}
	defer mut.rollback()
	serviceName := strings.ToLower(strings.TrimSpace(req.ServiceName))
	domain := DomainKey(req.Domain)
	rootDomain := rootDomainOrSelf(domain)
	companyID, err := scoped.resolveCompanyWithICP(rootDomain, req.IP, "")
	if err != nil {
		return 0, err
	}
	authJSON, err := marshalJSONBArray(req.Auth)
	if err != nil {
		return 0, err
	}
	var id int64
	err = scoped.db.txQueryRow(scoped.tx, `
INSERT INTO assets(
    type, service_type, service_name, domain, ip, port, root_domain,
    c_segment, auth, company_id, company_source, task_ids
)
VALUES ('service', 'other', $1, $2, $3, $4, $5, $6::cidr, $7::jsonb[], $8, 'scope', $9::bigint[])
ON CONFLICT (COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other' DO UPDATE SET
    domain     = COALESCE(EXCLUDED.domain,     assets.domain),
    ip         = COALESCE(EXCLUDED.ip,         assets.ip),
    c_segment  = COALESCE(EXCLUDED.c_segment,  assets.c_segment),
    auth       = `+authMergeExcludedSQL()+`,
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    last_seen  = now()
RETURNING id`,
		serviceName, nullableString(domain), nullableString(req.IP), req.Port, nullableString(rootDomain),
		nullableString(calcCSegment(req.IP)), authJSON, companyID, taskIDsArrayLiteral(req.TaskID),
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	scoped.linkOtherServiceSideEffects(domain, rootDomain, req.IP, req.Port, serviceName, req.TaskID)
	if commitErr := mut.commit(); commitErr != nil {
		return 0, commitErr
	}
	assert.That(id > 0, "upserted non-HTTP service ID must be positive")
	return id, nil
}

func validateOtherServiceReq(req UpsertOtherServiceReq) error {
	if req.Domain == "" && req.IP == "" {
		return fmt.Errorf("domain or ip is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return err
	}
	if req.Port == 0 {
		return fmt.Errorf("port is required")
	}
	if req.ServiceName == "" {
		return fmt.Errorf("service_name is required")
	}
	return nil
}

func (s *AssetStore) linkOtherServiceSideEffects(domain, rootDomain, ip string, port int, serviceName string, taskID int64) {
	assert.That(s != nil, "asset store must not be nil")
	if ip != "" && port > 0 {
		var boundDomains []string
		if domain != "" {
			boundDomains = []string{domain}
		}
		_, ipErr := s.UpsertIP(UpsertIPReq{
			IP:           ip,
			BoundDomains: boundDomains,
			OpenPorts:    []PortService{{Port: port, Service: serviceName}},
			TaskID:       taskID,
		})
		logBestEffortAssetErr("upsert other service IP", ipErr)
	}
	s.linkHostAssets(domain, rootDomain, taskID)
}

func (s *AssetStore) linkHostAssets(domain, rootDomain string, taskID int64) {
	assert.That(s != nil, "asset store must not be nil")
	if rootDomain != "" {
		_, rootErr := s.UpsertRootDomain(UpsertRootDomainReq{Domain: rootDomain, TaskID: taskID})
		logBestEffortAssetErr("link root domain", rootErr)
	}
	if domain != "" && domain != rootDomain && net.ParseIP(domain) == nil {
		_, subErr := s.UpsertSubdomain(UpsertSubdomainReq{Domain: domain, TaskID: taskID})
		logBestEffortAssetErr("link subdomain", subErr)
	}
}

// UpsertEndpointReq is the input for UpsertEndpoint.
type UpsertEndpointReq struct {
	URL    string
	Method string
	Params []map[string]any
	IP     string
	TaskID int64
}

const upsertEndpointSQL = `
INSERT INTO assets(
    type, url, method, domain, ip, port, root_domain,
    params, company_id, company_source, task_ids, c_segment
)
VALUES ('endpoint', $1, $2, $3, $4, $5, $6, $7::jsonb[], $8, 'scope', $9::bigint[], $10::cidr)
ON CONFLICT (url, method) WHERE type = 'endpoint' DO UPDATE SET
    params     = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'location'), (elem->>'name')) elem
            FROM unnest(assets.params || EXCLUDED.params) AS elem
            ORDER BY (elem->>'location'), (elem->>'name'), elem::text DESC
        )
    ),
    ip         = COALESCE(EXCLUDED.ip,        assets.ip),
    c_segment  = COALESCE(EXCLUDED.c_segment, assets.c_segment),
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,
    last_seen  = now()
RETURNING id`

// UpsertEndpoint inserts or merges an endpoint asset and links its host assets.
func (s *AssetStore) UpsertEndpoint(req UpsertEndpointReq) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	if req.URL == "" {
		return 0, fmt.Errorf("url is required")
	}
	if req.Method == "" {
		return 0, fmt.Errorf("method is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	scoped, mut, err := s.beginScopeMutation()
	if err != nil {
		return 0, err
	}
	defer mut.rollback()
	method := strings.ToUpper(req.Method)
	normURL := normalizeURL(req.URL)
	domain, port := parseURLHostPort(normURL)
	rootDomain := rootDomainOrSelf(domain)
	companyID, err := scoped.resolveCompanyWithICP(rootDomain, req.IP, "")
	if err != nil {
		return 0, err
	}
	paramsJSON, err := marshalJSONBArray(req.Params)
	if err != nil {
		return 0, err
	}
	var id int64
	err = scoped.db.txQueryRow(scoped.tx, upsertEndpointSQL,
		normURL, method, nullableString(domain), nullableString(req.IP), nullableInt(port), nullableString(rootDomain),
		paramsJSON, companyID, taskIDsArrayLiteral(req.TaskID), nullableString(calcCSegment(req.IP)),
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	scoped.linkHostAssets(domain, rootDomain, req.TaskID)
	if req.IP != "" {
		_, ipErr := scoped.UpsertIP(UpsertIPReq{IP: req.IP, TaskID: req.TaskID})
		logBestEffortAssetErr("upsert endpoint IP", ipErr)
	}
	if commitErr := mut.commit(); commitErr != nil {
		return 0, commitErr
	}
	assert.That(id > 0, "upserted endpoint ID must be positive")
	return id, nil
}

const assetSelectCols = `SELECT id, type, company_id, array_to_json(task_ids)::text,
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(c_segment::text,''), port,
       COALESCE(icp,''), array_to_json(bound_domains)::text, array_to_json(open_ports)::text, COALESCE(record_type,''),
       array_to_json(record_value)::text, COALESCE(bundle_id,''), COALESCE(app_name,''),
       COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
       COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''),
       COALESCE(favicon_mmh3,''), status_code, content_length,
       COALESCE(page_title,''), array_to_json(technologies)::text, array_to_json(auth)::text,
       COALESCE(method,''), array_to_json(params)::text, extra, last_seen::text
FROM assets`

// QueryByType returns asset rows of one type ordered newest first.
func (s *AssetStore) QueryByType(typ string, limit, offset int) (assets []*Asset, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if limit <= 0 {
		limit = 50
	}
	assert.That(limit > 0, "query limit must be positive")
	if offset < 0 {
		offset = 0
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(assetSelectCols+`
WHERE type = $1
ORDER BY last_seen DESC, id DESC
LIMIT $2 OFFSET $3`, typ, limit, offset)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanAssets(rows)
}

// CountByType returns the total asset count for one type.
func (s *AssetStore) CountByType(typ string) (int, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	var n int
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT count(*) FROM assets WHERE type = $1`, typ).Scan(&n)
	return n, err
}

// QueryByCompany returns assets for a company, optionally filtered by type.
func (s *AssetStore) QueryByCompany(companyID int64, typ string, limit, offset int) (assets []*Asset, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	q := assetSelectCols + ` WHERE company_id = $1`
	args := []any{companyID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	q += pageClause(&args, limit, offset)
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(q, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanAssets(rows)
}

// CountByCompany returns the asset count for a company and optional type.
func (s *AssetStore) CountByCompany(companyID int64, typ string) (int, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	q := `SELECT count(*) FROM assets WHERE company_id = $1`
	args := []any{companyID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	var n int
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(q, args...).Scan(&n)
	return n, err
}

func pageClause(args *[]any, limit, offset int) string {
	assert.That(args != nil, "args slice pointer must not be nil")
	q := ` ORDER BY last_seen DESC, id DESC`
	if limit > 0 {
		*args = append(*args, limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(*args))
	}
	if offset > 0 {
		*args = append(*args, offset)
		q += fmt.Sprintf(` OFFSET $%d`, len(*args))
	}
	return q
}

// QueryByTask returns asset rows linked to a task ID.
func (s *AssetStore) QueryByTask(taskID int64, typ string, limit, offset int) (assets []*Asset, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	q := assetSelectCols + ` WHERE $1 = ANY(task_ids)`
	args := []any{taskID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	q += pageClause(&args, limit, offset)
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(q, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	assets, err = scanAssets(rows)
	if err != nil {
		return nil, err
	}
	if hydrateErr := s.hydrateTaskAssetSources(taskID, assets); hydrateErr != nil {
		return nil, hydrateErr
	}
	return assets, nil
}

// CountByTask returns the asset count linked to a task ID and optional type.
func (s *AssetStore) CountByTask(taskID int64, typ string) (int, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	q := `SELECT count(*) FROM assets WHERE $1 = ANY(task_ids)`
	args := []any{taskID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	var n int
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(q, args...).Scan(&n)
	return n, err
}

// CountsByTypeForTask returns asset counts grouped by type for one task.
func (s *AssetStore) CountsByTypeForTask(taskID int64) (counts map[string]int, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT type, COUNT(*) FROM assets WHERE $1 = ANY(task_ids) GROUP BY type`, taskID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTypeCounts(rows)
}

// DeleteByTaskID deletes assets owned only by taskID and detaches shared ones.
func (s *AssetStore) DeleteByTaskID(taskID int64) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`DELETE FROM assets WHERE task_ids = ARRAY[$1]::bigint[]`, taskID)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	deleted, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := s.db.execBG(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)`, taskID); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// HostsByTask returns sorted host names and IPs attached to a task.
func (s *AssetStore) HostsByTask(taskID int64) (out []string, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'')
FROM assets WHERE $1 = ANY(task_ids)`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	hosts := make(map[string]struct{})
	for rows.Next() {
		var domain, ip, rawURL string
		if scanErr := rows.Scan(&domain, &ip, &rawURL); scanErr != nil {
			return nil, scanErr
		}
		collectAssetRowHosts(hosts, domain, ip, rawURL)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	out = make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func collectAssetRowHosts(dst map[string]struct{}, domain, ip, rawURL string) {
	assert.That(dst != nil, "destination host map must not be nil")
	addNormalizedHost(dst, domain)
	addNormalizedHost(dst, ip)
	if u, err := url.Parse(rawURL); err == nil {
		addNormalizedHost(dst, u.Hostname())
	}
}

// HostsForTaskDeletion returns hosts owned only by the deleted task.
func (s *AssetStore) HostsForTaskDeletion(taskID, explorationID int64) ([]string, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	return hostsForTaskDeletion(s.db.reqCtx, s.db, taskID, explorationID)
}

type rowsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

const hostsForTaskDeletionSQL = `
WITH current_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
other_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) OR EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), true
FROM assets a JOIN current_assets c ON c.id=a.id
UNION ALL
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), false
FROM assets a JOIN other_assets o ON o.id=a.id`

func hostsForTaskDeletion(ctx context.Context, q rowsQuerier, taskID, explorationID int64) (out []string, err error) {
	assert.That(q != nil, "rows querier must not be nil")
	rows, err := q.QueryContext(ctx, hostsForTaskDeletionSQL, taskID, explorationID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	candidates := make(map[string]struct{})
	protected := make(map[string]struct{})
	for rows.Next() {
		var domain, ip, rawURL string
		var candidate bool
		if scanErr := rows.Scan(&domain, &ip, &rawURL, &candidate); scanErr != nil {
			return nil, scanErr
		}
		dst := protected
		if candidate {
			dst = candidates
		}
		collectAssetRowHosts(dst, domain, ip, rawURL)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	out = make([]string, 0, len(candidates))
	for host := range candidates {
		if _, shared := protected[host]; !shared {
			out = append(out, host)
		}
	}
	sort.Strings(out)
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// GetByIDs returns assets for the given IDs ordered newest first.
func (s *AssetStore) GetByIDs(ids []int64) (assets []*Asset, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	query := assetSelectCols + " WHERE id IN (" + strings.Join(placeholders, ",") + ") ORDER BY last_seen DESC"
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(query, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanAssets(rows)
}

// DeleteByCompanyID deletes all assets for one company and returns rows deleted.
func (s *AssetStore) DeleteByCompanyID(companyID int64) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`DELETE FROM assets WHERE company_id = $1`, companyID)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// DeleteByHost deletes all assets for an exact host and returns deleted counts by type.
func (s *AssetStore) DeleteByHost(host string) (counts map[string]int64, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	h := DomainKey(host)
	if h == "" {
		return nil, fmt.Errorf("host is required")
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
DELETE FROM assets
WHERE domain = $1 OR root_domain = $1 OR ip = $1
RETURNING type`, h)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	counts = map[string]int64{}
	for rows.Next() {
		var t string
		if scanErr := rows.Scan(&t); scanErr != nil {
			return nil, scanErr
		}
		counts[t]++
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return counts, nil
}

// DeleteByIDs deletes assets by ID and returns rows deleted.
func (s *AssetStore) DeleteByIDs(ids []int64) (int64, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG("DELETE FROM assets WHERE id IN ("+strings.Join(placeholders, ",")+")", args...)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	return res.RowsAffected()
}

// CountsByType returns asset counts grouped by type.
func (s *AssetStore) CountsByType() (counts map[string]int, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT type, COUNT(*) FROM assets GROUP BY type`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTypeCounts(rows)
}

func scanTypeCounts(rows *sql.Rows) (map[string]int, error) {
	assert.That(rows != nil, "rows must not be nil")
	out := map[string]int{}
	for rows.Next() {
		var typ string
		var cnt int
		if err := rows.Scan(&typ, &cnt); err != nil {
			return nil, err
		}
		out[typ] = cnt
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

type assetJSONColumns struct {
	taskIDs      []byte
	boundDomains []byte
	openPorts    []byte
	recordValue  []byte
	techs        []byte
	auth         []byte
	params       []byte
	extra        []byte
}

func scanAssets(rows *sql.Rows) ([]*Asset, error) {
	assert.That(rows != nil, "rows must not be nil")
	var out []*Asset
	for rows.Next() {
		a, err := scanSingleAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanSingleAsset(rows *sql.Rows) (*Asset, error) {
	assert.That(rows != nil, "rows must not be nil")
	a := &Asset{}
	var cols assetJSONColumns
	var port, statusCode, contentLength, companyID sql.NullInt64
	if err := rows.Scan(
		&a.ID, &a.Type, &companyID, &cols.taskIDs,
		&a.Domain, &a.RootDomain, &a.IP, &a.CSegment, &port,
		&a.ICP, &cols.boundDomains, &cols.openPorts, &a.RecordType,
		&cols.recordValue, &a.BundleID, &a.AppName,
		&a.Category, &a.AppDescription, &a.AppICP,
		&a.URL, &a.ServiceType, &a.ServiceName,
		&a.FaviconMMH3, &statusCode, &contentLength,
		&a.PageTitle, &cols.techs, &cols.auth,
		&a.Method, &cols.params, &cols.extra, &a.LastSeen,
	); err != nil {
		return nil, err
	}
	applyAssetNullInts(a, companyID, port, statusCode, contentLength)
	decodeAssetJSONColumns(a, cols)
	assert.That(a.ID > 0, "scanned asset ID must be positive")
	return a, nil
}

func applyAssetNullInts(a *Asset, companyID, port, statusCode, contentLength sql.NullInt64) {
	assert.That(a != nil, "asset must not be nil")
	if companyID.Valid {
		cid := companyID.Int64
		a.CompanyID = &cid
	}
	if port.Valid {
		p := int(port.Int64)
		a.Port = &p
	}
	if statusCode.Valid {
		sc := int(statusCode.Int64)
		a.StatusCode = &sc
	}
	if contentLength.Valid {
		cl := contentLength.Int64
		a.ContentLength = &cl
	}
}

func decodeAssetJSONColumns(a *Asset, cols assetJSONColumns) {
	assert.That(a != nil, "asset must not be nil")
	unmarshalAssetJSONField("task_ids", cols.taskIDs, &a.TaskIDs)
	unmarshalAssetJSONField("bound_domains", cols.boundDomains, &a.BoundDomains)
	unmarshalAssetJSONField("open_ports", cols.openPorts, &a.OpenPorts)
	unmarshalAssetJSONField("record_value", cols.recordValue, &a.RecordValue)
	unmarshalAssetJSONField("technologies", cols.techs, &a.Technologies)
	unmarshalAssetJSONField("auth", cols.auth, &a.Auth)
	unmarshalAssetJSONField("params", cols.params, &a.Params)
	unmarshalAssetJSONField("extra", cols.extra, &a.Extra)
}

func unmarshalAssetJSONField(name string, raw []byte, dst any) {
	if len(raw) == 0 {
		return
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		log.Printf("[assets] decode %s JSON failed: %v", name, err)
	}
}
