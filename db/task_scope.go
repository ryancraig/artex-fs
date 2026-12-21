package db

import (
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// TaskScope is one row of a task test scope.
type TaskScope struct {
	ID          int64  `json:"id"`
	TaskID      int64  `json:"task_id"`
	Kind        string `json:"kind"`
	CompanyID   *int64 `json:"company_id,omitempty"`
	CompanyName string `json:"company_name,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Net         string `json:"net,omitempty"`
	Value       string `json:"value,omitempty"`
	Source      string `json:"source"`
	Reason      string `json:"reason,omitempty"`
}

func stripHostPort(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

func ipToHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if p.To4() != nil {
		return ip + "/32"
	}
	return ip + "/128"
}

func (s *AssetStore) upsertTaskScopeResult(ts TaskScope) (bool, error) {
	assert.That(s != nil, "asset store must not be nil")
	if ts.TaskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	domainVal := nullableString(ts.Domain)
	netVal := nullableString(ts.Net)
	valueVal := nullableString(ts.Value)
	var companyVal any
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	src := ts.Source
	if src == "" {
		src = "auto"
	}
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''))
ON CONFLICT DO NOTHING`
	var (
		result sql.Result
		err    error
	)
	if s.tx != nil {
		assert.That(s.db != nil, "asset store DB must not be nil")
		result, err = s.db.txExec(s.tx, query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	} else {
		assert.That(s.db != nil, "asset store DB must not be nil")
		result, err = s.db.execBG(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	}
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

func (s *AssetStore) upsertTaskScope(ts TaskScope) error {
	assert.That(s != nil, "asset store must not be nil")
	_, err := s.upsertTaskScopeResult(ts)
	return err
}

// AddAutoScope records conservative task scope for one explicit asset insert.
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	assert.That(s != nil, "asset store must not be nil")
	if taskID <= 0 {
		return nil
	}
	switch assetType {
	case "root_domain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "root_domain", Domain: d})
		}
	case "subdomain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: d})
		}
	case "service", "endpoint":
		return s.addServiceAutoScope(taskID, domain, rawURL, ip)
	case "ip":
		if c := ipToHostCIDR(ip); c != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
		}
	}
	return nil
}

func (s *AssetStore) addServiceAutoScope(taskID int64, domain, rawURL, ip string) error {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(taskID > 0, "task ID must be positive")
	host := domain
	if host == "" && rawURL != "" {
		host = parseURLHost(normalizeURL(rawURL))
	}
	host = DomainKey(host)
	if host != "" && net.ParseIP(host) == nil {
		return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: host})
	}
	if c := ipToHostCIDR(ip); c != "" {
		return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
	}
	return nil
}

// AddAgentScope parses one kind-value pair and records it as task scope.
func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	assert.That(s != nil, "asset store must not be nil")
	if source == "" {
		source = "agent"
	}
	ts := TaskScope{TaskID: taskID, Kind: kind, Source: source, Reason: reason}
	if taskID <= 0 {
		return ts, fmt.Errorf("task_id is required")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, fmt.Errorf("value must not be empty")
	}
	if err := s.populateAgentScope(&ts, taskID, kind, value, source); err != nil {
		return ts, err
	}
	if source == "agent" && ts.Kind != "company" {
		if err := s.CheckAgentScope(taskID, ts.Kind, ts.Domain, ts.Net, ts.Value); err != nil {
			return ts, err
		}
	}
	if err := s.upsertTaskScope(ts); err != nil {
		return ts, err
	}
	assert.That(ts.Kind != "", "persisted task scope must have a kind")
	return ts, nil
}

func (s *AssetStore) populateAgentScope(ts *TaskScope, taskID int64, kind, value, source string) error {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(ts != nil, "task scope must not be nil")
	switch kind {
	case "company":
		return s.populateCompanyScope(ts, taskID, value, source)
	case "root_domain":
		d := DomainKey(stripHostPort(value))
		root := rootDomainOrSelf(d)
		if root == "" {
			return fmt.Errorf("invalid root domain: %s", value)
		}
		ts.Domain = root
		return nil
	case "subdomain":
		d := DomainKey(stripHostPort(value))
		if d == "" {
			return fmt.Errorf("invalid subdomain: %s", value)
		}
		ts.Domain = d
		return nil
	case "ip", "cidr":
		return populateNetworkScope(ts, value)
	case "icp", "keyword":
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return err
		}
		ts.Value = parsed.Value
		return nil
	default:
		return fmt.Errorf("unsupported kind: %s (company/root_domain/subdomain/ip/cidr/icp/keyword)", kind)
	}
}

func (s *AssetStore) populateCompanyScope(ts *TaskScope, taskID int64, value, source string) error {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(ts != nil, "task scope must not be nil")
	if s.company == nil {
		return fmt.Errorf("company store not enabled")
	}
	var (
		comp *Company
		err  error
	)
	if id, parseErr := strconv.ParseInt(value, 10, 64); parseErr == nil {
		comp, err = s.company.GetCompany(id)
	} else {
		comp, err = s.company.GetCompanyByName(value)
	}
	if err != nil {
		return err
	}
	if source == "agent" {
		linked, linkErr := s.TaskCompanyIDs(taskID)
		if linkErr != nil {
			return linkErr
		}
		if comp == nil || !linked[comp.ID] {
			return fmt.Errorf("%w: an agent cannot add a company to the task scope; companies are linked by the operator on the task page. "+
				"Add the specific domains or addresses this task has found instead", ErrScopeNotDiscovered)
		}
	}
	if comp == nil {
		return fmt.Errorf("company not found: %s (confirm with list_companies first, or create the company)", value)
	}
	ts.CompanyID = &comp.ID
	return nil
}

func populateNetworkScope(ts *TaskScope, value string) error {
	assert.That(ts != nil, "task scope must not be nil")
	v := value
	if !strings.Contains(v, "/") {
		v = ipToHostCIDR(stripHostPort(v))
		ts.Kind = "ip"
	} else {
		ts.Kind = "cidr"
	}
	if v == "" {
		return fmt.Errorf("invalid ip/cidr: %s", value)
	}
	if _, _, err := net.ParseCIDR(v); err != nil {
		return fmt.Errorf("invalid ip/cidr: %s", value)
	}
	ts.Net = v
	assert.That(ts.Net != "", "populated network scope must not be empty")
	return nil
}

// DeleteTaskScope removes one scope row by ID for a task.
func (s *AssetStore) DeleteTaskScope(taskID, scopeID int64) (bool, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`DELETE FROM task_scope WHERE id=$1 AND task_id=$2`, scopeID, taskID)
	if err != nil {
		return false, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListTaskScope returns all scope rows for a task.
func (s *AssetStore) ListTaskScope(taskID int64) (out []TaskScope, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []TaskScope{}
	for rows.Next() {
		var t TaskScope
		var cid int64
		if scanErr := rows.Scan(&t.ID, &t.Kind, &cid, &t.CompanyName, &t.Domain, &t.Net, &t.Value, &t.Source, &t.Reason); scanErr != nil {
			return nil, scanErr
		}
		t.TaskID = taskID
		if cid > 0 {
			t.CompanyID = &cid
		}
		out = append(out, t)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// CoverageAsset is one in-scope asset in the untested sample list.
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType holds total and tested counts for one asset type.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage summarizes approximate asset test coverage for a task.
type Coverage struct {
	Enabled     bool             `json:"enabled"`
	ScopeRows   int              `json:"scope_rows"`
	Denominator int              `json:"denominator"`
	Tested      int              `json:"tested"`
	Pct         *float64         `json:"pct"`
	ByType      []CoverageByType `json:"by_type"`
}

// CoverageEnabled reports if a task has asset coverage enabled.
func (s *AssetStore) CoverageEnabled(taskID int64) bool {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if taskID <= 0 {
		return true
	}
	var enabled bool
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	if err := s.db.queryRowBG(`SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).Scan(&enabled); err != nil {
		return true
	}
	return enabled
}

const covTargetCTE = directTaskContextCTE + taskAssetVisibilityCTE + `,
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = $1 AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  WHERE a.id IN (SELECT id FROM visible_assets)
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)`

// TaskCoverage computes approximate per-type coverage for a task.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (cov *Coverage, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	cov = &Coverage{ByType: []CoverageByType{}}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	if scanErr := s.db.queryRowBG(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&cov.ScopeRows); scanErr != nil {
		cov.ScopeRows = 0
	}
	rows, err := s.db.queryBG(`WITH `+covTargetCTE+`
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var bt CoverageByType
		if scanErr := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); scanErr != nil {
			return nil, scanErr
		}
		cov.ByType = append(cov.ByType, bt)
		cov.Denominator += bt.Total
		cov.Tested += bt.Tested
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	if cov.Denominator > 0 {
		p := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &p
	}
	return cov, nil
}

// CoverageGraphNode is one node in the asset coverage graph.
type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"`
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     int64  `json:"asset_id,omitempty"`
	CompanyID   int64  `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	Zone        string `json:"zone,omitempty"`
	ZoneReason  string `json:"zone_reason,omitempty"`
}

// CoverageGraphEdge is a child-to-parent link in the coverage graph.
type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CoverageGraphData holds all nodes and edges for one task graph.
type CoverageGraphData struct {
	Nodes []CoverageGraphNode `json:"nodes"`
	Edges []CoverageGraphEdge `json:"edges"`
}

func assetKey(id int64) string   { return "a:" + strconv.FormatInt(id, 10) }
func companyKey(id int64) string { return "c:" + strconv.FormatInt(id, 10) }

func hostPortOf(n *CoverageGraphNode) (host string, port int) {
	assert.That(n != nil, "coverage graph node must not be nil")
	host, port = n.Domain, n.Port
	if host == "" && n.URL != "" {
		h, p := parseURLHostPort(normalizeURL(n.URL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = n.IP
	}
	return host, port
}

func hostOf(n *CoverageGraphNode) string {
	host, port := hostPortOf(n)
	if port < 0 {
		return ""
	}
	return host
}

func coverageZone(n *CoverageGraphNode) {
	if n == nil {
		return
	}
	host := strings.TrimSpace(n.IP)
	if host == "" {
		host = strings.TrimSpace(n.Domain)
	}
	if host == "" && n.URL != "" {
		host = parseURLHost(normalizeURL(n.URL))
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			n.Zone, n.ZoneReason = "internal", "private, loopback or link-local address"
			return
		}
	}
	switch n.Kind {
	case "company", "root_domain", "subdomain":
		n.Zone, n.ZoneReason = "internet", "public domain or external entry point"
	case "service", "app", "endpoint":
		if host != "" {
			n.Zone, n.ZoneReason = "boundary", "has a reachable domain, IP or URL exposure"
		} else {
			n.Zone, n.ZoneReason = "internal", "no public-host evidence found; treated as a business asset"
		}
	case "ip":
		n.Zone, n.ZoneReason = "internet", "IP entry point not identified as a private address"
	default:
		n.Zone, n.ZoneReason = "internal", "classified as a business asset by default"
	}
	assert.That(n.Zone != "", "coverage zone must be assigned")
}

type coverageGraphBuilder struct {
	graph         *CoverageGraphData
	byKey         map[string]int
	rootByDomain  map[string]string
	subByDomain   map[string]string
	ipByAddr      map[string]string
	svcByHostPort map[string]string
	svcByHost     map[string]string
	companyIDs    map[int64]bool
}

func newCoverageGraphBuilder() *coverageGraphBuilder {
	b := &coverageGraphBuilder{
		graph:         &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}},
		byKey:         map[string]int{},
		rootByDomain:  map[string]string{},
		subByDomain:   map[string]string{},
		ipByAddr:      map[string]string{},
		svcByHostPort: map[string]string{},
		svcByHost:     map[string]string{},
		companyIDs:    map[int64]bool{},
	}
	assert.That(b.graph != nil, "coverage graph must not be nil")
	return b
}

func (b *coverageGraphBuilder) add(n CoverageGraphNode) *CoverageGraphNode {
	assert.That(b != nil, "coverage graph builder must not be nil")
	assert.That(n.Key != "", "coverage graph node key must not be empty")
	if n.Zone == "" {
		coverageZone(&n)
	}
	if idx, ok := b.byKey[n.Key]; ok {
		return &b.graph.Nodes[idx]
	}
	b.graph.Nodes = append(b.graph.Nodes, n)
	idx := len(b.graph.Nodes) - 1
	b.byKey[n.Key] = idx
	return &b.graph.Nodes[idx]
}

func (b *coverageGraphBuilder) indexAssetNode(n CoverageGraphNode) {
	assert.That(b != nil, "coverage graph builder must not be nil")
	p := b.add(n)
	switch n.Kind {
	case "root_domain":
		if n.Domain != "" {
			b.rootByDomain[n.Domain] = p.Key
		}
	case "subdomain":
		if n.Domain != "" {
			b.subByDomain[n.Domain] = p.Key
		}
	case "ip":
		if n.IP != "" {
			b.ipByAddr[n.IP] = p.Key
		}
	case "service":
		host, port := hostPortOf(p)
		if host != "" {
			b.svcByHost[host] = p.Key
			b.svcByHostPort[host+"|"+strconv.Itoa(port)] = p.Key
		}
	}
	if n.CompanyID > 0 {
		b.companyIDs[n.CompanyID] = true
	}
}

func (b *coverageGraphBuilder) link(childKey, parentKey string) {
	assert.That(b != nil, "coverage graph builder must not be nil")
	if parentKey == "" || parentKey == childKey {
		return
	}
	if _, ok := b.byKey[parentKey]; !ok {
		return
	}
	b.graph.Edges = append(b.graph.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
}

func (b *coverageGraphBuilder) firstExisting(keys ...string) string {
	assert.That(b != nil, "coverage graph builder must not be nil")
	for _, k := range keys {
		if k == "" {
			continue
		}
		if _, ok := b.byKey[k]; ok {
			return k
		}
	}
	return ""
}

func (b *coverageGraphBuilder) buildEdges() {
	assert.That(b != nil, "coverage graph builder must not be nil")
	for i := range b.graph.Nodes {
		n := &b.graph.Nodes[i]
		switch n.Kind {
		case "subdomain":
			b.link(n.Key, b.rootByDomain[n.RootDomain])
		case "root_domain", "app", "ip":
			if n.CompanyID > 0 {
				b.link(n.Key, companyKey(n.CompanyID))
			}
		case "service":
			host := hostOf(n)
			b.link(n.Key, b.firstExisting(
				b.subByDomain[n.Domain], b.subByDomain[host],
				b.ipByAddr[n.IP], b.ipByAddr[host],
				b.rootByDomain[n.RootDomain],
			))
		case "endpoint":
			host, port := hostPortOf(n)
			parent := b.firstExisting(
				b.svcByHostPort[host+"|"+strconv.Itoa(port)], b.svcByHost[host],
				b.subByDomain[host], b.subByDomain[n.Domain], b.ipByAddr[host], b.ipByAddr[n.IP],
				b.rootByDomain[n.RootDomain])
			b.link(n.Key, parent)
		}
	}
}

// BuildCoverageGraph builds the full coverage graph for a task and its source tasks.
func (s *AssetStore) BuildCoverageGraph(taskID, _ int64) (*CoverageGraphData, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	builder := newCoverageGraphBuilder()
	if taskID <= 0 {
		return builder.graph, nil
	}
	if err := s.loadCoverageGraphAssets(taskID, builder); err != nil {
		return nil, err
	}
	s.addCoverageConnectorRoots(taskID, builder)
	s.addCoverageCompanyNodes(builder)
	builder.buildEdges()
	return builder.graph, nil
}

func (s *AssetStore) loadCoverageGraphAssets(taskID int64, builder *coverageGraphBuilder) (err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(builder != nil, "coverage graph builder must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`WITH `+contextCoverageCTE+`
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id`, taskID)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var n CoverageGraphNode
		var companyID int64
		if scanErr := rows.Scan(&n.AssetID, &n.Kind, &companyID,
			&n.Domain, &n.RootDomain, &n.IP, &n.URL, &n.Port, &n.ServiceType,
			&n.AppName, &n.PageTitle, &n.StatusCode, &n.Tested); scanErr != nil {
			return scanErr
		}
		n.Key = assetKey(n.AssetID)
		n.CompanyID = companyID
		n.InScope = true
		n.Label = coverageNodeLabel(&n)
		builder.indexAssetNode(n)
	}
	return rows.Err()
}

func (s *AssetStore) addCoverageConnectorRoots(taskID int64, builder *coverageGraphBuilder) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(builder != nil, "coverage graph builder must not be nil")
	missingRoots := map[string]bool{}
	for _, n := range builder.graph.Nodes {
		if n.Kind == "subdomain" && n.RootDomain != "" {
			if _, ok := builder.rootByDomain[n.RootDomain]; !ok {
				missingRoots[n.RootDomain] = true
			}
		}
	}
	for root := range missingRoots {
		var id, companyID int64
		err := s.db.queryRowBG(`WITH `+scopeTargetCTE+` SELECT id, COALESCE(company_id,0) FROM assets
WHERE type='root_domain' AND domain=$2 AND id IN (SELECT id FROM target) LIMIT 1`, taskID, root).Scan(&id, &companyID)
		var node CoverageGraphNode
		if err == nil && id > 0 {
			node = CoverageGraphNode{
				Key: assetKey(id), Kind: "root_domain", AssetID: id,
				CompanyID: companyID, Domain: root, Label: root,
			}
			if companyID > 0 {
				builder.companyIDs[companyID] = true
			}
		} else {
			node = CoverageGraphNode{Key: "r:" + root, Kind: "root_domain", Domain: root, Label: root}
		}
		builder.add(node)
		builder.rootByDomain[root] = node.Key
	}
}

func (s *AssetStore) addCoverageCompanyNodes(builder *coverageGraphBuilder) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(builder != nil, "coverage graph builder must not be nil")
	for id := range builder.companyIDs {
		key := companyKey(id)
		if _, ok := builder.byKey[key]; ok {
			continue
		}
		var name string
		if err := s.db.queryRowBG(`SELECT name FROM companies WHERE id=$1`, id).Scan(&name); err != nil {
			continue
		}
		builder.add(CoverageGraphNode{Key: key, Kind: "company", CompanyID: id, Label: name, AssetID: 0})
	}
}

func coverageNodeLabel(n *CoverageGraphNode) string {
	assert.That(n != nil, "coverage graph node must not be nil")
	switch n.Kind {
	case "endpoint", "service":
		if n.URL != "" {
			return n.URL
		}
	case "app":
		if n.AppName != "" {
			return n.AppName
		}
	}
	for _, v := range []string{n.URL, n.Domain, n.IP, n.AppName, n.RootDomain} {
		if v != "" {
			return v
		}
	}
	return n.Key
}

// ListUntestedAssets returns one page of in-scope, untested assets and the total count.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, typ string, limit, offset int) (out []CoverageAsset, total int, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if limit <= 0 {
		limit = 10
	}
	assert.That(limit > 0, "query limit must be positive")
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID, expID}
	if typ != "" {
		typeFilter = " AND t.type = $3"
		args = append(args, typ)
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	if scanErr := s.db.queryRowBG(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total); scanErr != nil {
		total = 0
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	limPos := strconv.Itoa(len(args) + 1)
	offPos := strconv.Itoa(len(args) + 2)
	rows, err := s.db.queryBG(`WITH `+covTargetCTE+`
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY t.id LIMIT $`+limPos+` OFFSET $`+offPos, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []CoverageAsset{}
	for rows.Next() {
		var a CoverageAsset
		if scanErr := rows.Scan(&a.ID, &a.Type, &a.Label); scanErr != nil {
			return nil, total, scanErr
		}
		out = append(out, a)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, total, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, total, nil
}
