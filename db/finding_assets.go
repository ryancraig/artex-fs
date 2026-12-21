package db

import (
	"context"
	"database/sql"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// FindingUnassignedAsset is the sentinel key for findings with no linked asset.
const FindingUnassignedAsset = "__none__"

const findingAssetTreeMaxNodes = 3000

// FindingAssetNode is one node in the global finding asset tree.
type FindingAssetNode struct {
	Key         string    `json:"key"`
	Parent      string    `json:"parent,omitempty"`
	Kind        string    `json:"kind"`
	Label       string    `json:"label"`
	AssetID     int64     `json:"asset_id,omitempty"`
	CompanyID   int64     `json:"company_id,omitempty"`
	Self        int       `json:"self"`
	Total       int       `json:"total"`
	Critical    int       `json:"critical"`
	High        int       `json:"high"`
	Medium      int       `json:"medium"`
	Low         int       `json:"low"`
	LastFoundAt time.Time `json:"last_found_at"`
}

// FindingAssetTree holds a sorted snapshot of findings grouped by asset ancestry.
type FindingAssetTree struct {
	Nodes        []FindingAssetNode `json:"nodes"`
	FindingTotal int                `json:"finding_total"`
	Truncated    bool               `json:"truncated"`
	DroppedKinds []string           `json:"dropped_kinds,omitempty"`
}

type assetRow struct {
	id          int64
	kind        string
	companyID   int64
	domain      string
	rootDomain  string
	ip          string
	url         string
	port        int
	serviceType string
	appName     string
}

func (a *assetRow) coverageNode() CoverageGraphNode {
	assert.That(a != nil, "asset row must not be nil")
	return CoverageGraphNode{
		Kind: a.kind, Domain: a.domain, RootDomain: a.rootDomain, IP: a.ip,
		URL: a.url, Port: a.port, ServiceType: a.serviceType, AppName: a.appName,
	}
}

func (a *assetRow) label() string {
	assert.That(a != nil, "asset row must not be nil")
	if a.kind == "service" && a.url == "" {
		if host, port := a.hostPort(); host != "" && port > 0 {
			return host + ":" + strconv.Itoa(port)
		}
	}
	n := a.coverageNode()
	n.Key = assetKey(a.id)
	return coverageNodeLabel(&n)
}

func (a *assetRow) hostPort() (host string, port int) {
	assert.That(a != nil, "asset row must not be nil")
	n := a.coverageNode()
	return hostPortOf(&n)
}

func (a *assetRow) host() string {
	host, port := a.hostPort()
	if port < 0 {
		return ""
	}
	return host
}

const findingAssetSelectCols = `a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,'')`

func scanAssetRows(rows *sql.Rows) (out []*assetRow, err error) {
	assert.That(rows != nil, "rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		a := &assetRow{}
		if scanErr := rows.Scan(&a.id, &a.kind, &a.companyID, &a.domain, &a.rootDomain,
			&a.ip, &a.url, &a.port, &a.serviceType, &a.appName); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, a)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

type findingAssetHit struct {
	severity string
	ts       time.Time
	assetIDs []int64
}

// BuildFindingAssetTree builds the global asset tree for the active filter.
func (d *DB) BuildFindingAssetTree(f FindingFilter) (*FindingAssetTree, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.buildFindingAssetTreeCtx(d.reqCtx, f, findingAssetTreeMaxNodes)
}

func (d *DB) buildFindingAssetTreeCtx(ctx context.Context, f FindingFilter, maxNodes int) (*FindingAssetTree, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	hits, assetIDs, err := d.loadFindingAssetHits(ctx, f)
	if err != nil {
		return nil, err
	}
	tree := &FindingAssetTree{Nodes: []FindingAssetNode{}, FindingTotal: len(hits)}
	byID, err := d.loadFindingAssetRows(ctx, assetIDs)
	if err != nil {
		return nil, err
	}
	nodes, parentOf := assembleFindingAssetNodes(byID)
	if err := d.attachCompanyNodes(ctx, nodes, parentOf); err != nil {
		return nil, err
	}
	unassigned := accumulateFindingAssetCounts(hits, nodes, parentOf)
	for _, node := range nodes {
		if node.Total > 0 {
			tree.Nodes = append(tree.Nodes, *node)
		}
	}
	if unassigned.Total > 0 {
		tree.Nodes = append(tree.Nodes, *unassigned)
	}
	sortFindingAssetNodes(tree.Nodes)
	truncateFindingAssetTree(tree, maxNodes)
	return tree, nil
}

func findingAssetHitsQuery(where string) string {
	var b strings.Builder
	b.WriteString(`SELECT COALESCE(f.severity,''), f.created_at, COALESCE(f.asset_ids::text,'[]') FROM findings f LEFT JOIN tasks t ON f.task_id = t.id`)
	b.WriteString(where)
	return b.String()
}

func (d *DB) loadFindingAssetHits(ctx context.Context, f FindingFilter) (hits []findingAssetHit, assetIDs map[int64]bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	f.AssetScope = ""
	f.assetIDs, f.assetNone, f.assetMiss = nil, false, false
	where, args := f.where()
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, findingAssetHitsQuery(where), args...)
	if err != nil {
		return nil, nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	hits = []findingAssetHit{}
	assetIDs = map[int64]bool{}
	for rows.Next() {
		var h findingAssetHit
		var aidsJSON string
		if scanErr := rows.Scan(&h.severity, &h.ts, &aidsJSON); scanErr != nil {
			return nil, nil, scanErr
		}
		unmarshalAssetJSONField("finding_hit.asset_ids", []byte(aidsJSON), &h.assetIDs)
		for _, id := range h.assetIDs {
			if id > 0 {
				assetIDs[id] = true
			}
		}
		hits = append(hits, h)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, nil, rowErr
	}
	return hits, assetIDs, nil
}

func accumulateFindingAssetCounts(hits []findingAssetHit, nodes map[string]*FindingAssetNode, parentOf map[string]string) *FindingAssetNode {
	assert.That(nodes != nil, "nodes must not be nil")
	assert.That(parentOf != nil, "parentOf must not be nil")
	unassigned := &FindingAssetNode{Key: FindingUnassignedAsset, Kind: "none", Label: "Unlinked assets"}
	touched := map[string]bool{}
	maxDepth := len(nodes) + 1
	for _, h := range hits {
		clear(touched)
		var direct []*FindingAssetNode
		for _, id := range h.assetIDs {
			node := nodes[assetKey(id)]
			if node == nil {
				continue
			}
			direct = append(direct, node)
			key := node.Key
			for step := 0; key != "" && step < maxDepth; step++ {
				touched[key] = true
				key = parentOf[key]
			}
		}
		if len(direct) == 0 {
			countFinding(unassigned, h)
			unassigned.Self++
			continue
		}
		for _, node := range direct {
			node.Self++
		}
		for key := range touched {
			countFinding(nodes[key], h)
		}
	}
	return unassigned
}

func countFinding(n *FindingAssetNode, h findingAssetHit) {
	if n == nil {
		return
	}
	n.Total++
	switch h.severity {
	case "critical":
		n.Critical++
	case "high":
		n.High++
	case "medium":
		n.Medium++
	case "low":
		n.Low++
	}
	if h.ts.After(n.LastFoundAt) {
		n.LastFoundAt = h.ts
	}
}

func (d *DB) loadFindingAssetRows(ctx context.Context, ids map[int64]bool) (map[int64]*assetRow, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	byID := map[int64]*assetRow{}
	if len(ids) == 0 {
		return byID, nil
	}
	idList := make([]int64, 0, len(ids))
	for id := range ids {
		idList = append(idList, id)
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, `SELECT `+findingAssetSelectCols+` FROM assets a WHERE a.id = ANY($1::bigint[])`, idList)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	found, err := scanAssetRows(rows)
	if err != nil {
		return nil, err
	}
	for _, a := range found {
		byID[a.id] = a
	}
	for range 4 {
		want := missingParents(byID)
		if want.empty() {
			break
		}
		added, loadErr := d.loadAssetsByHost(ctx, want, byID)
		if loadErr != nil {
			return nil, loadErr
		}
		if added == 0 {
			break
		}
	}
	return byID, nil
}

type missingHosts struct {
	services []string
	domains  []string
	ips      []string
	roots    []string
}

func (m missingHosts) empty() bool {
	return len(m.services) == 0 && len(m.domains) == 0 && len(m.ips) == 0 && len(m.roots) == 0
}

type presentAssetHosts struct {
	service map[string]bool
	domain  map[string]bool
	ip      map[string]bool
	root    map[string]bool
}

func collectPresentHosts(byID map[int64]*assetRow) presentAssetHosts {
	have := presentAssetHosts{
		service: map[string]bool{},
		domain:  map[string]bool{},
		ip:      map[string]bool{},
		root:    map[string]bool{},
	}
	for _, a := range byID {
		switch a.kind {
		case "service":
			if host := a.host(); host != "" {
				have.service[host] = true
			}
		case "subdomain":
			have.domain[a.domain] = true
		case "ip":
			have.ip[a.ip] = true
		case "root_domain":
			have.root[a.domain] = true
		}
	}
	return have
}

func collectMissingServiceParents(a *assetRow, have presentAssetHosts, wantService, wantDomain, wantIP map[string]bool) {
	host := a.host()
	if a.kind == "endpoint" && host != "" && !have.service[host] {
		wantService[host] = true
	}
	if host != "" && !have.domain[host] && !have.ip[host] && !have.root[host] {
		if isIPLiteral(host) {
			wantIP[host] = true
		} else {
			wantDomain[host] = true
		}
	}
	if a.ip != "" && !have.ip[a.ip] {
		wantIP[a.ip] = true
	}
}

func missingParents(byID map[int64]*assetRow) missingHosts {
	have := collectPresentHosts(byID)
	wantService := map[string]bool{}
	wantDomain := map[string]bool{}
	wantIP := map[string]bool{}
	wantRoot := map[string]bool{}
	for _, a := range byID {
		switch a.kind {
		case "service", "endpoint":
			collectMissingServiceParents(a, have, wantService, wantDomain, wantIP)
		case "subdomain":
			if a.rootDomain != "" && !have.root[a.rootDomain] {
				wantRoot[a.rootDomain] = true
			}
		}
	}
	return missingHosts{
		services: keysOf(wantService),
		domains:  keysOf(wantDomain),
		ips:      keysOf(wantIP),
		roots:    keysOf(wantRoot),
	}
}

func keysOf(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	assert.That(len(m) > 0, "m must not be empty")
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out
}

func isIPLiteral(host string) bool {
	if strings.Contains(host, ":") {
		return true
	}
	if host == "" {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if part == "" {
			return false
		}
		if _, err := strconv.Atoi(part); err != nil {
			return false
		}
	}
	return strings.Count(host, ".") == 3
}

func (d *DB) loadAssetsByHost(ctx context.Context, want missingHosts, byID map[int64]*assetRow) (int, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(byID != nil, "byID must not be nil")
	queries := []struct {
		query string
		arg   []string
	}{
		{`SELECT ` + findingAssetSelectCols + ` FROM assets a WHERE a.type='service' AND (a.domain = ANY($1::text[]) OR a.ip = ANY($1::text[]))`, want.services},
		{`SELECT ` + findingAssetSelectCols + ` FROM assets a WHERE a.type='subdomain' AND a.domain = ANY($1::text[])`, want.domains},
		{`SELECT ` + findingAssetSelectCols + ` FROM assets a WHERE a.type='ip' AND a.ip = ANY($1::text[])`, want.ips},
		{`SELECT ` + findingAssetSelectCols + ` FROM assets a WHERE a.type='root_domain' AND a.domain = ANY($1::text[])`, want.roots},
	}
	added := 0
	for _, item := range queries {
		n, err := d.loadAssetsByHostQuery(ctx, item.query, item.arg, byID)
		if err != nil {
			return 0, err
		}
		added += n
	}
	return added, nil
}

func (d *DB) loadAssetsByHostQuery(ctx context.Context, query string, arg []string, byID map[int64]*assetRow) (int, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(byID != nil, "byID must not be nil")
	if len(arg) == 0 {
		return 0, nil
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, query, arg)
	if err != nil {
		return 0, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	found, err := scanAssetRows(rows)
	if err != nil {
		return 0, err
	}
	added := 0
	for _, a := range found {
		if _, ok := byID[a.id]; ok {
			continue
		}
		byID[a.id] = a
		added++
	}
	return added, nil
}

type assetTreeIndex struct {
	nodes         map[string]*FindingAssetNode
	parentOf      map[string]string
	rootByDomain  map[string]string
	subByDomain   map[string]string
	ipByAddr      map[string]string
	svcByHost     map[string]string
	svcByHostPort map[string]string
}

func newAssetTreeIndex() *assetTreeIndex {
	return &assetTreeIndex{
		nodes:         map[string]*FindingAssetNode{},
		parentOf:      map[string]string{},
		rootByDomain:  map[string]string{},
		subByDomain:   map[string]string{},
		ipByAddr:      map[string]string{},
		svcByHost:     map[string]string{},
		svcByHostPort: map[string]string{},
	}
}

func (idx *assetTreeIndex) firstExisting(keys ...string) string {
	assert.That(idx != nil, "asset tree index must not be nil")
	for _, k := range keys {
		if k == "" {
			continue
		}
		if _, ok := idx.nodes[k]; ok {
			return k
		}
	}
	return ""
}

func assembleFindingAssetNodes(byID map[int64]*assetRow) (nodes map[string]*FindingAssetNode, parentOf map[string]string) {
	idx := newAssetTreeIndex()
	for _, a := range byID {
		idx.addAssetRow(a)
	}
	for _, a := range byID {
		if a.kind != "subdomain" || a.rootDomain == "" {
			continue
		}
		if _, ok := idx.rootByDomain[a.rootDomain]; ok {
			continue
		}
		key := "r:" + a.rootDomain
		idx.nodes[key] = &FindingAssetNode{Key: key, Kind: "root_domain", Label: a.rootDomain}
		idx.rootByDomain[a.rootDomain] = key
	}
	for _, a := range byID {
		idx.linkParent(a)
	}
	return idx.nodes, idx.parentOf
}

func (idx *assetTreeIndex) addAssetRow(a *assetRow) {
	assert.That(idx != nil, "idx must not be nil")
	assert.That(a != nil, "a must not be nil")
	key := assetKey(a.id)
	idx.nodes[key] = &FindingAssetNode{
		Key: key, Kind: a.kind, Label: a.label(),
		AssetID: a.id, CompanyID: a.companyID,
	}
	switch a.kind {
	case "root_domain":
		if a.domain != "" {
			idx.rootByDomain[a.domain] = key
		}
	case "subdomain":
		if a.domain != "" {
			idx.subByDomain[a.domain] = key
		}
	case "ip":
		if a.ip != "" {
			idx.ipByAddr[a.ip] = key
		}
	case "service":
		if host, port := a.hostPort(); host != "" {
			idx.svcByHost[host] = key
			idx.svcByHostPort[host+"|"+strconv.Itoa(port)] = key
		}
	}
}

func (idx *assetTreeIndex) linkParent(a *assetRow) {
	assert.That(idx != nil, "idx must not be nil")
	assert.That(a != nil, "a must not be nil")
	key := assetKey(a.id)
	var parent string
	switch a.kind {
	case "subdomain":
		parent = idx.firstExisting(idx.rootByDomain[a.rootDomain])
	case "service":
		host := a.host()
		parent = idx.firstExisting(idx.subByDomain[a.domain], idx.subByDomain[host],
			idx.ipByAddr[a.ip], idx.ipByAddr[host], idx.rootByDomain[a.rootDomain], idx.rootByDomain[host])
	case "endpoint":
		host, port := a.hostPort()
		parent = idx.firstExisting(idx.svcByHostPort[host+"|"+strconv.Itoa(port)], idx.svcByHost[host],
			idx.subByDomain[host], idx.subByDomain[a.domain], idx.ipByAddr[host], idx.ipByAddr[a.ip],
			idx.rootByDomain[a.rootDomain], idx.rootByDomain[host])
	}
	if parent != "" && parent != key {
		idx.parentOf[key] = parent
		idx.nodes[key].Parent = parent
	}
}

func (d *DB) attachCompanyNodes(ctx context.Context, nodes map[string]*FindingAssetNode, parentOf map[string]string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(nodes != nil, "nodes must not be nil")
	assert.That(parentOf != nil, "parentOf must not be nil")
	ids := collectRootCompanyIDs(nodes)
	if len(ids) == 0 {
		return nil
	}
	names, err := d.loadCompanyNamesByIDs(ctx, ids)
	if err != nil {
		return err
	}
	for id, name := range names {
		key := companyKey(id)
		if _, ok := nodes[key]; ok {
			continue
		}
		if name == "" {
			name = "Company #" + strconv.FormatInt(id, 10)
		}
		nodes[key] = &FindingAssetNode{Key: key, Kind: "company", Label: name, CompanyID: id}
	}
	for _, n := range nodes {
		if n.Parent != "" || n.CompanyID <= 0 || n.Kind == "company" {
			continue
		}
		if n.Kind != "root_domain" && n.Kind != "ip" && n.Kind != "app" {
			continue
		}
		key := companyKey(n.CompanyID)
		if _, ok := nodes[key]; !ok {
			continue
		}
		n.Parent = key
		parentOf[n.Key] = key
	}
	return nil
}

func collectRootCompanyIDs(nodes map[string]*FindingAssetNode) []int64 {
	want := map[int64]bool{}
	for _, n := range nodes {
		if n.Parent != "" || n.CompanyID <= 0 {
			continue
		}
		if n.Kind == "root_domain" || n.Kind == "ip" || n.Kind == "app" {
			want[n.CompanyID] = true
		}
	}
	ids := make([]int64, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	return ids
}

func (d *DB) loadCompanyNamesByIDs(ctx context.Context, ids []int64) (names map[int64]string, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, `SELECT id, COALESCE(name,'') FROM companies WHERE id = ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	names = map[int64]string{}
	for rows.Next() {
		var id int64
		var name string
		if scanErr := rows.Scan(&id, &name); scanErr != nil {
			return nil, scanErr
		}
		names[id] = name
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return names, nil
}

func sortFindingAssetNodes(nodes []FindingAssetNode) {
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if (a.Kind == "none") != (b.Kind == "none") {
			return b.Kind == "none"
		}
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Label < b.Label
	})
}

func truncateFindingAssetTree(tree *FindingAssetTree, maxNodes int) {
	assert.That(tree != nil, "finding asset tree must not be nil")
	if maxNodes <= 0 || len(tree.Nodes) <= maxNodes {
		return
	}
	for _, kind := range []string{"endpoint", "service"} {
		kept := tree.Nodes[:0]
		for _, n := range tree.Nodes {
			if n.Kind == kind {
				continue
			}
			kept = append(kept, n)
		}
		tree.Nodes = kept
		tree.Truncated = true
		tree.DroppedKinds = append(tree.DroppedKinds, kind)
		if len(tree.Nodes) <= maxNodes {
			return
		}
	}
}

func (d *DB) applyAssetScope(f FindingFilter) (FindingFilter, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.applyAssetScopeCtx(d.reqCtx, f)
}

func (d *DB) applyAssetScopeCtx(ctx context.Context, f FindingFilter) (FindingFilter, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	scope := strings.TrimSpace(f.AssetScope)
	f.assetIDs, f.assetNone, f.assetMiss = nil, false, false
	if scope == "" {
		return f, nil
	}
	if scope == FindingUnassignedAsset {
		f.assetNone = true
		return f, nil
	}
	tree, err := d.buildFindingAssetTreeCtx(ctx, f, 0)
	if err != nil {
		return f, err
	}
	children := map[string][]FindingAssetNode{}
	byKey := map[string]FindingAssetNode{}
	for _, n := range tree.Nodes {
		byKey[n.Key] = n
		children[n.Parent] = append(children[n.Parent], n)
	}
	if _, ok := byKey[scope]; !ok {
		f.assetMiss = true
		return f, nil
	}
	seen := map[string]bool{scope: true}
	queue := []string{scope}
	for i := 0; i < len(queue); i++ {
		key := queue[i]
		if id := byKey[key].AssetID; id > 0 {
			f.assetIDs = append(f.assetIDs, id)
		}
		for _, child := range children[key] {
			if seen[child.Key] {
				continue
			}
			seen[child.Key] = true
			queue = append(queue, child.Key)
		}
	}
	if len(f.assetIDs) == 0 {
		f.assetMiss = true
	}
	return f, nil
}

func assetIDContainments(ids []int64) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, "["+strconv.FormatInt(id, 10)+"]")
	}
	assert.That(len(out) == len(ids), "containment strings must match asset ID count")
	assert.That(out != nil, "result collection must not be nil")
	return out
}
