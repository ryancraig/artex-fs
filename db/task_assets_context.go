package db

import (
	"database/sql"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const directTaskContextCTE = `
context_tasks AS (
  SELECT t.id AS task_id, t.exploration_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
)`

const taskAssetVisibilityCTE = `,
visible_assets AS (
  SELECT a.id FROM assets a
  WHERE EXISTS (
    SELECT 1 FROM tasks current
    WHERE current.id=$1 AND current.deleted_at IS NULL AND current.share_global_assets
  )
  OR EXISTS (SELECT 1 FROM context_tasks ctx WHERE ctx.task_id=ANY(a.task_ids))
  OR EXISTS (
    SELECT 1 FROM exploration_anchors anchor
    JOIN exploration_nodes node ON node.id=anchor.node_id
    JOIN context_tasks ctx ON ctx.exploration_id=node.exploration_id
    WHERE anchor.asset_id=a.id
  )
)`

const contextCoverageCTE = directTaskContextCTE + taskAssetVisibilityCTE + `,
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE a.id IN (SELECT id FROM visible_assets)
    UNION
    SELECT a.id,a.type,COALESCE(a.url,a.domain,a.ip,a.app_name,a.root_domain,'') AS label
    FROM assets a WHERE EXISTS (SELECT 1 FROM context_tasks ctx WHERE ctx.task_id=ANY(a.task_ids))
	UNION
	SELECT a.id, a.type,
	       COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
	FROM assets a
	JOIN exploration_anchors ea ON ea.asset_id=a.id
	JOIN exploration_nodes en ON en.id=ea.node_id
	JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
)`

const scopeTargetCTE = directTaskContextCTE + taskAssetVisibilityCTE + `,
target AS (SELECT id FROM visible_assets)
`

// ListTaskScopeWithSources returns scope entries for taskID and its direct sources.
func (s *AssetStore) ListTaskScopeWithSources(taskID int64) (out []TaskScope, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`WITH `+directTaskContextCTE+`
SELECT ts.id, ts.task_id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
JOIN context_tasks ctx ON ctx.task_id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
ORDER BY CASE WHEN ts.task_id=$1 THEN 0 ELSE 1 END, ts.id`, taskID)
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
		var scope TaskScope
		var companyID int64
		if scanErr := rows.Scan(&scope.ID, &scope.TaskID, &scope.Kind, &companyID, &scope.CompanyName, &scope.Domain, &scope.Net, &scope.Value, &scope.Source, &scope.Reason); scanErr != nil {
			return nil, scanErr
		}
		if companyID > 0 {
			scope.CompanyID = &companyID
		}
		out = append(out, scope)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// TaskCoverageWithSources computes combined asset coverage for taskID and direct sources.
func (s *AssetStore) TaskCoverageWithSources(taskID int64) (cov *Coverage, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	cov = &Coverage{ByType: []CoverageByType{}}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	if scanErr := s.db.queryRowBG(`WITH `+directTaskContextCTE+`
SELECT count(*) FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id`, taskID).Scan(&cov.ScopeRows); scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return nil, scanErr
	}
	rows, err := s.db.queryBG(`WITH `+contextCoverageCTE+`
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var byType CoverageByType
		if scanErr := rows.Scan(&byType.Type, &byType.Total, &byType.Tested); scanErr != nil {
			return nil, scanErr
		}
		cov.ByType = append(cov.ByType, byType)
		cov.Denominator += byType.Total
		cov.Tested += byType.Tested
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	if cov.Denominator > 0 {
		pct := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &pct
	}
	return cov, nil
}

// ListUntestedAssetsWithSources returns paginated untested assets across taskID and sources.
func (s *AssetStore) ListUntestedAssetsWithSources(taskID int64, typ string, limit, offset int) (out []CoverageAsset, total int, err error) {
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
	args := []any{taskID}
	if typ != "" {
		typeFilter = " AND target.type = $2"
		args = append(args, typ)
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	if scanErr := s.db.queryRowBG(`WITH `+contextCoverageCTE+`
SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total); scanErr != nil {
		return nil, 0, scanErr
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	limitPosition := strconv.Itoa(len(args) + 1)
	offsetPosition := strconv.Itoa(len(args) + 2)
	rows, err := s.db.queryBG(`WITH `+contextCoverageCTE+`
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY target.id LIMIT $`+limitPosition+` OFFSET $`+offsetPosition, pageArgs...)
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
		var asset CoverageAsset
		if scanErr := rows.Scan(&asset.ID, &asset.Type, &asset.Label); scanErr != nil {
			return nil, total, scanErr
		}
		out = append(out, asset)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, total, rows.Err()
}

// HostsByTaskWithSources resolves HTTP host candidates for taskID and its direct sources.
func (s *AssetStore) HostsByTaskWithSources(taskID int64) ([]string, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	hosts, err := s.assetHostsWithSources(taskID)
	if err != nil {
		return nil, err
	}
	scopes, err := s.ListTaskScopeWithSources(taskID)
	if err != nil {
		return nil, err
	}
	addScopedHosts(hosts, scopes)
	out := make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	assert.That(len(out) == len(hosts), "sorted host list count mismatch")
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func addNormalizedHost(hosts map[string]struct{}, host string) {
	assert.That(hosts != nil, "hosts map must not be nil")
	host = strings.TrimSpace(strings.ToLower(host))
	if host != "" {
		hosts[host] = struct{}{}
	}
}

func (s *AssetStore) assetHostsWithSources(taskID int64) (hosts map[string]struct{}, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`WITH `+directTaskContextCTE+taskAssetVisibilityCTE+`,
context_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE EXISTS (SELECT 1 FROM context_tasks ctx WHERE ctx.task_id=ANY(a.task_ids))
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  UNION
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id=ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain=ts.domain)
    OR (ts.kind='subdomain'   AND a.domain=ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE a.id IN (SELECT id FROM visible_assets)
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM assets a JOIN context_assets ctx ON ctx.id=a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	hosts = map[string]struct{}{}
	for rows.Next() {
		var domain, ip, rawURL string
		if scanErr := rows.Scan(&domain, &ip, &rawURL); scanErr != nil {
			return nil, scanErr
		}
		addNormalizedHost(hosts, domain)
		addNormalizedHost(hosts, ip)
		if parsed, parseErr := url.Parse(rawURL); parseErr == nil {
			addNormalizedHost(hosts, parsed.Hostname())
		}
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return hosts, rows.Err()
}

func addScopedHosts(hosts map[string]struct{}, scopes []TaskScope) {
	assert.That(hosts != nil, "hosts map must not be nil")
	rootDomains := map[string]bool{}
	for _, scope := range scopes {
		addSingleScopedHost(hosts, rootDomains, scope)
	}
	markSubdomainRoots(rootDomains, scopes)
	for root, hasChildren := range rootDomains {
		if !hasChildren {
			addNormalizedHost(hosts, "*."+root)
		}
	}
	assert.That(hosts != nil, "hosts map remained non-nil")
}

func addSingleScopedHost(hosts map[string]struct{}, rootDomains map[string]bool, scope TaskScope) {
	assert.That(hosts != nil, "hosts map must not be nil")
	assert.That(rootDomains != nil, "root domains map must not be nil")
	domain := strings.TrimSpace(strings.ToLower(scope.Domain))
	switch scope.Kind {
	case "root_domain":
		if domain != "" {
			addNormalizedHost(hosts, domain)
			rootDomains[domain] = false
		}
	case "subdomain":
		if domain != "" {
			addNormalizedHost(hosts, domain)
		}
	case "ip", "cidr":
		addNormalizedHost(hosts, scope.Value)
		network := strings.TrimSpace(strings.ToLower(scope.Net))
		addNormalizedHost(hosts, network)
		if slash := strings.IndexByte(network, '/'); slash > 0 {
			addNormalizedHost(hosts, network[:slash])
		}
	}
}

func markSubdomainRoots(rootDomains map[string]bool, scopes []TaskScope) {
	assert.That(rootDomains != nil, "root domains map must not be nil")
	for _, scope := range scopes {
		if scope.Kind != "subdomain" {
			continue
		}
		domain := strings.TrimSpace(strings.ToLower(scope.Domain))
		for root := range rootDomains {
			if domain == root || strings.HasSuffix(domain, "."+root) {
				rootDomains[root] = true
			}
		}
	}
}
