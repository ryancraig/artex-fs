package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

// Task asset update limits and default source labels.
const (
	MaxTaskAssetMutationCount = 100
	MaxTaskAssetSummaryRunes  = 500
	defaultTaskAssetSource    = "system"
	manualTaskScopeSummary    = "Added manually by the user on the Test assets page"
)

// Sentinel errors returned by task asset link operations.
const (
	ErrTaskAssetInvalid       = sentinelError("invalid task asset association")
	ErrTaskAssetTaskNotFound  = sentinelError("task not found")
	ErrTaskAssetAssetNotFound = sentinelError("asset not found")
)

// TaskAssetMutation summarizes one attach request.
type TaskAssetMutation struct {
	Requested int `json:"requested"`
	Attached  int `json:"attached"`
	Existing  int `json:"existing"`
}

// TaskAssetScopeMutation summarizes one free-form scope add request.
type TaskAssetScopeMutation struct {
	Requested      int `json:"requested"`
	AssetsLinked   int `json:"assets_linked"`
	AssetsExisting int `json:"assets_existing"`
	ScopesAdded    int `json:"scopes_added"`
	ScopesExisting int `json:"scopes_existing"`
}

// IntentAsset describes an asset explicitly anchored to a worker intent.
type IntentAsset struct {
	IntentID      int64  `json:"intent_id"`
	AssetID       int64  `json:"asset_id"`
	Type          string `json:"type"`
	Label         string `json:"label"`
	Source        string `json:"source"`
	SourceSummary string `json:"source_summary"`
	SourceNodeID  *int64 `json:"source_node_id,omitempty"`
	SourceTaskID  int64  `json:"source_task_id"`
	Inherited     bool   `json:"inherited"`
}

func normalizeTaskAssetIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: asset_ids is required", ErrTaskAssetInvalid)
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	seen := make(map[int64]struct{}, len(ids))
	normalized := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: asset id must be positive", ErrTaskAssetInvalid)
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskAssetMutationCount {
			return nil, fmt.Errorf("%w: at most %d assets per request", ErrTaskAssetInvalid, MaxTaskAssetMutationCount)
		}
	}
	assert.That(len(normalized) > 0, "length invariant failed: len(normalized) > 0")
	assert.That(len(normalized) <= MaxTaskAssetMutationCount, "length invariant failed: len(normalized) <= MaxTaskAssetMutationCount")
	return normalized, nil
}

func normalizeTaskAssetSource(source, summary string) (normSource, normSummary string, err error) {
	source = strings.TrimSpace(strings.ToLower(source))
	if source == "" {
		source = defaultTaskAssetSource
	}
	summary = strings.TrimSpace(summary)
	if utf8.RuneCountInString(summary) > MaxTaskAssetSummaryRunes {
		return "", "", fmt.Errorf("%w: source summary exceeds %d characters", ErrTaskAssetInvalid, MaxTaskAssetSummaryRunes)
	}
	assert.That(source != "", "normalized task asset source must not be empty")
	return source, summary, nil
}

// SetTaskAssetSource updates source metadata for an active task-asset link.
func (s *AssetStore) SetTaskAssetSource(taskID, assetID int64, source, summary string, sourceNodeID *int64) error {
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s != nil, "asset store must not be nil")
	if taskID <= 0 || assetID <= 0 {
		return fmt.Errorf("%w: task and asset ids must be positive", ErrTaskAssetInvalid)
	}
	source, summary, err := normalizeTaskAssetSource(source, summary)
	if err != nil {
		return err
	}
	query := `
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary, source_node_id)
SELECT task.id, asset.id, $3, $4, $5
FROM tasks task
JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
WHERE task.id=$1 AND task.deleted_at IS NULL
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=COALESCE(EXCLUDED.source_node_id, task_asset_links.source_node_id)`
	var result sql.Result
	if s.tx != nil {
		result, err = s.db.txExec(s.tx, query, taskID, assetID, source, summary, sourceNodeID)
	} else {
		result, err = s.db.execBG(query, taskID, assetID, source, summary, sourceNodeID)
	}
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return fmt.Errorf("%w: task or asset association does not exist", ErrTaskAssetInvalid)
	}
	assert.That(rows > 0, "updated task asset source must affect a row")
	return nil
}

func parseTaskAssetScopeInputs(taskID int64, inputs []ScopeInput) ([]ParsedScope, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: task id must be positive", ErrTaskAssetInvalid)
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("%w: scope is required", ErrTaskAssetInvalid)
	}
	assert.That(len(inputs) > 0, "inputs must not be empty")
	if err := ValidateCompanyScopeInputBounds(inputs); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTaskAssetInvalid, err)
	}
	parsed := make([]ParsedScope, 0, len(inputs))
	for index, input := range inputs {
		rule, err := ParseScopeInput(input)
		if err != nil {
			return nil, fmt.Errorf("%w: scope rule %d is invalid: %w", ErrTaskAssetInvalid, index+1, err)
		}
		parsed = append(parsed, rule)
	}
	if err := validateParsedScopeBounds(parsed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTaskAssetInvalid, err)
	}
	assert.That(len(parsed) == len(inputs), "parsed scope count must match inputs")
	return parsed, nil
}

// RegisterTaskAssetScopes atomically creates or links assets and adds task scope rows.
func (s *AssetStore) RegisterTaskAssetScopes(taskID int64, inputs []ScopeInput) (TaskAssetScopeMutation, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	mutation := TaskAssetScopeMutation{Requested: len(inputs)}
	parsed, err := parseTaskAssetScopeInputs(taskID, inputs)
	if err != nil {
		return mutation, err
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return mutation, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if err := lockCompanyScopeMutation(s.db.reqCtx, tx); err != nil {
		return mutation, err
	}
	var taskExists bool
	if err := s.db.txQueryRow(tx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID).Scan(&taskExists); err != nil {
		return mutation, err
	}
	if !taskExists {
		return mutation, ErrTaskAssetTaskNotFound
	}
	scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
	for _, rule := range parsed {
		if applyErr := applyTaskAssetScopeRule(s.db.reqCtx, tx, scoped, taskID, rule, &mutation); applyErr != nil {
			return mutation, applyErr
		}
	}
	if err := tx.Commit(); err != nil {
		return mutation, err
	}
	return mutation, nil
}

func applyTaskAssetScopeRule(ctx context.Context, tx *sql.Tx, scoped *AssetStore, taskID int64, rule ParsedScope, mutation *TaskAssetScopeMutation) error {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(scoped != nil, "scoped must not be nil")
	assert.That(mutation != nil, "mutation summary must not be nil")
	taskScope := TaskScope{TaskID: taskID, Source: "manual", Reason: manualTaskScopeSummary}
	assetID, err := upsertScopeRuleAsset(ctx, tx, scoped, taskID, rule, &taskScope, mutation)
	if err != nil {
		return err
	}
	if assetID > 0 {
		if setErr := scoped.SetTaskAssetSource(taskID, assetID, "manual", manualTaskScopeSummary, nil); setErr != nil {
			return setErr
		}
	}
	inserted, err := scoped.upsertTaskScopeResult(taskScope)
	if err != nil {
		return err
	}
	if inserted {
		mutation.ScopesAdded++
	} else {
		mutation.ScopesExisting++
	}
	return nil
}

func upsertScopeRuleAsset(ctx context.Context, tx *sql.Tx, scoped *AssetStore, taskID int64, rule ParsedScope, taskScope *TaskScope, mutation *TaskAssetScopeMutation) (int64, error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(scoped != nil, "scoped must not be nil")
	assert.That(taskScope != nil, "taskScope must not be nil")
	assert.That(mutation != nil, "mutation must not be nil")
	switch rule.Kind {
	case "domain":
		taskScope.Kind = "root_domain"
		taskScope.Domain = rule.Domain
		return upsertScopedRootDomain(ctx, tx, scoped, taskID, rule.Domain, mutation)
	case "ip":
		taskScope.Kind = "ip"
		taskScope.Net = rule.Net
		return upsertScopedIP(ctx, tx, scoped, taskID, rule, mutation)
	case "cidr":
		taskScope.Kind = "cidr"
		taskScope.Net = rule.Net
		return 0, nil
	case "icp", "keyword":
		taskScope.Kind = rule.Kind
		taskScope.Value = rule.Value
		return 0, nil
	default:
		return 0, fmt.Errorf("%w: unsupported scope kind %q", ErrTaskAssetInvalid, rule.Kind)
	}
}

func upsertScopedRootDomain(ctx context.Context, tx *sql.Tx, scoped *AssetStore, taskID int64, domain string, mutation *TaskAssetScopeMutation) (int64, error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(scoped != nil, "scoped must not be nil")
	assert.That(mutation != nil, "mutation must not be nil")
	var assetID int64
	var alreadyLinked bool
	err := queryRowTx(ctx, tx, `SELECT id, $2=ANY(task_ids) FROM assets WHERE type='root_domain' AND domain=$1`, domain, taskID).
		Scan(&assetID, &alreadyLinked)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	assetID, err = scoped.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: taskID})
	if err != nil {
		return 0, err
	}
	if alreadyLinked {
		mutation.AssetsExisting++
	} else {
		mutation.AssetsLinked++
	}
	assert.That(assetID > 0, "upserted root domain ID must be positive")
	return assetID, nil
}

func upsertScopedIP(ctx context.Context, tx *sql.Tx, scoped *AssetStore, taskID int64, rule ParsedScope, mutation *TaskAssetScopeMutation) (int64, error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(scoped != nil, "scoped must not be nil")
	assert.That(mutation != nil, "mutation must not be nil")
	ip, _, parseErr := net.ParseCIDR(rule.Net)
	if parseErr != nil {
		return 0, fmt.Errorf("%w: invalid IP: %s", ErrTaskAssetInvalid, rule.Raw)
	}
	ipValue := ip.String()
	var assetID int64
	var alreadyLinked bool
	err := queryRowTx(ctx, tx, `SELECT id, $2=ANY(task_ids) FROM assets WHERE type='ip' AND ip=$1`, ipValue, taskID).
		Scan(&assetID, &alreadyLinked)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	assetID, err = scoped.UpsertIP(UpsertIPReq{IP: ipValue, TaskID: taskID})
	if err != nil {
		return 0, err
	}
	if alreadyLinked {
		mutation.AssetsExisting++
	} else {
		mutation.AssetsLinked++
	}
	assert.That(assetID > 0, "upserted IP asset ID must be positive")
	return assetID, nil
}

// AttachAssetsToTask links global assets to one active task with a manual summary.
func (s *AssetStore) AttachAssetsToTask(taskID int64, assetIDs []int64, sourceSummary string) (TaskAssetMutation, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	var mutation TaskAssetMutation
	assetIDs, err := normalizeTaskAssetIDs(assetIDs)
	if err != nil {
		return mutation, err
	}
	_, sourceSummary, err = normalizeTaskAssetSource("manual", sourceSummary)
	if err != nil {
		return mutation, err
	}
	if sourceSummary == "" {
		return mutation, fmt.Errorf("%w: source_summary is required", ErrTaskAssetInvalid)
	}
	mutation.Requested = len(assetIDs)
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return mutation, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	existing, err := verifyAttachTargets(s.db.reqCtx, tx, taskID, assetIDs)
	if err != nil {
		return mutation, err
	}
	if err := linkAssetsInTx(s.db.reqCtx, tx, taskID, assetIDs, sourceSummary); err != nil {
		return mutation, err
	}
	mutation.Existing = existing
	mutation.Attached = len(assetIDs) - existing
	return mutation, tx.Commit()
}

func verifyAttachTargets(ctx context.Context, tx *sql.Tx, taskID int64, assetIDs []int64) (int, error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(len(assetIDs) > 0, "asset IDs must not be empty")
	var taskExists bool
	if err := queryRowTx(ctx, tx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID).Scan(&taskExists); err != nil {
		return 0, err
	}
	if !taskExists {
		return 0, ErrTaskAssetTaskNotFound
	}
	var found, existing int
	if err := queryRowTx(ctx, tx, `
SELECT count(*), count(*) FILTER (WHERE $1=ANY(task_ids))
FROM assets WHERE id=ANY($2::bigint[])`, taskID, assetIDs).Scan(&found, &existing); err != nil {
		return 0, err
	}
	if found != len(assetIDs) {
		return 0, ErrTaskAssetAssetNotFound
	}
	return existing, nil
}

func linkAssetsInTx(ctx context.Context, tx *sql.Tx, taskID int64, assetIDs []int64, sourceSummary string) error {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(sourceSummary != "", "source summary must not be empty")
	if _, err := execTx(ctx, tx, `
UPDATE assets
SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END
WHERE id=ANY($2::bigint[])`, taskID, assetIDs); err != nil {
		return err
	}
	_, err := execTx(ctx, tx, `
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, id, 'manual', $3 FROM assets WHERE id=ANY($2::bigint[])
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source='manual', source_summary=EXCLUDED.source_summary, source_node_id=NULL`,
		taskID, assetIDs, sourceSummary)
	return err
}

// DetachAssetFromTask removes the link between a task and an asset.
func (s *AssetStore) DetachAssetFromTask(taskID, assetID int64) (bool, error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if taskID <= 0 || assetID <= 0 {
		return false, fmt.Errorf("%w: task and asset ids must be positive", ErrTaskAssetInvalid)
	}
	var detachedID int64
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`
UPDATE assets SET task_ids=array_remove(task_ids,$1)
WHERE id=$2 AND $1=ANY(task_ids)
RETURNING id`, taskID, assetID).Scan(&detachedID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return detachedID == assetID, nil
}

func (s *AssetStore) hydrateTaskAssetSources(taskID int64, assets []*Asset) (err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if len(assets) == 0 {
		return nil
	}
	assert.That(len(assets) > 0, "assets must not be empty")
	ids := make([]int64, 0, len(assets))
	byID := make(map[int64]*Asset, len(assets))
	for _, asset := range assets {
		ids = append(ids, asset.ID)
		byID[asset.ID] = asset
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
SELECT asset_id, source, source_summary, source_node_id
FROM task_asset_links
WHERE task_id=$1 AND asset_id=ANY($2::bigint[])`, taskID, ids)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var assetID int64
		var source, summary string
		var sourceNodeID sql.NullInt64
		if scanErr := rows.Scan(&assetID, &source, &summary, &sourceNodeID); scanErr != nil {
			return scanErr
		}
		if asset := byID[assetID]; asset != nil {
			asset.TaskSource = source
			asset.TaskSourceSummary = summary
			if sourceNodeID.Valid {
				id := sourceNodeID.Int64
				asset.TaskSourceNodeID = &id
			}
		}
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return rows.Err()
}

// IntentAssets returns assets anchored to intents in taskID and its direct sources.
func (s *AssetStore) IntentAssets(taskID int64) (out []IntentAsset, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	rows, err := s.db.queryBG(`
WITH context AS (
    SELECT task.id AS task_id, task.exploration_id, false AS inherited
    FROM tasks task
    WHERE task.id=$1 AND task.deleted_at IS NULL
    UNION ALL
    SELECT source.id, source.exploration_id, true
    FROM task_relations relation
    JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
    WHERE relation.task_id=$1
)
SELECT intent.id, asset.id, asset.type,
       CASE asset.type
         WHEN 'root_domain' THEN COALESCE(asset.domain,'')
         WHEN 'subdomain' THEN COALESCE(asset.domain,'')
         WHEN 'ip' THEN COALESCE(asset.ip,'')
         WHEN 'app' THEN COALESCE(asset.app_name,'')
		 WHEN 'service' THEN COALESCE(NULLIF(asset.url,''), NULLIF(concat_ws(':', COALESCE(NULLIF(asset.domain,''), NULLIF(asset.ip,'')), asset.port::text),''), NULLIF(asset.service_name,''), '#' || asset.id::text)
         WHEN 'endpoint' THEN COALESCE(NULLIF(asset.url,''), '#' || asset.id::text)
         ELSE '#' || asset.id::text
       END,
       COALESCE(link.source,'anchor'),
       COALESCE(NULLIF(link.source_summary,''), 'An intent anchored this asset on the blackboard'),
       link.source_node_id, context.task_id, context.inherited
FROM context
JOIN exploration_nodes intent ON intent.exploration_id=context.exploration_id AND intent.kind='intent'
JOIN exploration_anchors anchor ON anchor.node_id=intent.id
JOIN assets asset ON asset.id=anchor.asset_id
LEFT JOIN task_asset_links link ON link.task_id=context.task_id AND link.asset_id=asset.id
WHERE NOT context.inherited OR intent.state IN ('done','blocked','exhausted','stopped')
ORDER BY context.inherited, intent.id DESC, asset.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []IntentAsset{}
	for rows.Next() {
		var asset IntentAsset
		var sourceNodeID sql.NullInt64
		if scanErr := rows.Scan(&asset.IntentID, &asset.AssetID, &asset.Type, &asset.Label,
			&asset.Source, &asset.SourceSummary, &sourceNodeID, &asset.SourceTaskID, &asset.Inherited); scanErr != nil {
			return nil, scanErr
		}
		if sourceNodeID.Valid {
			id := sourceNodeID.Int64
			asset.SourceNodeID = &id
		}
		out = append(out, asset)
	}
	return out, rows.Err()
}
