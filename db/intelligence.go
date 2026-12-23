package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

// SettingTaskIntelligence is the settings key for automatic intelligence storage.
const SettingTaskIntelligence = "task_intelligence_enabled"

// DefaultTaskIntelligence is the fallback value for SettingTaskIntelligence when unset.
const DefaultTaskIntelligence = true

// Sentinel errors for task intelligence operations.
const (
	ErrIntelligenceInvalid  = sentinelError("invalid intelligence")
	ErrIntelligenceNotFound = sentinelError("intelligence not found")
)

// IntelligenceInput holds fields submitted for one task intelligence record.
type IntelligenceInput struct {
	Kind       string  `json:"kind"`
	Title      string  `json:"title"`
	Content    string  `json:"content"`
	Evidence   string  `json:"evidence"`
	Confidence string  `json:"confidence"`
	Status     string  `json:"status"`
	AssetIDs   []int64 `json:"asset_ids"`
}

// Intelligence is one stored task intelligence row with optional credential details.
type Intelligence struct {
	IntelligenceInput
	ID            int64               `json:"id"`
	TaskID        int64               `json:"task_id"`
	NodeID        *int64              `json:"node_id,omitempty"`
	Worker        string              `json:"worker"`
	CreatedAt     time.Time           `json:"created_at"`
	UpdatedAt     time.Time           `json:"updated_at"`
	Inherited     bool                `json:"inherited"`
	SourceSession string              `json:"source_session,omitempty"`
	Credentials   *CredentialAnalysis `json:"credentials,omitempty"`
}

// IntelligenceFilter narrows a paginated intelligence query.
type IntelligenceFilter struct {
	TaskID  int64
	AssetID int64
	Kind    string
	Status  string
	Query   string
	Limit   int
	Offset  int
}

// IntelligencePage holds one page of intelligence records and summary counts.
type IntelligencePage struct {
	Items                    []*Intelligence `json:"items"`
	Total                    int             `json:"total"`
	Counts                   map[string]int  `json:"counts"`
	Enabled                  bool            `json:"enabled"`
	CredentialAgentEnabled   bool            `json:"credential_agent_enabled"`
	CredentialTrafficBinding bool            `json:"credential_traffic_binding"`
}

// ValidIntelligenceStatus reports if status is valid for kind.
func ValidIntelligenceStatus(kind, status string) bool {
	switch kind {
	case "credential":
		return status == "unverified" || status == "verified" || status == "invalid"
	case "lead":
		return status == "pending" || status == "in_progress" || status == "dismissed" || status == "converted"
	case "sensitive_data":
		return status == "suspected" || status == "confirmed" || status == "dismissed"
	}
	return false
}

// NormalizeIntelligence trims, defaults, and validates one intelligence input.
func NormalizeIntelligence(in IntelligenceInput) (IntelligenceInput, error) {
	in.Kind = strings.TrimSpace(in.Kind)
	in.Title = strings.TrimSpace(in.Title)
	in.Content = strings.TrimSpace(in.Content)
	in.Evidence = strings.TrimSpace(in.Evidence)
	if in.Title == "" || in.Content == "" || in.Evidence == "" {
		return in, fmt.Errorf("%w: title/content/evidence must not be empty", ErrIntelligenceInvalid)
	}
	if utf8.RuneCountInString(in.Title) > 200 || len(in.Content) > 32768 || len(in.Evidence) > 8192 || len(in.AssetIDs) > 100 {
		return in, fmt.Errorf("%w: intelligence content is too long or has too many linked assets", ErrIntelligenceInvalid)
	}
	if in.Confidence != "observed" && in.Confidence != "inferred" {
		return in, fmt.Errorf("%w: confidence must be observed/inferred", ErrIntelligenceInvalid)
	}
	in.Status = defaultIntelligenceStatus(in.Kind, in.Status)
	if !ValidIntelligenceStatus(in.Kind, in.Status) {
		return in, fmt.Errorf("%w: invalid kind or status", ErrIntelligenceInvalid)
	}
	if in.Confidence == "inferred" && (in.Status == "verified" || in.Status == "confirmed") {
		return in, fmt.Errorf("%w: an inference cannot be marked as verified", ErrIntelligenceInvalid)
	}
	ids, err := normalizeIntelligenceAssetIDs(in.AssetIDs)
	if err != nil {
		return in, err
	}
	in.AssetIDs = ids
	return in, nil
}

func defaultIntelligenceStatus(kind, status string) string {
	if status != "" {
		return status
	}
	switch kind {
	case "credential":
		return "unverified"
	case "lead":
		return "pending"
	case "sensitive_data":
		return "suspected"
	default:
		return ""
	}
}

func normalizeIntelligenceAssetIDs(rawIDs []int64) ([]int64, error) {
	seen := map[int64]bool{}
	ids := make([]int64, 0, len(rawIDs))
	for _, id := range rawIDs {
		if id <= 0 {
			return nil, fmt.Errorf("%w: asset_ids must be positive integers", ErrIntelligenceInvalid)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	assert.That(len(ids) <= len(rawIDs), "normalized asset IDs cannot exceed input count")
	return ids, nil
}

func intelligenceFingerprint(in IntelligenceInput) string {
	content := in.Content
	var v any
	if json.Unmarshal([]byte(content), &v) == nil {
		if b, err := json.Marshal(v); err == nil {
			content = string(b)
		}
	}
	ids := make([]int64, 0, len(in.AssetIDs))
	seen := map[int64]bool{}
	for _, id := range in.AssetIDs {
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	b, err := json.Marshal([]any{content, ids})
	assert.That(err == nil, "intelligence fingerprint JSON marshal must succeed")
	sum := sha256.Sum256(b)
	fp := hex.EncodeToString(sum[:])
	assert.That(len(fp) == 64, "intelligence fingerprint must be 64 hex chars")
	return fp
}

const intelligenceCols = `id,task_id,node_id,kind,title,content,evidence,confidence,status,asset_ids,worker,created_at,updated_at,credential_analysis`

const intelligenceSourceSession = `, COALESCE(
 (SELECT 'intent:' || n.id::text FROM exploration_nodes n WHERE n.id=i.node_id AND n.exploration_id=t.exploration_id AND n.kind='intent'),
 (SELECT 'intent:' || min(n.id)::text FROM exploration_edges e JOIN exploration_nodes n ON n.id=e.src_id AND n.kind='intent'
  WHERE e.dst_id=i.node_id AND e.rel='yields' AND e.exploration_id=t.exploration_id AND n.exploration_id=t.exploration_id HAVING count(*)=1),
 CASE WHEN i.worker='planner' THEN 'plan' ELSE '' END)`

func scanIntelligence(row interface{ Scan(...any) error }, withSource ...bool) (*Intelligence, error) {
	assert.That(row != nil, "row scanner must not be nil")
	item := &Intelligence{}
	var assets, credentials []byte
	dest := []any{&item.ID, &item.TaskID, &item.NodeID, &item.Kind, &item.Title, &item.Content, &item.Evidence, &item.Confidence, &item.Status, &assets, &item.Worker, &item.CreatedAt, &item.UpdatedAt, &credentials}
	if len(withSource) > 0 && withSource[0] {
		dest = append(dest, &item.SourceSession)
	}
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(assets, &item.AssetIDs); err != nil {
		return nil, err
	}
	if len(credentials) > 0 && string(credentials) != "null" {
		if err := json.Unmarshal(credentials, &item.Credentials); err != nil {
			return nil, err
		}
	}
	assert.That(item.ID > 0, "scanned intelligence ID must be positive")
	return item, nil
}

// RecordIntelligence validates and upserts one task intelligence record atomically.
func (d *DB) RecordIntelligence(ctx context.Context, taskID, nodeID int64, worker string, input IntelligenceInput) (*Intelligence, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	in, err := NormalizeIntelligence(input)
	if err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	node, err := validateIntelligenceTargetTx(ctx, tx, taskID, nodeID, in.AssetIDs)
	if err != nil {
		return nil, err
	}
	assets, err := json.Marshal(in.AssetIDs)
	if err != nil {
		return nil, err
	}
	item, err := scanIntelligence(tx.QueryRowContext(ctx, `INSERT INTO task_intelligence(task_id,node_id,kind,title,content,evidence,confidence,status,asset_ids,worker,fingerprint)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
 ON CONFLICT(task_id,kind,fingerprint) DO UPDATE SET updated_at=now(),
 evidence=CASE WHEN task_intelligence.confidence='inferred' AND EXCLUDED.confidence='observed' OR task_intelligence.status IN ('unverified','suspected','pending') AND EXCLUDED.status NOT IN ('unverified','suspected','pending') THEN EXCLUDED.evidence ELSE task_intelligence.evidence END,
 confidence=CASE WHEN task_intelligence.confidence='observed' THEN 'observed' ELSE EXCLUDED.confidence END,
 status=CASE WHEN task_intelligence.status IN ('unverified','suspected','pending') THEN EXCLUDED.status ELSE task_intelligence.status END
 RETURNING `+intelligenceCols, taskID, node, in.Kind, in.Title, in.Content, in.Evidence, in.Confidence, in.Status, string(assets), worker, intelligenceFingerprint(in)))
	if err != nil {
		return nil, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	return item, nil
}

func validateIntelligenceTargetTx(ctx context.Context, tx *sql.Tx, taskID, nodeID int64, assetIDs []int64) (*int64, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var found int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIntelligenceNotFound
	}
	if err != nil {
		return nil, err
	}
	var node *int64
	if nodeID > 0 {
		err = tx.QueryRowContext(ctx, `SELECT n.id FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id WHERE t.id=$1 AND n.id=$2`, taskID, nodeID).Scan(&found)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: the source node does not belong to the current task", ErrIntelligenceInvalid)
		}
		if err != nil {
			return nil, err
		}
		node = &nodeID
	}
	if len(assetIDs) > 0 {
		var count int
		if scanErr := tx.QueryRowContext(ctx, `SELECT count(*) FROM assets WHERE id=ANY($1::bigint[])`, assetIDs).Scan(&count); scanErr != nil {
			return nil, scanErr
		}
		if count != len(assetIDs) {
			return nil, fmt.Errorf("%w: linked asset does not exist", ErrIntelligenceInvalid)
		}
	}
	return node, nil
}

func intelligenceScope() string {
	return ` FROM task_intelligence i JOIN tasks t ON t.id=i.task_id AND t.deleted_at IS NULL WHERE
 ($1::bigint=0 OR i.task_id=$1 OR EXISTS(SELECT 1 FROM task_relations r WHERE r.task_id=$1 AND r.source_task_id=i.task_id))
 AND ($2::bigint=0 OR i.asset_ids @> jsonb_build_array($2::bigint))`
}

// ListIntelligence returns one filtered page of task intelligence records and counts.
func (d *DB) ListIntelligence(ctx context.Context, f IntelligenceFilter) (*IntelligencePage, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if f.Limit <= 0 || f.Limit > 100 {
		f.Limit = 25
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	page := &IntelligencePage{
		Items:                  []*Intelligence{},
		Counts:                 map[string]int{"credential": 0, "lead": 0, "sensitive_data": 0},
		Enabled:                d.getBoolCtx(ctx, SettingTaskIntelligence, DefaultTaskIntelligence),
		CredentialAgentEnabled: d.getBoolCtx(ctx, SettingCredentialAgent, false),
	}
	page.CredentialTrafficBinding = page.CredentialAgentEnabled && d.getBoolCtx(ctx, SettingCredentialTraffic, false)
	scope := intelligenceScope()
	if err := d.loadIntelligenceCounts(ctx, scope, f.TaskID, f.AssetID, page.Counts); err != nil {
		return nil, err
	}
	where := scope + ` AND ($3='' OR kind=$3) AND ($4='' OR i.status=$4) AND ($5='' OR i.title ILIKE '%'||$5||'%' OR i.content ILIKE '%'||$5||'%' OR i.evidence ILIKE '%'||$5||'%' OR i.worker ILIKE '%'||$5||'%')`
	args := []any{f.TaskID, f.AssetID, f.Kind, f.Status, f.Query}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if err := d.QueryRowContext(ctx, `SELECT count(*)`+where, args...).Scan(&page.Total); err != nil {
		return nil, err
	}
	items, err := d.queryIntelligencePage(ctx, where, append(args, f.Limit, f.Offset), f.TaskID)
	if err != nil {
		return nil, err
	}
	page.Items = items
	return page, nil
}

func (d *DB) loadIntelligenceCounts(ctx context.Context, scope string, taskID, assetID int64, counts map[string]int) (err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d != nil, "DB must not be nil")
	assert.That(counts != nil, "counts must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, `SELECT kind,count(*)`+scope+` GROUP BY kind`, taskID, assetID)
	if err != nil {
		return err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var k string
		var n int
		if scanErr := rows.Scan(&k, &n); scanErr != nil {
			return scanErr
		}
		counts[k] = n
	}
	return rows.Err()
}

func (d *DB) queryIntelligencePage(ctx context.Context, where string, args []any, taskID int64) (items []*Intelligence, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d != nil, "DB must not be nil")
	cols := `i.id,i.task_id,i.node_id,i.kind,i.title,i.content,i.evidence,i.confidence,i.status,i.asset_ids,i.worker,i.created_at,i.updated_at,i.credential_analysis`
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, `SELECT `+cols+intelligenceSourceSession+where+` ORDER BY i.id DESC LIMIT $6 OFFSET $7`, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	items = []*Intelligence{}
	for rows.Next() {
		item, scanErr := scanIntelligence(rows, true)
		if scanErr != nil {
			return nil, scanErr
		}
		item.Inherited = taskID > 0 && item.TaskID != taskID
		items = append(items, item)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(items != nil, "result items must not be nil")
	return items, nil
}

// GetIntelligence returns one task intelligence record by ID.
func (d *DB) GetIntelligence(ctx context.Context, id int64) (*Intelligence, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	item, err := scanIntelligence(d.QueryRowContext(ctx, `SELECT i.id,i.task_id,i.node_id,i.kind,i.title,i.content,i.evidence,i.confidence,i.status,i.asset_ids,i.worker,i.created_at,i.updated_at,i.credential_analysis`+intelligenceSourceSession+` FROM task_intelligence i JOIN tasks t ON t.id=i.task_id AND t.deleted_at IS NULL WHERE i.id=$1`, id), true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIntelligenceNotFound
	}
	return item, err
}

// UpdateIntelligenceStatus updates the status of one task intelligence record.
func (d *DB) UpdateIntelligenceStatus(ctx context.Context, taskID, id int64, status string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	item, err := d.GetIntelligence(ctx, id)
	if err != nil {
		return err
	}
	if item.TaskID != taskID {
		return ErrIntelligenceNotFound
	}
	if !ValidIntelligenceStatus(item.Kind, status) {
		return fmt.Errorf("%w: invalid status", ErrIntelligenceInvalid)
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	result, err := d.ExecContext(ctx, `UPDATE task_intelligence SET status=$3,updated_at=now() WHERE id=$1 AND task_id=$2 AND EXISTS(SELECT 1 FROM tasks WHERE tasks.id=$2 AND deleted_at IS NULL)`, id, taskID, status)
	if err != nil {
		return err
	}
	assert.That(result != nil, "SQL result must not be nil")
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrIntelligenceNotFound
	}
	return nil
}
