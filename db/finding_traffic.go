package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/infrashift/lantern/alerts"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/fingerprint"
)

// Sentinel errors returned by finding evidence operations.
const (
	ErrEvidenceConflict = sentinelError("traffic evidence has changed; refresh and try again")
	ErrFindingNotFound  = sentinelError("finding not found")
	ErrEvidenceNotFound = sentinelError("traffic evidence not found")
)

// Advisory lock key that serializes SQL and filesystem evidence updates.
const findingEvidenceLockKey int64 = 7337741004

// BeginEvidenceTx starts a transaction and acquires the global evidence advisory lock.
func (d *DB) BeginEvidenceTx(ctx context.Context) (*sql.Tx, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	if _, lockErr := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); lockErr != nil {
		rollbackTx(tx)
		return nil, lockErr
	}
	assert.That(tx != nil, "evidence transaction must not be nil")
	return tx, nil
}

// TrafficRef identifies one captured traffic exchange to attach to a finding.
type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

// NormalizeTrafficRefs validates and deduplicates traffic references.
func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out := make([]TrafficRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref.TrafficID = strings.TrimSpace(ref.TrafficID)
		if ref.TrafficID == "" {
			return nil, errors.New("traffic_id must not be empty")
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("invalid traffic role %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out = append(out, ref)
			seen[ref.TrafficID] = true
		}
	}
	assert.That(len(out) <= len(refs), "normalized traffic refs cannot exceed input count")
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// ValidTrafficRole reports if role is an accepted traffic evidence role.
func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

// TrafficEvidenceSnapshot holds immutable metadata for one captured HTTP exchange.
type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

// FindingTrafficBinding links one finding to one traffic evidence snapshot.
type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

// FindingTraffic holds a finding version and ordered traffic bindings.
type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

// PreparedTrafficEvidence pairs a traffic reference with its verified snapshot.
type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

// Normalize cleans snapshot text fields into valid UTF-8 for PostgreSQL storage.
func (s TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	s.SourceTrafficID = utf8Clean(s.SourceTrafficID)
	s.URL = utf8Clean(s.URL)
	s.Method = utf8Clean(s.Method)
	s.ContentType = utf8Clean(s.ContentType)
	s.ReqHead = utf8Clean(s.ReqHead)
	s.RespHead = utf8Clean(s.RespHead)
	return s
}

// TrafficSnapshotID computes the deterministic SHA-256 ID of a normalized snapshot.
func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	raw, err := json.Marshal(snapshot)
	assert.That(err == nil, "traffic snapshot JSON marshal must succeed")
	sum := sha256.Sum256(raw)
	id := hex.EncodeToString(sum[:])
	assert.That(len(id) == 64, "traffic snapshot ID must be 64 hex chars")
	return id
}

// LockTaskEvidenceTx locks a task row and rejects writes to deleted or archived tasks.
func LockTaskEvidenceTx(ctx context.Context, tx *sql.Tx, taskID int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	return lockTaskEvidenceTxCtx(ctx, tx, taskID)
}

func lockTaskEvidenceTxCtx(ctx context.Context, tx *sql.Tx, taskID int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if taskID == 0 {
		return nil
	}
	var deleted sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&deleted); err != nil {
		return err
	}
	if deleted.Valid {
		return ErrTaskArchiveState
	}
	var state string
	err := tx.QueryRowContext(ctx, `SELECT state FROM task_archives WHERE task_id=$1`, taskID).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && state != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

// LockFindingEvidenceTx locks a finding and checks its expected evidence version.
func LockFindingEvidenceTx(ctx context.Context, tx *sql.Tx, findingID int64, version *int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	return lockFindingEvidenceTxCtx(ctx, tx, findingID, version)
}

func lockFindingEvidenceTxCtx(ctx context.Context, tx *sql.Tx, findingID int64, version *int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var taskID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if err := lockTaskEvidenceTxCtx(ctx, tx, taskID.Int64); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRowContext(ctx, `SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if version != nil && *version != current {
		return ErrEvidenceConflict
	}
	return nil
}

// InsertEvidenceSnapshotTx inserts one verified traffic evidence snapshot idempotently.
func InsertEvidenceSnapshotTx(tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	assert.That(tx != nil, "transaction must not be nil")
	return insertEvidenceSnapshotTxCtx(context.Background(), tx, s)
}

func insertEvidenceSnapshotTxCtx(ctx context.Context, tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if s.ID != TrafficSnapshotID(s) {
		return errors.New("evidence snapshot metadata hash mismatch")
	}
	id := s.ID
	s = s.Normalize()
	s.ID = id
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.SourceTrafficID, s.CapturedAt, s.URL, s.Method, s.Status, s.ContentType, s.ReqHead, s.RespHead, s.ReqHash, s.RespHash, s.ReqLen, s.RespLen, s.CreatedAt)
	return err
}

// AddFindingTrafficTx inserts snapshots and binds them to a finding in order.
func AddFindingTrafficTx(ctx context.Context, tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	return addFindingTrafficTxCtx(ctx, tx, findingID, prepared)
}

func addFindingTrafficTxCtx(ctx context.Context, tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var position int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID).Scan(&position); err != nil {
		return err
	}
	changed := false
	for _, item := range prepared {
		if err := insertEvidenceSnapshotTxCtx(ctx, tx, item.Snapshot); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1`, item.Snapshot.ID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`, findingID, item.Snapshot.ID, item.Ref.Role, item.Ref.Note, position)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			changed = true
			position++
		}
	}
	if changed {
		return bumpEvidenceVersionTxCtx(ctx, tx, findingID)
	}
	return nil
}

func bumpEvidenceVersionTxCtx(ctx context.Context, tx *sql.Tx, findingID int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	_, err := tx.ExecContext(ctx, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
	return err
}

// FindingTrafficTx loads a finding version and ordered traffic bindings inside a transaction.
func FindingTrafficTx(ctx context.Context, tx *sql.Tx, findingID int64) (*FindingTraffic, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	return findingTrafficTxCtx(ctx, tx, findingID)
}

func findingTrafficTxCtx(ctx context.Context, tx *sql.Tx, findingID int64) (out *FindingTraffic, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	out = &FindingTraffic{FindingID: findingID, Bindings: []FindingTrafficBinding{}}
	if scanErr := tx.QueryRowContext(ctx, `SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1`, findingID).Scan(&out.Version, &out.ReportVersion); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, scanErr
	}
	rows, err := tx.QueryContext(ctx, `SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var b FindingTrafficBinding
		var raw []byte
		if scanErr := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); scanErr != nil {
			return nil, scanErr
		}
		if unmarshalErr := json.Unmarshal(raw, &b.Snapshot); unmarshalErr != nil {
			return nil, unmarshalErr
		}
		out.Bindings = append(out.Bindings, b)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// GetFindingTraffic returns the current traffic bindings for one finding.
func (d *DB) GetFindingTraffic(ctx context.Context, findingID int64) (*FindingTraffic, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	out, err := findingTrafficTxCtx(ctx, tx, findingID)
	if err != nil {
		return nil, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	return out, nil
}

// EditFindingTraffic reorders, updates, or deletes a finding traffic binding.
func (d *DB) EditFindingTraffic(ctx context.Context, findingID, bindingID, version int64, role, note *string, remove bool, order []int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("invalid traffic role")
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := lockFindingEvidenceTxCtx(ctx, tx, findingID, &version); lockErr != nil {
		return lockErr
	}
	if order != nil {
		if reorderErr := reorderFindingTrafficTx(ctx, tx, findingID, order); reorderErr != nil {
			return reorderErr
		}
	} else if mutateErr := mutateFindingTrafficBindingTx(ctx, tx, findingID, bindingID, role, note, remove); mutateErr != nil {
		return mutateErr
	}
	if bumpErr := bumpEvidenceVersionTxCtx(ctx, tx, findingID); bumpErr != nil {
		return bumpErr
	}
	return tx.Commit()
}

func reorderFindingTrafficTx(ctx context.Context, tx *sql.Tx, findingID int64, order []int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	current, err := findingTrafficTxCtx(ctx, tx, findingID)
	if err != nil {
		return err
	}
	if len(order) != len(current.Bindings) {
		return ErrEvidenceConflict
	}
	ids := map[int64]bool{}
	for _, b := range current.Bindings {
		ids[b.ID] = true
	}
	for position, id := range order {
		if !ids[id] {
			return ErrEvidenceConflict
		}
		delete(ids, id)
		if _, execErr := tx.ExecContext(ctx, `UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`, position, findingID, id); execErr != nil {
			return execErr
		}
	}
	assert.That(len(ids) == 0, "all existing binding IDs must appear in order")
	return nil
}

func mutateFindingTrafficBindingTx(ctx context.Context, tx *sql.Tx, findingID, bindingID int64, role, note *string, remove bool) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var (
		res sql.Result
		err error
	)
	if remove {
		res, err = tx.ExecContext(ctx, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, findingID, bindingID)
	} else {
		res, err = tx.ExecContext(ctx, `UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`, findingID, bindingID, role, note)
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrEvidenceNotFound
	}
	return nil
}

// RecordFindingInput holds fields that create a finding node and standalone row.
type RecordFindingInput struct {
	TaskID, ExplorationID, IntentID                      int64
	VulnClass, Name, Severity, Summary, Evidence, Worker string
	AssetIDs                                             []int64
	Location                                             fingerprint.Location
}

// RecordedFinding holds the created finding ID, node ID, and bound traffic state.
type RecordedFinding struct {
	FindingID int64           `json:"finding_id,string"`
	NodeID    int64           `json:"finding_node_id,string"`
	Traffic   *FindingTraffic `json:"traffic"`
}

// RecordFindingTx inserts a finding node, standalone row, alert event, and traffic evidence.
func RecordFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if err := validateRecordFindingOriginTx(ctx, tx, in); err != nil {
		return nil, err
	}
	nodeID, err := insertFindingNodeTx(ctx, tx, in)
	if err != nil {
		return nil, err
	}
	out := &RecordedFinding{NodeID: nodeID}
	assets := in.AssetIDs
	if assets == nil {
		assets = []int64{}
	}
	raw, err := json.Marshal(assets)
	if err != nil {
		return nil, err
	}
	location, err := json.Marshal(in.Location)
	if err != nil {
		return nil, err
	}
	assert.That(len(raw) > 0 && len(location) > 0, "marshaled JSON must not be empty")
	if scanErr := tx.QueryRowContext(ctx, `INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,location)
VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`, in.TaskID, out.NodeID, in.VulnClass, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker, string(raw), string(location)).Scan(&out.FindingID); scanErr != nil {
		return nil, scanErr
	}
	notified := RecordNotificationEventTx(ctx, tx, alerts.EventFindingCreated, out.FindingID, alerts.Snapshot{
		Kind:      alerts.EventFindingCreated,
		FindingID: out.FindingID,
		TaskID:    in.TaskID,
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Summary:   in.Summary,
		AssetIDs:  assets,
	})
	if !notified {
		log.Printf("[alerts] best-effort finding event not recorded for finding %d", out.FindingID)
	}
	if bindErr := addFindingTrafficTxCtx(ctx, tx, out.FindingID, prepared); bindErr != nil {
		return nil, bindErr
	}
	out.Traffic, err = findingTrafficTxCtx(ctx, tx, out.FindingID)
	return out, err
}

func validateRecordFindingOriginTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if err := lockTaskEvidenceTxCtx(ctx, tx, in.TaskID); err != nil {
		return err
	}
	if in.TaskID > 0 {
		var expID int64
		if err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID).Scan(&expID); err != nil {
			return err
		}
		if expID != in.ExplorationID {
			return errors.New("the finding's task does not match the exploration record")
		}
	}
	if in.IntentID > 0 {
		var ok bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')`, in.IntentID, in.ExplorationID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return errors.New("intent_id must be an intent of this task (linked-task intents are read-only)")
		}
	}
	return nil
}

func insertFindingNodeTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput) (int64, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	payload, err := json.Marshal(map[string]any{
		"vulnclass": in.VulnClass,
		"name":      in.Name,
		"severity":  in.Severity,
		"summary":   in.Summary,
		"evidence":  map[string]any{"by": in.Worker, "poc": in.Evidence},
		"location":  in.Location,
	})
	if err != nil {
		return 0, err
	}
	var nodeID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'finding',$2,9,'confirmed',$3) RETURNING id`, in.ExplorationID, string(payload), in.Worker).Scan(&nodeID); err != nil {
		return 0, err
	}
	for _, asset := range in.AssetIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, nodeID, asset); err != nil {
			return 0, err
		}
	}
	if in.IntentID > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)`, in.ExplorationID, in.IntentID, RelYields, nodeID); err != nil {
			return 0, err
		}
	}
	assert.That(nodeID > 0, "inserted finding node ID must be positive")
	return nodeID, nil
}

// RecordFinding persists one finding without attached traffic captures.
func (s *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (*RecordedFinding, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	in.ExplorationID = s.expID
	tx, err := s.db.BeginEvidenceTx(ctx)
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	out, err := RecordFindingTx(ctx, tx, in, nil)
	if err != nil {
		return nil, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	return out, nil
}

// ExplorationFindingCandidate summarizes a recorded finding for duplicate checks.
type ExplorationFindingCandidate struct {
	FindingID int64
	NodeID    int64
	VulnClass string
	Name      string
	Summary   string
	Evidence  string
	AssetIDs  []int64
	Location  fingerprint.Location
}

// ListFindingCandidates returns active findings in this exploration for duplicate checks.
func (s *ExplorationStore) ListFindingCandidates(limit int) (out []ExplorationFindingCandidate, err error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 200
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT f.id, f.node_id, COALESCE(f.vulnclass,''), COALESCE(f.name,''), COALESCE(f.summary,''), COALESCE(f.evidence,''), COALESCE(f.asset_ids,'[]'::jsonb), f.location
FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id
WHERE n.exploration_id = $1
  AND COALESCE(f.status,'') NOT IN ('false_positive', 'ignored', 'duplicate')
ORDER BY f.id DESC
LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var c ExplorationFindingCandidate
		var rawAssets []byte
		if scanErr := rows.Scan(&c.FindingID, &c.NodeID, &c.VulnClass, &c.Name, &c.Summary, &c.Evidence, &rawAssets, &c.Location); scanErr != nil {
			return nil, scanErr
		}
		if len(rawAssets) > 0 {
			unmarshalAssetJSONField("finding_candidate.asset_ids", rawAssets, &c.AssetIDs)
		}
		out = append(out, c)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// FindingIDByNodeID returns the finding ID linked to an exploration node ID.
func (d *DB) FindingIDByNodeID(nodeID int64) (id int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.queryRowBG(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id)
	return id, err
}

// PopulateFindingTrafficIDs fills finding IDs and traffic counts on finding nodes.
func (s *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) (err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	byID := map[int64]*Node{}
	var args []any
	var placeholders []string
	for _, n := range nodes {
		if n == nil || n.Kind != KindFinding || byID[n.ID] != nil {
			continue
		}
		byID[n.ID] = n
		args = append(args, n.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(args) == 0 {
		return nil
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT f.id,f.node_id,(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) FROM findings f WHERE f.node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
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
		var findingID, nodeID int64
		var count int
		if scanErr := rows.Scan(&findingID, &nodeID, &count); scanErr != nil {
			return scanErr
		}
		n := byID[nodeID]
		n.FindingID, n.FindingNodeID, n.TrafficCount = findingID, nodeID, count
	}
	return rows.Err()
}

// SetFindingReportVersionByNodeID updates a finding report and its evidence version.
func (d *DB) SetFindingReportVersionByNodeID(ctx context.Context, nodeID int64, report string, version *int64) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var id int64
	if scanErr := tx.QueryRowContext(ctx, `SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return 0, tx.Commit()
		}
		return 0, scanErr
	}
	if lockErr := lockFindingEvidenceTxCtx(ctx, tx, id, version); lockErr != nil {
		return 0, lockErr
	}
	res, err := tx.ExecContext(ctx, `UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`, id, report, version)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, commitErr
	}
	return n, nil
}
