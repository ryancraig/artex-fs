package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// ErrIntentStateConflict marks a failed compare-and-set state update.
const ErrIntentStateConflict = sentinelError("intent state changed concurrently")

// utf8Clean prepares a string for a PostgreSQL text column.
// It removes NUL bytes and replaces invalid UTF-8 sequences.
func utf8Clean(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return strings.ToValidUTF8(s, "\ufffd")
}

// jsonbClean removes raw \u0000 escape sequences from JSON bytes for PostgreSQL jsonb columns.
func jsonbClean(b []byte) []byte {
	if !bytes.Contains(b, []byte(`\u0000`)) {
		return b
	}
	out := make([]byte, 0, len(b))
	bs := 0
	for i := 0; i < len(b); i++ {
		if isNULJSONEscape(b, i, bs) {
			i += 5
			bs = 0
			continue
		}
		if b[i] == '\\' {
			bs++
		} else {
			bs = 0
		}
		out = append(out, b[i])
	}
	assert.That(out != nil, "result collection must not be nil")
	return out
}

func isNULJSONEscape(b []byte, i, bs int) bool {
	return b[i] == '\\' && bs%2 == 0 && i+5 < len(b) &&
		b[i+1] == 'u' && b[i+2] == '0' && b[i+3] == '0' && b[i+4] == '0' && b[i+5] == '0'
}

// Node is one typed exploration graph node.
type Node struct {
	FindingID     int64           `json:"finding_id,omitempty"`
	FindingNodeID int64           `json:"finding_node_id,omitempty"`
	TrafficCount  int             `json:"traffic_count,omitempty"`
	ID            int64           `json:"id"`
	Kind          string          `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
	Priority      int             `json:"priority"`
	State         string          `json:"state"`
	Origin        string          `json:"origin,omitempty"`
	Owner         string          `json:"owner,omitempty"`
	BlockedReason string          `json:"blocked_reason,omitempty"`
	DeleteReason  string          `json:"delete_reason,omitempty"`
	Anchors       []int64         `json:"anchors,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	SourceTaskID  int64           `json:"source_task_id,omitempty"`
	Inherited     bool            `json:"inherited,omitempty"`
}

// ExplorationStore operates on one exploration graph and its activity stream.
type ExplorationStore struct {
	db    *DB
	expID int64
}

// CreateExploration inserts a new exploration row and returns its ID.
func (d *DB) CreateExploration(description, goal string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var id int64
	err := d.queryRowBG(`INSERT INTO explorations(description, goal) VALUES ($1, $2) RETURNING id`, description, goal).Scan(&id)
	return id, err
}

// Exploration returns a store bound to one exploration ID.
func (d *DB) Exploration(id int64) *ExplorationStore {
	assert.That(d != nil, "DB must not be nil")
	return &ExplorationStore{db: d, expID: id}
}

// ID returns the exploration ID for this store.
func (s *ExplorationStore) ID() int64 {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	return s.expID
}

// Root returns the description and goal of this exploration.
func (s *ExplorationStore) Root() (description, goal string, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var desc sql.NullString
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err = s.db.queryRowBG(`SELECT description, goal FROM explorations WHERE id=$1`, s.expID).Scan(&desc, &goal)
	return desc.String, goal, err
}

// AddNode inserts one typed node and its optional asset anchors.
func (s *ExplorationStore) AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var id int64
	if err := s.db.txQueryRow(tx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		s.expID, kind, string(raw), priority, state, origin).Scan(&id); err != nil {
		return 0, err
	}
	for _, a := range anchors {
		if _, err := s.db.txExec(tx, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, a); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

// AddIntent inserts one open intent node.
func (s *ExplorationStore) AddIntent(payload map[string]any, priority int, anchors []int64, origin string) (int64, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if origin == "" {
		origin = "planner"
	}
	return s.AddNode("intent", payload, priority, "open", origin, anchors)
}

// AddGoal inserts one open goal node.
func (s *ExplorationStore) AddGoal(payload map[string]any, origin string) (int64, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	return s.AddNode("goal", payload, 0, "open", origin, nil)
}

// OriginFactID returns the root fact ID for this exploration, or 0 if none exists.
func (s *ExplorationStore) OriginFactID() (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var id int64
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, s.expID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// Anchor links one exploration node to one global asset ID.
func (s *ExplorationStore) Anchor(nodeID, assetID int64) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if nodeID <= 0 || assetID <= 0 {
		return nil
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	_, err := s.db.execBG(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, nodeID, assetID)
	return err
}

// Link adds one directed edge between two exploration nodes.
func (s *ExplorationStore) Link(from int64, rel string, to int64) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	_, err := s.db.execBG(`
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, from, rel, to)
	return err
}

// SetNodeState updates the state of one exploration node and increments its content version.
func (s *ExplorationStore) SetNodeState(id int64, state string) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	_, err := s.db.execBG(`UPDATE exploration_nodes SET state=$1, blocked_reason=NULL, content_version=content_version+1 WHERE id=$2 AND exploration_id=$3`, state, id, s.expID)
	return err
}

// UpdateGoalPayload updates the text and optional vulnclass of one goal node.
func (s *ExplorationStore) UpdateGoalPayload(id int64, text, vulnclass string) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	payload := map[string]any{"text": text}
	if vulnclass != "" {
		payload["vulnclass"] = vulnclass
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`UPDATE exploration_nodes SET payload=$1 WHERE id=$2 AND exploration_id=$3 AND kind='goal'`, string(raw), id, s.expID)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("goal not found")
	}
	return nil
}

// DeleteGoal deletes one goal node from this exploration.
func (s *ExplorationStore) DeleteGoal(id int64) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, id, s.expID)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("goal not found")
	}
	return nil
}

// ResetRunningIntents moves all running intents in this exploration back to open.
func (s *ExplorationStore) ResetRunningIntents() (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL
WHERE exploration_id=$1 AND kind='intent' AND state='running'`, s.expID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ReopenIntent moves one blocked, exhausted, or stopped intent back to open.
func (s *ExplorationStore) ReopenIntent(id int64) (bool, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`UPDATE exploration_nodes
SET state='open', completed_at=NULL, blocked_reason=NULL
WHERE id=$1 AND exploration_id=$2 AND kind='intent'
  AND state IN ('blocked','exhausted','stopped')`, id, s.expID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ReopenBlockedIntents moves all blocked intents in this exploration back to open.
func (s *ExplorationStore) ReopenBlockedIntents() (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL
WHERE exploration_id=$1 AND kind='intent' AND state='blocked'`, s.expID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func isTerminalIntentState(state string) bool {
	return state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
}

// SetIntentState updates the state of one intent node.
func (s *ExplorationStore) SetIntentState(id int64, state string) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	terminal := isTerminalIntentState(state)
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	_, err := s.db.execBG(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $4 THEN now() ELSE NULL END
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, state, id, s.expID, terminal)
	return err
}

// CompareAndSetIntentState updates one intent state only when its current state matches expected.
func (s *ExplorationStore) CompareAndSetIntentState(id int64, expected, state string) (bool, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	terminal := isTerminalIntentState(state)
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $5 THEN now() ELSE NULL END
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4`, state, id, s.expID, expected, terminal)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// IntentCleanup counts the exploration records deleted when CancelIntent cancels one intent.
type IntentCleanup struct {
	Intents    int64 `json:"intents"`
	Facts      int64 `json:"facts"`
	Findings   int64 `json:"findings"`
	Activities int64 `json:"activities"`
}

// SoftDeleteIntent marks an open, running, or paused intent as deleted and removes its side sessions.
func (s *ExplorationStore) SoftDeleteIntent(id int64, reason string) (string, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return "", err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)

	var state string
	var rawPayload []byte
	if err := s.db.txQueryRow(tx, `SELECT state, payload FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(&state, &rawPayload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("intent not found")
		}
		return "", err
	}
	if state != "running" && state != "paused" && state != "open" {
		return "", fmt.Errorf("%w: intent state %s cannot be deleted", ErrIntentStateConflict, state)
	}
	if _, err := s.db.txExec(tx, `UPDATE exploration_nodes
		SET state='deleted', delete_reason=$3, blocked_reason=NULL,
		    content_version=content_version+1, completed_at=now()
		WHERE id=$1 AND exploration_id=$2`, id, s.expID, reason); err != nil {
		return "", err
	}
	if _, err := s.db.txExec(tx, `DELETE FROM side_question_sessions WHERE intent_id=$1`, id); err != nil {
		return "", err
	}
	return extractPayloadSummary(rawPayload), tx.Commit()
}

func extractPayloadSummary(raw []byte) string {
	var p map[string]any
	if json.Unmarshal(raw, &p) != nil {
		return ""
	}
	summary, ok := p["summary"].(string)
	if !ok {
		return ""
	}
	return summary
}

type cancelGraph struct {
	kind      map[int64]string
	protected map[int64]bool
	parentsOf map[int64][]int64
	downOf    map[int64][]int64
}

func loadCancelGraph(ctx context.Context, tx *sql.Tx, expID int64) (g cancelGraph, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	g = cancelGraph{
		kind:      map[int64]string{},
		protected: map[int64]bool{},
		parentsOf: map[int64][]int64{},
		downOf:    map[int64][]int64{},
	}
	if err := loadCancelGraphNodes(ctx, tx, expID, &g); err != nil {
		return g, err
	}
	if err := loadCancelGraphEdges(ctx, tx, expID, &g); err != nil {
		return g, err
	}
	return g, nil
}

func loadCancelGraphNodes(ctx context.Context, tx *sql.Tx, expID int64, g *cancelGraph) (err error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(g != nil, "cancel graph must not be nil")
	rows, err := queryTx(ctx, tx, `SELECT id, kind, state FROM exploration_nodes WHERE exploration_id=$1`, expID)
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
		var nid int64
		var k, st string
		if err := rows.Scan(&nid, &k, &st); err != nil {
			return err
		}
		g.kind[nid] = k
		if k == KindGoal || (k == KindFact && st == StateOrigin) {
			g.protected[nid] = true
		}
	}
	return rows.Err()
}

func loadCancelGraphEdges(ctx context.Context, tx *sql.Tx, expID int64, g *cancelGraph) (err error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(g != nil, "cancel graph must not be nil")
	rows, err := queryTx(ctx, tx, `SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1`, expID)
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
		var src, dst int64
		var rel string
		if err := rows.Scan(&src, &rel, &dst); err != nil {
			return err
		}
		g.parentsOf[dst] = append(g.parentsOf[dst], src)
		if rel == RelYields || rel == RelDerivedFrom {
			g.downOf[src] = append(g.downOf[src], dst)
		}
	}
	return rows.Err()
}

func computeExclusiveDeleteSet(rootID int64, g cancelGraph) map[int64]bool {
	del := map[int64]bool{rootID: true}
	maxSteps := len(g.kind)
	changed := true
	for step := 0; changed && step < maxSteps; step++ {
		changed = expandExclusiveDeleteStep(del, g)
	}
	return del
}

func expandExclusiveDeleteStep(del map[int64]bool, g cancelGraph) bool {
	changed := false
	for src := range del {
		for _, dst := range g.downOf[src] {
			if del[dst] || g.protected[dst] {
				continue
			}
			if allParentsDeleted(g.parentsOf[dst], del) {
				del[dst] = true
				changed = true
			}
		}
	}
	return changed
}

func allParentsDeleted(parents []int64, del map[int64]bool) bool {
	for _, p := range parents {
		if !del[p] {
			return false
		}
	}
	return true
}

func rollupAndCleanCancelledIntent(ctx context.Context, tx *sql.Tx, expID, iid int64) (int64, error) {
	assert.That(tx != nil, "transaction must not be nil")
	tokenBuckets, err := intentTokenRollup(ctx, tx, expID, iid)
	if err != nil {
		return 0, err
	}
	res, err := execTx(ctx, tx, `DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, expID, iid)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	activities, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	for _, bucket := range tokenBuckets {
		if err := insertTokenRollupRow(ctx, tx, expID, iid, bucket); err != nil {
			return 0, err
		}
	}
	if _, err := execTx(ctx, tx, `DELETE FROM side_question_sessions WHERE intent_id=$1`, iid); err != nil {
		return 0, err
	}
	return activities, nil
}

func insertTokenRollupRow(ctx context.Context, tx *sql.Tx, expID, iid int64, bucket tokenUsageBucket) error {
	assert.That(tx != nil, "transaction must not be nil")
	metadata, err := json.Marshal(map[string]any{
		"cancelled_intent_id": iid,
		"token_day":           bucket.Day.Format(time.DateOnly),
		"token_rollup":        true,
	})
	if err != nil {
		return err
	}
	_, err = execTx(ctx, tx, `INSERT INTO activity(
		exploration_id, worker, kind, summary, metadata,
		input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
		VALUES ($1,'token-ledger','result',$2,$3,$4,$5,$6,$7,$8)`,
		expID, fmt.Sprintf("Token usage of cancelled intent #%d", iid), metadata,
		bucket.Usage.InputTokens, bucket.Usage.OutputTokens,
		bucket.Usage.CacheReadTokens, bucket.Usage.CacheWriteTokens, bucket.Day)
	return err
}

// CancelIntent deletes an intent and its exclusive descendant nodes in one transaction.
func (s *ExplorationStore) CancelIntent(id int64) (IntentCleanup, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	var out IntentCleanup
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return out, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)

	if lockErr := lockIntentRow(s.db.reqCtx, tx, id, s.expID); lockErr != nil {
		return out, lockErr
	}
	graph, err := loadCancelGraph(s.db.reqCtx, tx, s.expID)
	if err != nil {
		return out, err
	}
	ids, intentIDs, findingIDs := classifyDeleteSet(computeExclusiveDeleteSet(id, graph), graph.kind, &out)
	for _, iid := range intentIDs {
		removedActs, cleanErr := rollupAndCleanCancelledIntent(s.db.reqCtx, tx, s.expID, iid)
		if cleanErr != nil {
			return out, cleanErr
		}
		out.Activities += removedActs
	}
	if delErr := deleteCancelledNodes(s.db.reqCtx, tx, s.expID, findingIDs, ids); delErr != nil {
		return out, delErr
	}
	return out, tx.Commit()
}

func lockIntentRow(ctx context.Context, tx *sql.Tx, id, expID int64) error {
	assert.That(tx != nil, "transaction must not be nil")
	var exists int
	err := queryRowTx(ctx, tx, `SELECT 1 FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, expID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("intent not found")
	}
	return err
}

func classifyDeleteSet(del map[int64]bool, kind map[int64]string, out *IntentCleanup) (ids, intentIDs, findingIDs []int64) {
	assert.That(out != nil, "cleanup summary pointer must not be nil")
	for nid := range del {
		ids = append(ids, nid)
		switch kind[nid] {
		case KindIntent:
			intentIDs = append(intentIDs, nid)
			out.Intents++
		case KindFact:
			out.Facts++
		case KindFinding:
			findingIDs = append(findingIDs, nid)
			out.Findings++
		}
	}
	return ids, intentIDs, findingIDs
}

func deleteCancelledNodes(ctx context.Context, tx *sql.Tx, expID int64, findingIDs, ids []int64) error {
	assert.That(tx != nil, "transaction must not be nil")
	for _, fid := range findingIDs {
		if _, err := execTx(ctx, tx, `DELETE FROM findings WHERE node_id=$1`, fid); err != nil {
			return err
		}
	}
	var removed int64
	for _, nid := range ids {
		res, err := execTx(ctx, tx, `DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, nid, expID)
		if err != nil {
			return err
		}
		assert.That(res != nil, "SQL result must not be nil")
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		removed += n
	}
	if removed != int64(len(ids)) {
		return fmt.Errorf("intent cleanup changed concurrently")
	}
	return nil
}

type tokenUsageBucket struct {
	Day   time.Time
	Usage TokenUsage
}

type tokenRollupState struct {
	byDay      map[time.Time]TokenUsage
	pending    TokenUsage
	pendingAt  time.Time
	hasPending bool
}

func (st *tokenRollupState) record(at time.Time, usage TokenUsage) {
	if usage.InputTokens == 0 && usage.OutputTokens == 0 &&
		usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	utc := at.UTC()
	day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
	total := st.byDay[day]
	total.add(usage)
	st.byDay[day] = total
}

func (st *tokenRollupState) consume(kind string, input, output, read, write sql.NullInt64, createdAt time.Time) {
	current := TokenUsage{
		InputTokens:      int(input.Int64),
		OutputTokens:     int(output.Int64),
		CacheReadTokens:  int(read.Int64),
		CacheWriteTokens: int(write.Int64),
	}
	hasCurrent := input.Valid || output.Valid || read.Valid || write.Valid
	if kind == "usage" {
		if hasCurrent {
			st.pending, st.pendingAt, st.hasPending = current, createdAt, true
		}
		return
	}
	if hasCurrent {
		st.fillMissingFromPending(&current, input.Valid, output.Valid, read.Valid, write.Valid)
		st.record(createdAt, current)
	} else if st.hasPending {
		st.record(createdAt, st.pending)
	}
	st.pending, st.pendingAt, st.hasPending = TokenUsage{}, time.Time{}, false
}

func (st *tokenRollupState) fillMissingFromPending(current *TokenUsage, hasIn, hasOut, hasRead, hasWrite bool) {
	if !st.hasPending {
		return
	}
	if !hasIn {
		current.InputTokens = st.pending.InputTokens
	}
	if !hasOut {
		current.OutputTokens = st.pending.OutputTokens
	}
	if !hasRead {
		current.CacheReadTokens = st.pending.CacheReadTokens
	}
	if !hasWrite {
		current.CacheWriteTokens = st.pending.CacheWriteTokens
	}
}

func intentTokenRollup(ctx context.Context, tx *sql.Tx, explorationID, intentID int64) (buckets []tokenUsageBucket, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := queryTx(ctx, tx, `SELECT kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
		FROM activity
		WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('usage','result')
		ORDER BY id`, explorationID, intentID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	st := tokenRollupState{byDay: make(map[time.Time]TokenUsage)}
	for rows.Next() {
		var kind string
		var input, output, read, write sql.NullInt64
		var createdAt time.Time
		if err := rows.Scan(&kind, &input, &output, &read, &write, &createdAt); err != nil {
			return nil, err
		}
		st.consume(kind, input, output, read, write, createdAt)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if st.hasPending {
		st.record(st.pendingAt, st.pending)
	}

	buckets = make([]tokenUsageBucket, 0, len(st.byDay))
	for day, usage := range st.byDay {
		buckets = append(buckets, tokenUsageBucket{Day: day, Usage: usage})
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Day.Before(buckets[j].Day) })
	return buckets, nil
}

const nodeCols = `id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), COALESCE(blocked_reason,''), COALESCE(delete_reason,''), created_at`

func scanNode(sc interface{ Scan(...any) error }) (*Node, error) {
	assert.That(sc != nil, "row scanner must not be nil")
	var n Node
	var payload []byte
	if err := sc.Scan(&n.ID, &n.Kind, &payload, &n.Priority, &n.State, &n.Origin, &n.Owner, &n.BlockedReason, &n.DeleteReason, &n.CreatedAt); err != nil {
		return nil, err
	}
	n.Payload = json.RawMessage(payload)
	return &n, nil
}

func scanNodes(rows *sql.Rows) ([]*Node, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListByKind returns nodes of one kind in newest-first order.
func (s *ExplorationStore) ListByKind(kind string, limit int) (nodes []*Node, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 500
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 ORDER BY id DESC LIMIT $3`, s.expID, kind, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanNodes(rows)
}

// ListByKindPage returns one newest-first page of nodes of one kind.
func (s *ExplorationStore) ListByKindPage(kind string, before int64, limit int) (nodes []*Node, hasMore bool, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 300
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)
ORDER BY id DESC LIMIT $4`, s.expID, kind, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	nodes, err = scanNodes(rows)
	if err != nil {
		return nil, false, err
	}
	hasMore = len(nodes) > limit
	if hasMore {
		nodes = nodes[:limit]
	}
	return nodes, hasMore, nil
}

func (s *ExplorationStore) listByKindPageFiltered(kind string, before int64, limit int, q string) (nodes []*Node, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	where := `exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)`
	args := []any{s.expID, kind, before}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(` AND payload->>'summary' ILIKE $%d`, len(args))
	}
	args = append(args, limit+1)
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE `+where+` ORDER BY id DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanNodes(rows)
}

func (s *ExplorationStore) countByKindFiltered(kind, q string) (int, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	where := `exploration_id=$1 AND kind=$2`
	args := []any{s.expID, kind}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(` AND payload->>'summary' ILIKE $%d`, len(args))
	}
	var n int
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT COUNT(*) FROM exploration_nodes WHERE `+where, args...).Scan(&n)
	return n, err
}

// CountFinishedIntents returns the count of done, blocked, and exhausted intents.
func (s *ExplorationStore) CountFinishedIntents() (int, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var n int
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','blocked','exhausted')`, s.expID).Scan(&n)
	return n, err
}

// CountOpenIntents returns the count of open intents in this exploration.
func (s *ExplorationStore) CountOpenIntents() (int, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var n int
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID).Scan(&n)
	return n, err
}

// GetNode returns one node by ID, or nil if it does not exist.
func (s *ExplorationStore) GetNode(id int64) (*Node, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	n, err := scanNode(s.db.queryRowBG(`SELECT `+nodeCols+` FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, id, s.expID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return n, err
}

// Nodes returns exploration nodes in ID order from lowest to highest.
func (s *ExplorationStore) Nodes(limit int) (nodes []*Node, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 2000
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanNodes(rows)
}

// NodeFilter holds filter options for NodesPage.
type NodeFilter struct {
	Kinds  []string
	States []string
	Query  string
	Asc    bool
}

func appendStringInClause(conds []string, args []any, column string, values []string) (outConds []string, outArgs []any) {
	if len(values) == 0 {
		return conds, args
	}
	assert.That(len(values) > 0, "values must not be empty")
	marks := make([]string, 0, len(values))
	for _, v := range values {
		args = append(args, v)
		marks = append(marks, "$"+strconv.Itoa(len(args)))
	}
	conds = append(conds, column+" IN ("+strings.Join(marks, ",")+")")
	return conds, args
}

func buildNodeFilterWhere(expID int64, f NodeFilter) (where string, args []any) {
	conds := []string{"exploration_id=$1"}
	args = []any{expID}
	conds, args = appendStringInClause(conds, args, "kind", f.Kinds)
	conds, args = appendStringInClause(conds, args, "state", f.States)
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+q+"%")
		mark := "$" + strconv.Itoa(len(args))
		ors := []string{"payload::text ILIKE " + mark, "COALESCE(origin,'') ILIKE " + mark}
		if idStr := strings.TrimPrefix(q, "#"); idStr != "" {
			if id, err := strconv.ParseInt(idStr, 10, 64); err == nil {
				args = append(args, id)
				ors = append(ors, "id = $"+strconv.Itoa(len(args)))
			}
		}
		conds = append(conds, "("+strings.Join(ors, " OR ")+")")
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// NodesPage returns one 1-based page of filtered nodes and the total match count.
func (s *ExplorationStore) NodesPage(f NodeFilter, page, size int) (nodes []*Node, total int, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if page < 1 {
		page = 1
	}
	assert.That(page >= 1, "page number must be at least 1")
	if size <= 0 {
		size = 20
	}
	assert.That(size > 0, "page size must be positive")
	if size > 200 {
		size = 200
	}
	where, args := buildNodeFilterWhere(s.expID, f)
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	if countErr := s.db.queryRowBG(`SELECT COUNT(*) FROM exploration_nodes`+where, args...).Scan(&total); countErr != nil {
		return nil, 0, countErr
	}
	order := "DESC"
	if f.Asc {
		order = "ASC"
	}
	args = append(args, size, (page-1)*size)
	rows, err := s.db.queryBG(`SELECT `+nodeCols+` FROM exploration_nodes`+where+
		` ORDER BY id `+order+
		` LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	nodes, err = scanNodes(rows)
	if err != nil {
		return nil, 0, err
	}
	return nodes, total, nil
}

// NodesByIDs returns the requested nodes of this exploration ordered by ID.
func (s *ExplorationStore) NodesByIDs(ids []int64) (nodes []*Node, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if len(ids) == 0 {
		return nil, nil
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	args := make([]any, 0, len(ids)+1)
	args = append(args, s.expID)
	marks := make([]string, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
		marks = append(marks, "$"+strconv.Itoa(len(args)))
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND id IN (`+strings.Join(marks, ",")+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanNodes(rows)
}

// Edge is one directed row from exploration_edges.
type Edge struct {
	From int64
	Rel  string
	To   int64
}

func scanEdges(rows *sql.Rows) ([]Edge, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	var out []Edge
	for rows.Next() {
		var e Edge
		if err := rows.Scan(&e.From, &e.Rel, &e.To); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EdgesTouching returns every edge with at least one endpoint in ids.
func (s *ExplorationStore) EdgesTouching(ids []int64) (edges []Edge, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if len(ids) == 0 {
		return nil, nil
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	args := make([]any, 0, len(ids)+1)
	args = append(args, s.expID)
	marks := make([]string, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
		marks = append(marks, "$"+strconv.Itoa(len(args)))
	}
	list := strings.Join(marks, ",")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT src_id, rel, dst_id FROM exploration_edges
WHERE exploration_id=$1 AND (src_id IN (`+list+`) OR dst_id IN (`+list+`))`, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanEdges(rows)
}

// Edges returns exploration edges up to limit.
func (s *ExplorationStore) Edges(limit int) (edges []Edge, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 5000
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1 LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanEdges(rows)
}

// FactsYielded returns the IDs of fact nodes produced by one intent in oldest-first ID order.
func (s *ExplorationStore) FactsYielded(intentID int64) (ids []int64, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT n.id
		FROM exploration_edges e
		JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
		WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel=$3 AND n.kind=$4
		ORDER BY n.id`, s.expID, intentID, RelYields, KindFact)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInt64Column(rows)
}

// FindingLineage returns the ancestor nodes and internal edges that lead to nodeID.
func (s *ExplorationStore) FindingLineage(nodeID int64) (nodes []*Node, edges []Edge, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	nodes, err = s.loadAncestorNodes(nodeID)
	if err != nil || len(nodes) == 0 {
		return nodes, nil, err
	}
	edges, err = s.loadAncestorEdges(nodeID)
	if err != nil {
		return nil, nil, err
	}
	return nodes, edges, nil
}

func (s *ExplorationStore) loadAncestorNodes(nodeID int64) (nodes []*Node, err error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.db != nil, "exploration store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
WITH RECURSIVE anc(id) AS (
    SELECT $2::bigint
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = $1
)
SELECT `+nodeCols+`
FROM exploration_nodes
WHERE exploration_id = $1 AND id IN (SELECT id FROM anc)
ORDER BY id`, s.expID, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanNodes(rows)
}

func (s *ExplorationStore) loadAncestorEdges(nodeID int64) (edges []Edge, err error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.db != nil, "exploration store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
WITH RECURSIVE anc(id) AS (
    SELECT $2::bigint
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = $1
)
SELECT src_id, rel, dst_id
FROM exploration_edges
WHERE exploration_id = $1
  AND src_id IN (SELECT id FROM anc)
  AND dst_id IN (SELECT id FROM anc)`, s.expID, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanEdges(rows)
}

func scanInt64PairMap(rows *sql.Rows) (map[int64]int64, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := map[int64]int64{}
	for rows.Next() {
		var k, v int64
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// FindingIntents maps each finding node ID to the source intent node ID.
func (s *ExplorationStore) FindingIntents() (out map[int64]int64, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
WHERE e.exploration_id=$1 AND e.rel=$2 AND n.kind='finding'`, s.expID, RelYields)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInt64PairMap(rows)
}

// FindingIntentsTerminal maps each finding node ID to the source terminal intent node ID.
func (s *ExplorationStore) FindingIntentsTerminal() (out map[int64]int64, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT e.dst_id, e.src_id
	FROM exploration_edges e
	JOIN exploration_nodes finding ON finding.id=e.dst_id AND finding.exploration_id=e.exploration_id
	JOIN exploration_nodes intent ON intent.id=e.src_id AND intent.exploration_id=e.exploration_id
	WHERE e.exploration_id=$1 AND e.rel=$2 AND finding.kind='finding'
	  AND intent.kind='intent' AND intent.state IN ('done','blocked','exhausted','stopped')`, s.expID, RelYields)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanInt64PairMap(rows)
}

// Frontier returns open intents sorted by highest priority first and lowest ID first.
func (s *ExplorationStore) Frontier(limit int) (nodes []*Node, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	if limit <= 0 {
		limit = 50
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open'
ORDER BY priority DESC, id ASC LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanNodes(rows)
}

// HasActiveIntent reports if this exploration has an open or running intent.
func (s *ExplorationStore) HasActiveIntent() (bool, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var exists bool
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running'))`, s.expID).Scan(&exists)
	return exists, err
}

// IntentsEndedSinceLastFinding returns the number of intents of this
// exploration that ended after the newest finding of its task. With no finding,
// it counts each intent that ended. An intent that the user deleted does not count.
func (s *ExplorationStore) IntentsEndedSinceLastFinding() (int, error) {
	assert.That(s != nil && s.db != nil && s.db.DB != nil, "store and its DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var n int
	err := s.db.queryRowBG(`
SELECT count(*) FROM exploration_nodes n
WHERE n.exploration_id = $1 AND n.kind = 'intent'
  AND n.state IN ('done','blocked','exhausted','stopped')
  AND n.completed_at > COALESCE(
        (SELECT max(f.created_at) FROM findings f JOIN tasks t ON t.id = f.task_id
          WHERE t.exploration_id = $1),
        '-infinity'::timestamptz)`, s.expID).Scan(&n)
	assert.That(err != nil || n >= 0, "a count is not negative")
	return n, err
}

// HasOpenGoal reports if this exploration has an open goal node.
func (s *ExplorationStore) HasOpenGoal() (bool, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var exists bool
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='goal' AND state='open')`, s.expID).Scan(&exists)
	return exists, err
}

// ClaimIntent moves one open intent to running and assigns its owner.
func (s *ExplorationStore) ClaimIntent(id int64, owner string) (bool, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`UPDATE exploration_nodes SET state='running', owner=$1
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='open'`, owner, id, s.expID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// Stats returns exploration node counts grouped by kind.
func (s *ExplorationStore) Stats() (out map[string]int, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`SELECT kind, count(*) FROM exploration_nodes WHERE exploration_id=$1 GROUP BY kind`, s.expID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[string]int{}
	for rows.Next() {
		var k string
		var c int
		if err := rows.Scan(&k, &c); err != nil {
			return nil, err
		}
		out[k] = c
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// AssetRef is a compact exploration node anchored to one asset.
type AssetRef struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID int64  `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

func extractAssetRefSummary(payload []byte) string {
	var p map[string]any
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	for _, k := range []string{"summary", "text"} {
		if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// AssetRefs returns intent, fact, and finding nodes anchored to assetID.
func (s *ExplorationStore) AssetRefs(assetID int64) (out []AssetRef, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if assetID <= 0 {
		return []AssetRef{}, nil
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
SELECT en.id, en.kind, en.state, en.payload
FROM exploration_anchors ea
JOIN exploration_nodes en ON en.id = ea.node_id
WHERE ea.asset_id = $1 AND en.exploration_id = $2 AND en.kind IN ('intent','fact','finding')
ORDER BY en.id DESC`, assetID, s.expID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []AssetRef{}
	for rows.Next() {
		var r AssetRef
		var payload []byte
		if err := rows.Scan(&r.ID, &r.Kind, &r.State, &payload); err != nil {
			return nil, err
		}
		r.Summary = extractAssetRefSummary(payload)
		out = append(out, r)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// AddStandaloneFinding inserts a row into the standalone findings table.
func (s *ExplorationStore) AddStandaloneFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	return s.db.AddFinding(taskID, nodeID, vulnclass, name, severity, summary, evidence, worker, assetIDs)
}
