package db

import (
	"database/sql"
	"errors"
	"sort"

	"github.com/infrashift/lantern/internal/assert"
)

// DirectSourceStore pairs one directly linked source task with its exploration store.
type DirectSourceStore struct {
	Task  TaskSource
	Store *ExplorationStore
}

// DirectSourceStores returns live direct source stores for this exploration.
func (s *ExplorationStore) DirectSourceStores() (out []DirectSourceStore, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
SELECT source.id, source.exploration_id, source.description, source.goal, source.status
FROM tasks owner
JOIN task_relations relation ON relation.task_id=owner.id
JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
WHERE owner.exploration_id=$1 AND owner.deleted_at IS NULL
ORDER BY relation.created_at, source.id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []DirectSourceStore{}
	for rows.Next() {
		var source TaskSource
		if scanErr := rows.Scan(&source.TaskID, &source.ExplorationID, &source.Description, &source.Goal, &source.Status); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, DirectSourceStore{Task: source, Store: s.db.Exploration(source.ExplorationID)})
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// TaskID returns the live task ID bound to this exploration, or 0 when unbound.
func (s *ExplorationStore) TaskID() (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	var id int64
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL`, s.expID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return id, nil
}

func markInheritedNode(n *Node, taskID int64) *Node {
	if n == nil {
		return nil
	}
	n.SourceTaskID = taskID
	n.Inherited = true
	return n
}

func markInheritedActivities(in []Activity, taskID int64) []Activity {
	for i := range in {
		in[i].SourceTaskID = taskID
		in[i].Inherited = true
	}
	return in
}

func inheritedIntentTerminal(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// ListByKindWithSources returns local nodes followed by direct source nodes of kind.
func (s *ExplorationStore) ListByKindWithSources(kind string, limit int) ([]*Node, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	out, err := s.ListByKind(kind, limit)
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(kind, limit)
		if listErr != nil {
			return nil, listErr
		}
		for _, node := range nodes {
			if kind == KindIntent && !inheritedIntentTerminal(node.State) {
				continue
			}
			out = append(out, markInheritedNode(node, source.Task.TaskID))
		}
	}
	return out, nil
}

// ListByKindPageWithSources returns one newest-first node page across local and source stores.
func (s *ExplorationStore) ListByKindPageWithSources(kind string, before int64, limit int, q string) (nodes []*Node, hasMore bool, total int, err error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if limit <= 0 {
		limit = 20
	}
	assert.That(limit > 0, "query limit must be positive")
	merged, err := s.listByKindPageFiltered(kind, before, limit, q)
	if err != nil {
		return nil, false, 0, err
	}
	total, err = s.countByKindFiltered(kind, q)
	if err != nil {
		return nil, false, 0, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, false, 0, err
	}
	for _, source := range sources {
		page, pageErr := source.Store.listByKindPageFiltered(kind, before, limit, q)
		if pageErr != nil {
			return nil, false, 0, pageErr
		}
		for _, n := range page {
			merged = append(merged, markInheritedNode(n, source.Task.TaskID))
		}
		cnt, countErr := source.Store.countByKindFiltered(kind, q)
		if countErr != nil {
			return nil, false, 0, countErr
		}
		total += cnt
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].ID > merged[j].ID })
	hasMore = len(merged) > limit
	if hasMore {
		merged = merged[:limit]
	}
	return merged, hasMore, total, nil
}

// GetNodeWithSources returns a node from this exploration or one of its direct sources.
func (s *ExplorationStore) GetNodeWithSources(id int64) (*Node, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	node, err := s.GetNode(id)
	if err != nil || node != nil {
		return node, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		node, err = source.Store.GetNode(id)
		if err != nil {
			return nil, err
		}
		if node != nil {
			if node.Kind == KindIntent && !inheritedIntentTerminal(node.State) {
				continue
			}
			return markInheritedNode(node, source.Task.TaskID), nil
		}
	}
	return nil, nil
}

// FindingIntentsWithSources combines finding-to-intent maps from local and source stores.
func (s *ExplorationStore) FindingIntentsWithSources() (map[int64]int64, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	out, err := s.FindingIntents()
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		items, srcErr := source.Store.FindingIntentsTerminal()
		if srcErr != nil {
			return nil, srcErr
		}
		for findingID, intentID := range items {
			out[findingID] = intentID
		}
	}
	return out, nil
}

// ActivityTraceWithSources returns one worker trace from local or terminal source intents.
func (s *ExplorationStore) ActivityTraceWithSources(nodeID int64, limit int) ([]Activity, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	acts, err := s.ActivityTrace(nodeID, limit)
	if err != nil || len(acts) > 0 {
		return acts, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		node, nodeErr := source.Store.GetNode(nodeID)
		if nodeErr != nil {
			return nil, nodeErr
		}
		if node == nil || node.Kind != KindIntent {
			continue
		}
		acts, err = source.Store.ActivityTraceForTerminalIntent(nodeID, limit)
		if err != nil {
			return nil, err
		}
		if len(acts) > 0 {
			return markInheritedActivities(acts, source.Task.TaskID), nil
		}
	}
	return []Activity{}, nil
}

// ActivityListWithSources returns incremental worker steps from local or terminal source intents.
func (s *ExplorationStore) ActivityListWithSources(nodeID, sinceID int64, limit int) ([]Activity, int64, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	node, err := s.GetNode(nodeID)
	if err != nil {
		return nil, sinceID, err
	}
	if node != nil {
		return s.ActivityList(&nodeID, sinceID, limit)
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, sinceID, err
	}
	for _, source := range sources {
		node, err = source.Store.GetNode(nodeID)
		if err != nil {
			return nil, sinceID, err
		}
		if node == nil || node.Kind != KindIntent {
			continue
		}
		acts, cursor, listErr := source.Store.ActivityListForTerminalIntent(nodeID, sinceID, limit)
		if listErr != nil {
			return nil, sinceID, listErr
		}
		return markInheritedActivities(acts, source.Task.TaskID), cursor, nil
	}
	return []Activity{}, sinceID, nil
}

// ActivityDetailWithSources returns full step detail from local or terminal source intents.
func (s *ExplorationStore) ActivityDetailWithSources(id int64) (string, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	detail, err := s.ActivityDetail(id)
	if err != nil || detail != "" {
		return detail, err
	}
	acts, err := s.ActivityByIDsWithSources([]int64{id})
	if err != nil || len(acts) == 0 {
		return "", err
	}
	return acts[0].Detail, nil
}

// ActivityTraceSearchWithSources searches one intent trace across local and direct sources.
func (s *ExplorationStore) ActivityTraceSearchWithSources(nodeID int64, q string, limit int) ([]Activity, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	acts, err := s.ActivityTraceSearch(&nodeID, q, limit)
	if err != nil || len(acts) > 0 {
		return acts, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		node, nodeErr := source.Store.GetNode(nodeID)
		if nodeErr != nil {
			return nil, nodeErr
		}
		if node == nil || node.Kind != KindIntent {
			continue
		}
		acts, err = source.Store.ActivityTraceSearchForTerminalIntent(nodeID, q, limit)
		if err != nil {
			return nil, err
		}
		if len(acts) > 0 {
			return markInheritedActivities(acts, source.Task.TaskID), nil
		}
	}
	return []Activity{}, nil
}

// ActivityTraceSearchAllWithSources searches local and direct-source worker traces.
func (s *ExplorationStore) ActivityTraceSearchAllWithSources(excludeNodeID int64, q string, limit int) ([]Activity, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if limit <= 0 {
		limit = 100
	}
	assert.That(limit > 0, "query limit must be positive")
	out, err := s.ActivityTraceSearchExcluding(excludeNodeID, q, limit)
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		acts, searchErr := source.Store.ActivityTraceSearchTerminalIntents(q, limit)
		if searchErr != nil {
			return nil, searchErr
		}
		out = append(out, markInheritedActivities(acts, source.Task.TaskID)...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ActivityByIDsWithSources loads step details from local and terminal direct-source rows.
func (s *ExplorationStore) ActivityByIDsWithSources(ids []int64) ([]Activity, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	out, err := s.ActivityByIDs(ids)
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		acts, loadErr := source.Store.ActivityByIDsForTerminalIntents(ids)
		if loadErr != nil {
			return nil, loadErr
		}
		out = append(out, markInheritedActivities(acts, source.Task.TaskID)...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// AssetRefsWithSources returns anchored nodes from this exploration and direct sources.
func (s *ExplorationStore) AssetRefsWithSources(assetID int64) ([]AssetRef, error) {
	assert.That(s != nil, "exploration store must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	out, err := s.AssetRefs(assetID)
	if err != nil {
		return nil, err
	}
	sources, err := s.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		refs, refErr := source.Store.AssetRefs(assetID)
		if refErr != nil {
			return nil, refErr
		}
		for i := range refs {
			if refs[i].Kind == KindIntent && !inheritedIntentTerminal(refs[i].State) {
				continue
			}
			refs[i].SourceTaskID = source.Task.TaskID
			refs[i].Inherited = true
			out = append(out, refs[i])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}
