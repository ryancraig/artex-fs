package db

import "github.com/infrashift/lantern/internal/assert"

// ToolUsage records one catalog tool invocation without arguments or outputs.
type ToolUsage struct {
	ToolKey       string `json:"tool_key"`
	AgentKey      string `json:"agent_key"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	IntentID      int64  `json:"intent_id"`
	SessionID     string `json:"session_id"`
}

// InsertToolUsage appends one tool usage record.
func (d *DB) InsertToolUsage(u *ToolUsage) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(u != nil, "tool usage record must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`
INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id, intent_id, session_id)
VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''))`,
		u.ToolKey, u.AgentKey, nullIfZero(u.TaskID), nullIfZero(u.ExplorationID),
		nullIfZero(u.IntentID), u.SessionID)
	return err
}

// ToolUsageCounts returns total invocation counts by catalog tool key.
func (d *DB) ToolUsageCounts() (out map[string]int, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT tool_key, COUNT(*)
FROM tool_usage
GROUP BY tool_key`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[string]int{}
	for rows.Next() {
		var key string
		var calls int
		if scanErr := rows.Scan(&key, &calls); scanErr != nil {
			return nil, scanErr
		}
		out[key] = calls
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	for _, aggregate := range archived {
		for key, calls := range aggregate.Tools {
			out[key] += calls
		}
	}
	assert.That(out != nil, "tool usage counts map must not be nil")
	return out, nil
}
