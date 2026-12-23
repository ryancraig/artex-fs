package db

import (
	"database/sql"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// SkillUsage holds one recorded skill load row.
type SkillUsage struct {
	Skill         string `json:"skill"`
	AgentKey      string `json:"agent_key"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	IntentID      int64  `json:"intent_id"`
	SessionID     string `json:"session_id"`
	ArgsLen       int    `json:"args_len"`
	Found         bool   `json:"found"`
}

// InsertSkillUsage inserts one skill usage row.
func (d *DB) InsertSkillUsage(u *SkillUsage) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(u != nil, "u must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`
INSERT INTO skill_usage(skill, agent_key, task_id, exploration_id, intent_id, session_id, args_len, found)
VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''), $7, $8)`,
		u.Skill, u.AgentKey, nullIfZero(u.TaskID), nullIfZero(u.ExplorationID),
		nullIfZero(u.IntentID), u.SessionID, u.ArgsLen, u.Found)
	return err
}

func nullIfZero(v int64) any {
	if v > 0 {
		return v
	}
	return nil
}

// SkillStat holds summed usage counts for one skill.
type SkillStat struct {
	Skill    string     `json:"skill"`
	Calls    int        `json:"calls"`
	Tasks    int        `json:"tasks"`
	Agents   []string   `json:"agents"`
	LastUsed *time.Time `json:"last_used"`
}

func scanSkillStatRows(rows *sql.Rows, withTasks bool) ([]SkillStat, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := []SkillStat{}
	for rows.Next() {
		var s SkillStat
		var agents string
		var lastUsed sql.NullTime
		var err error
		if withTasks {
			err = rows.Scan(&s.Skill, &s.Calls, &s.Tasks, &agents, &lastUsed)
		} else {
			err = rows.Scan(&s.Skill, &s.Calls, &agents, &lastUsed)
		}
		if err != nil {
			return nil, err
		}
		s.Agents = []string{}
		if agents != "" {
			s.Agents = strings.Split(agents, ",")
		}
		s.LastUsed = nullTimePtr(lastUsed)
		out = append(out, s)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

func (d *DB) queryLiveSkillStats(found bool) (out []SkillStat, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var rows *sql.Rows
	if found {
		rows, err = d.queryBG(`
SELECT skill, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents,
       MAX(ts) AS last_used
FROM skill_usage
WHERE found
GROUP BY skill
ORDER BY COUNT(*) DESC, skill`)
	} else {
		rows, err = d.queryBG(`
SELECT skill, COUNT(*) AS calls,
       COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents,
       MAX(ts) AS last_used
FROM skill_usage
WHERE NOT found
GROUP BY skill
ORDER BY COUNT(*) DESC, skill`)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanSkillStatRows(rows, found)
}

// SkillStats returns summed counts for resolved skill loads, most used first.
func (d *DB) SkillStats() ([]SkillStat, error) {
	assert.That(d != nil, "DB must not be nil")
	out, err := d.queryLiveSkillStats(true)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	return mergeArchivedSkillStats(out, archived, false), nil
}

// MissingSkillStats returns requested skill names that were not found, up to limit.
func (d *DB) MissingSkillStats(limit int) ([]SkillStat, error) {
	assert.That(d != nil, "DB must not be nil")
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	assert.That(limit > 0, "query limit must be positive")
	out, err := d.queryLiveSkillStats(false)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	out = mergeArchivedSkillStats(out, archived, true)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// SkillCall holds one recent load record for a skill.
type SkillCall struct {
	TS        time.Time `json:"ts"`
	AgentKey  string    `json:"agent_key"`
	TaskID    int64     `json:"task_id"`
	SessionID string    `json:"session_id"`
	ArgsLen   int       `json:"args_len"`
}

// RecentSkillCalls returns the latest load rows for skill in newest-first order.
func (d *DB) RecentSkillCalls(skill string, limit int) (out []SkillCall, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	assert.That(limit > 0, "query limit must be positive")
	rows, err := d.queryBG(`
SELECT ts, COALESCE(agent_key,''), COALESCE(task_id,0), COALESCE(session_id,''), args_len
FROM skill_usage
WHERE skill = $1 AND found
ORDER BY ts DESC
LIMIT $2`, skill, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []SkillCall{}
	for rows.Next() {
		var c SkillCall
		if scanErr := rows.Scan(&c.TS, &c.AgentKey, &c.TaskID, &c.SessionID, &c.ArgsLen); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, c)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// SkillCallsByTask returns skill load counts for taskID, most used first.
func (d *DB) SkillCallsByTask(taskID int64) (out []SkillStat, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT skill, COUNT(*) AS calls, MAX(ts) AS last_used
FROM skill_usage
WHERE task_id = $1 AND found
GROUP BY skill
ORDER BY COUNT(*) DESC, skill`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []SkillStat{}
	for rows.Next() {
		var s SkillStat
		var lastUsed sql.NullTime
		if scanErr := rows.Scan(&s.Skill, &s.Calls, &lastUsed); scanErr != nil {
			return nil, scanErr
		}
		s.Agents = []string{}
		s.LastUsed = nullTimePtr(lastUsed)
		out = append(out, s)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}
