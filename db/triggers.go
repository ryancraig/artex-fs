package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// AgentTrigger holds trigger conditions and messages for one custom agent.
type AgentTrigger struct {
	ID                 int64      `json:"id"`
	AgentKey           string     `json:"agent_key"`
	Enabled            bool       `json:"enabled"`
	IntervalSec        int        `json:"interval_sec"`
	OnFinding          bool       `json:"on_finding"`
	OnGoalMet          bool       `json:"on_goal_met"`
	OnTaskTimeout      bool       `json:"on_task_timeout"`
	OnToolCall         bool       `json:"on_tool_call"`
	OnTaskCreate       bool       `json:"on_task_create"`
	IntervalMessage    string     `json:"interval_message"`
	FindingMessage     string     `json:"finding_message"`
	GoalMessage        string     `json:"goal_message"`
	TaskTimeoutMessage string     `json:"task_timeout_message"`
	ToolCallMessage    string     `json:"tool_call_message"`
	TaskCreateMessage  string     `json:"task_create_message"`
	ToolNames          []string   `json:"tool_names"`
	LastFire           *time.Time `json:"last_fire,omitempty"`
}

const triggerCols = `id, agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names, last_fire`

func marshalToolNames(names []string) string {
	if len(names) == 0 {
		return ""
	}
	assert.That(len(names) > 0, "names must not be empty")
	b, err := json.Marshal(names)
	if err != nil {
		return ""
	}
	assert.That(len(b) > 0, "marshaled JSON must not be empty")
	return string(b)
}

func scanTrigger(sc interface{ Scan(...any) error }) (*AgentTrigger, error) {
	assert.That(sc != nil, "row scanner must not be nil")
	var t AgentTrigger
	var lf sql.NullTime
	var toolNames string
	if err := sc.Scan(&t.ID, &t.AgentKey, &t.Enabled, &t.IntervalSec, &t.OnFinding, &t.OnGoalMet, &t.OnTaskTimeout, &t.OnToolCall, &t.OnTaskCreate,
		&t.IntervalMessage, &t.FindingMessage, &t.GoalMessage, &t.TaskTimeoutMessage, &t.ToolCallMessage, &t.TaskCreateMessage, &toolNames, &lf); err != nil {
		return nil, err
	}
	t.ToolNames = []string{}
	if toolNames != "" {
		if err := json.Unmarshal([]byte(toolNames), &t.ToolNames); err != nil {
			log.Printf("[db] parse trigger tool_names id=%d: %v", t.ID, err)
		}
	}
	t.LastFire = nullTimePtr(lf)
	return &t, nil
}

// CreateTrigger inserts one agent trigger and returns the stored row.
func (d *DB) CreateTrigger(t *AgentTrigger) (*AgentTrigger, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(t != nil, "t must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	row := d.queryRowBG(`
INSERT INTO agent_triggers(agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+triggerCols,
		t.AgentKey, t.Enabled, t.IntervalSec, t.OnFinding, t.OnGoalMet, t.OnTaskTimeout, t.OnToolCall, t.OnTaskCreate,
		t.IntervalMessage, t.FindingMessage, t.GoalMessage, t.TaskTimeoutMessage, t.ToolCallMessage, t.TaskCreateMessage, marshalToolNames(t.ToolNames))
	return scanTrigger(row)
}

// UpdateTrigger updates all editable fields of one trigger.
func (d *DB) UpdateTrigger(t *AgentTrigger) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(t != nil, "t must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE agent_triggers SET enabled=$2, interval_sec=$3, on_finding=$4, on_goal_met=$5, on_task_timeout=$6, on_tool_call=$7, on_task_create=$8, interval_message=$9, finding_message=$10, goal_message=$11, task_timeout_message=$12, tool_call_message=$13, task_create_message=$14, tool_names=$15 WHERE id=$1`,
		t.ID, t.Enabled, t.IntervalSec, t.OnFinding, t.OnGoalMet, t.OnTaskTimeout, t.OnToolCall, t.OnTaskCreate,
		t.IntervalMessage, t.FindingMessage, t.GoalMessage, t.TaskTimeoutMessage, t.ToolCallMessage, t.TaskCreateMessage, marshalToolNames(t.ToolNames))
	return err
}

// DeleteTrigger deletes one trigger by ID.
func (d *DB) DeleteTrigger(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM agent_triggers WHERE id=$1`, id)
	return err
}

// ListTriggersFor returns all triggers for agentKey.
func (d *DB) ListTriggersFor(agentKey string) ([]*AgentTrigger, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.queryTriggers(`SELECT `+triggerCols+` FROM agent_triggers WHERE agent_key=$1 ORDER BY id`, agentKey)
}

// ListEnabledTriggers returns all enabled triggers ordered by ID.
func (d *DB) ListEnabledTriggers() ([]*AgentTrigger, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.queryTriggers(`SELECT ` + triggerCols + ` FROM agent_triggers WHERE enabled ORDER BY id`)
}

func (d *DB) queryTriggers(q string, args ...any) (out []*AgentTrigger, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(q, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []*AgentTrigger{}
	for rows.Next() {
		t, scanErr := scanTrigger(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, t)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// TouchTriggerFire updates last_fire to the current time for trigger id.
func (d *DB) TouchTriggerFire(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE agent_triggers SET last_fire=now() WHERE id=$1`, id)
	return err
}

// DeleteTriggersForAgent deletes all triggers owned by agentKey.
func (d *DB) DeleteTriggersForAgent(agentKey string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM agent_triggers WHERE agent_key=$1`, agentKey)
	return err
}

// GetSchedState returns the stored scheduler watermark for key, or empty string if absent.
func (d *DB) GetSchedState(key string) (string, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var v string
	err := d.queryRowBG(`SELECT value FROM scheduler_state WHERE key=$1`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetSchedState inserts or updates a scheduler watermark key-value entry.
func (d *DB) SetSchedState(key, value string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`INSERT INTO scheduler_state(key,value) VALUES ($1,$2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key, value)
	return err
}

// TaskEvent holds task and event context for custom agent triggers.
type TaskEvent struct {
	NodeID     int64  `json:"node_id"`
	TaskID     int64  `json:"task_id"`
	TaskDesc   string `json:"task_description"`
	TaskGoal   string `json:"task_goal"`
	Summary    string `json:"summary"`
	VulnClass  string `json:"vulnclass"`
	Severity   string `json:"severity"`
	Tool       string `json:"tool"`
	ToolInput  string `json:"tool_input"`
	ToolOutput string `json:"tool_output"`
	ToolIsErr  bool   `json:"tool_is_err"`
}

// NewFindingsSince returns finding events with node ID greater than lastID.
func (d *DB) NewFindingsSince(lastID int64) (out []TaskEvent, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT n.id, t.id, t.description, t.goal, n.payload
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind='finding' AND n.id > $1 AND t.deleted_at IS NULL
ORDER BY n.id`, lastID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []TaskEvent{}
	for rows.Next() {
		var e TaskEvent
		var payload []byte
		if scanErr := rows.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &payload); scanErr != nil {
			return nil, scanErr
		}
		var p struct{ Summary, Vulnclass, Severity string }
		if unmarshalErr := json.Unmarshal(payload, &p); unmarshalErr != nil {
			log.Printf("[db] parse finding trigger payload node=%d: %v", e.NodeID, unmarshalErr)
		}
		e.Summary, e.VulnClass, e.Severity = p.Summary, p.Vulnclass, p.Severity
		out = append(out, e)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

func scanTaskIDEvents(rows *sql.Rows) ([]TaskEvent, error) {
	assert.That(rows != nil, "SQL rows must not be nil")
	out := []TaskEvent{}
	for rows.Next() {
		var e TaskEvent
		if err := rows.Scan(&e.NodeID, &e.TaskDesc, &e.TaskGoal); err != nil {
			return nil, err
		}
		e.TaskID = e.NodeID
		e.Summary = e.TaskGoal
		out = append(out, e)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// TimedOutTasksSince returns timed-out tasks with ID greater than lastID.
func (d *DB) TimedOutTasksSince(lastID int64) (out []TaskEvent, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT id, description, goal FROM tasks
WHERE status='timeout' AND deleted_at IS NULL AND id > $1
ORDER BY id`, lastID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTaskIDEvents(rows)
}

// NewTasksSince returns active tasks created with ID greater than lastID.
func (d *DB) NewTasksSince(lastID int64) (out []TaskEvent, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT id, description, goal FROM tasks
WHERE deleted_at IS NULL AND id > $1
ORDER BY id`, lastID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return scanTaskIDEvents(rows)
}

// NewToolCallsSince returns completed tool calls with activity ID greater than lastID.
func (d *DB) NewToolCallsSince(lastID int64) (out []TaskEvent, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT r.id, t.id, t.description, t.goal, r.tool, COALESCE(u.detail,''), COALESCE(r.detail,''), r.is_error
FROM activity r
JOIN tasks t ON t.exploration_id = r.exploration_id
LEFT JOIN activity u ON u.exploration_id = r.exploration_id AND u.tool_use_id = r.tool_use_id AND u.kind='tool_use'
WHERE r.kind='tool_result' AND r.id > $1 AND r.tool <> '' AND t.deleted_at IS NULL
ORDER BY r.id`, lastID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []TaskEvent{}
	for rows.Next() {
		var e TaskEvent
		if scanErr := rows.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &e.Tool, &e.ToolInput, &e.ToolOutput, &e.ToolIsErr); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, e)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// MetGoals returns all met goal nodes across active tasks.
func (d *DB) MetGoals() (out []TaskEvent, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT n.id, t.id, t.description, t.goal, n.payload
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind='goal' AND n.state='met' AND t.deleted_at IS NULL
ORDER BY n.id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []TaskEvent{}
	for rows.Next() {
		var e TaskEvent
		var payload []byte
		if scanErr := rows.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &payload); scanErr != nil {
			return nil, scanErr
		}
		var p struct{ Text, Summary string }
		if unmarshalErr := json.Unmarshal(payload, &p); unmarshalErr != nil {
			log.Printf("[db] parse met goal payload node=%d: %v", e.NodeID, unmarshalErr)
		}
		if p.Text != "" {
			e.Summary = p.Text
		} else {
			e.Summary = p.Summary
		}
		out = append(out, e)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}
