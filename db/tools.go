package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/infrashift/lantern/internal/assert"
)

// Tool represents one row of the tool catalog.
type Tool struct {
	Key         string          `json:"key"`
	System      bool            `json:"system"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"`
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
	Calls       int             `json:"calls"`
}

const toolCols = `key, system, description, schema, agents, enabled, kind, exec, deferred`

// SeedTool inserts default metadata for a built-in tool when absent.
func (d *DB) SeedTool(key, desc string, schema, agents json.RawMessage) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "tool key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	_, err := d.execBG(`
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, $2, $3, $4, true)
ON CONFLICT (key) DO NOTHING`, key, desc, schema, agents)
	return err
}

// UpgradeSystemTool sets the description and the schema of a system tool row
// that still has the built-in description oldDesc. A row that an operator
// changed stays.
func (d *DB) UpgradeSystemTool(key, oldDesc, desc string, schema json.RawMessage) error {
	assert.That(d != nil && d.DB != nil, "DB must not be nil")
	assert.That(key != "" && oldDesc != "" && desc != "", "key and descriptions must not be empty")
	_, err := d.execBG(`UPDATE tools SET description=$3, schema=$4::jsonb, updated_at=now()
WHERE key=$1 AND system AND description=$2`, key, oldDesc, desc, string(schema))
	return err
}

// AddAgentToToolBinding binds agentKey to each listed tool when absent.
func (d *DB) AddAgentToToolBinding(agentKey string, keys []string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(agentKey != "", "agent key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	for _, k := range keys {
		if _, err := d.execBG(`UPDATE tools SET agents = agents || to_jsonb($1::text) WHERE key=$2 AND NOT (agents ? $1)`, agentKey, k); err != nil {
			return err
		}
	}
	return nil
}

// RemoveAgentFromToolBindings removes agentKey from all tool bindings.
func (d *DB) RemoveAgentFromToolBindings(agentKey string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(agentKey != "", "agent key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE tools SET agents = agents - $1 WHERE agents ? $1`, agentKey)
	return err
}

// RemoveAgentFromTool removes agentKey from one tool binding.
func (d *DB) RemoveAgentFromTool(agentKey, toolKey string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(agentKey != "", "precondition failed: agentKey != ''")
	assert.That(toolKey != "", "precondition failed: toolKey != ''")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE tools SET agents = agents - $1 WHERE key=$2 AND agents ? $1`, agentKey, toolKey)
	return err
}

// UpsertToolForce resets a built-in tool row to its code defaults.
func (d *DB) UpsertToolForce(key, desc string, schema, agents json.RawMessage) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "tool key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	_, err := d.execBG(`
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, $2, $3, $4, true)
ON CONFLICT (key) DO UPDATE
  SET description = EXCLUDED.description,
      schema      = EXCLUDED.schema,
      agents      = EXCLUDED.agents,
      enabled     = true`, key, desc, schema, agents)
	return err
}

// RefreshToolDefaults updates a system tool description and schema and preserves bindings.
func (d *DB) RefreshToolDefaults(key, desc string, schema json.RawMessage) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "tool key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	_, err := d.execBG(`UPDATE tools SET description=$2, schema=$3, updated_at=now() WHERE key=$1 AND system`, key, desc, schema)
	return err
}

func scanTool(rows interface{ Scan(...any) error }) (*Tool, error) {
	assert.That(rows != nil, "row scanner must not be nil")
	var t Tool
	var agents []byte
	if err := rows.Scan(&t.Key, &t.System, &t.Description, &t.Schema, &agents, &t.Enabled, &t.Kind, &t.Exec, &t.Deferred); err != nil {
		return nil, err
	}
	if len(agents) > 0 {
		if unmarshalErr := json.Unmarshal(agents, &t.Agents); unmarshalErr != nil {
			t.Agents = []string{}
		}
	}
	if t.Agents == nil {
		t.Agents = []string{}
	}
	assert.That(t.Agents != nil, "tool agents slice must not be nil")
	return &t, nil
}

// ListTools returns all tools in the catalog ordered by key.
func (d *DB) ListTools() (out []*Tool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + toolCols + ` FROM tools ORDER BY key`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		t, scanErr := scanTool(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, t)
	}
	assert.That(d != nil, "DB remained non-nil")
	return out, rows.Err()
}

// GetTool returns one tool row by key, or nil when absent.
func (d *DB) GetTool(key string) (*Tool, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "tool key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	row := d.queryRowBG(`SELECT `+toolCols+` FROM tools WHERE key=$1`, key)
	t, err := scanTool(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

// CreateCustomTool inserts a user-defined tool record.
func (d *DB) CreateCustomTool(t *Tool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(t != nil, "tool record must not be nil")
	schema, execSpec, agents, err := normalizeCustomToolFields(t)
	if err != nil {
		return err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err = d.execBG(`
INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec, deferred)
VALUES ($1, false, $2, $3, $4, $5, $6, $7, $8)`,
		t.Key, t.Description, schema, agents, t.Enabled, t.Kind, execSpec, t.Deferred)
	return err
}

// UpdateCustomTool updates editable fields on a user-defined tool record.
func (d *DB) UpdateCustomTool(t *Tool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(t != nil, "tool record must not be nil")
	schema, execSpec, agents, err := normalizeCustomToolFields(t)
	if err != nil {
		return err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err = d.execBG(`
UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5, kind=$6, exec=$7, deferred=$8
WHERE key=$1 AND system=false`,
		t.Key, t.Description, schema, agents, t.Enabled, t.Kind, execSpec, t.Deferred)
	return err
}

func normalizeCustomToolFields(t *Tool) (schema, execSpec, agents json.RawMessage, err error) {
	assert.That(t != nil, "tool record must not be nil")
	schema = t.Schema
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	execSpec = t.Exec
	if len(execSpec) == 0 {
		execSpec = json.RawMessage("{}")
	}
	rawAgents, err := json.Marshal(t.Agents)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal tool agents: %w", err)
	}
	agents = json.RawMessage(rawAgents)
	if len(agents) == 0 || string(agents) == "null" {
		agents = json.RawMessage("[]")
	}
	assert.That(len(schema) > 0, "length invariant failed: len(schema) > 0")
	assert.That(len(execSpec) > 0, "length invariant failed: len(execSpec) > 0")
	assert.That(len(agents) > 0, "length invariant failed: len(agents) > 0")
	return schema, execSpec, agents, nil
}

// DeleteCustomTool deletes a user-defined tool by key.
func (d *DB) DeleteCustomTool(key string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "tool key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM tools WHERE key=$1 AND system=false`, key)
	return err
}

// ListCustomTools returns all user-defined tools ordered by key.
func (d *DB) ListCustomTools() (out []*Tool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + toolCols + ` FROM tools WHERE system=false ORDER BY key`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		t, scanErr := scanTool(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, t)
	}
	assert.That(d != nil, "DB remained non-nil")
	return out, rows.Err()
}

// UpdateTool updates editable fields on one tool row.
func (d *DB) UpdateTool(key, desc string, schema, agents json.RawMessage, enabled bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "tool key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	_, err := d.execBG(`
UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5 WHERE key=$1`,
		key, desc, schema, agents, enabled)
	return err
}
