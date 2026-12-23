package db

import (
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// AssetInterceptRule holds one global or task-level target asset intercept rule.
type AssetInterceptRule struct {
	ID        int64     `json:"id"`
	Enabled   bool      `json:"enabled"`
	Kind      string    `json:"kind"`
	Pattern   string    `json:"pattern"`
	Note      string    `json:"note"`
	Builtin   bool      `json:"builtin"`
	Action    string    `json:"action,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const assetInterceptRuleCols = `id, enabled, kind, pattern, note, builtin, created_at, updated_at`

func scanAssetInterceptRule(row interface{ Scan(...any) error }) (AssetInterceptRule, error) {
	assert.That(row != nil, "row scanner must not be nil")
	var r AssetInterceptRule
	err := row.Scan(&r.ID, &r.Enabled, &r.Kind, &r.Pattern, &r.Note, &r.Builtin, &r.CreatedAt, &r.UpdatedAt)
	assert.That(err != nil || r.ID >= 0, "scanned rule ID must be non-negative")
	return r, err
}

// ListAssetInterceptRules returns all global asset intercept rules.
func (d *DB) ListAssetInterceptRules() (out []AssetInterceptRule, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + assetInterceptRuleCols + ` FROM asset_intercept_rules ORDER BY builtin DESC, id DESC`)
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
		r, scanErr := scanAssetInterceptRule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	assert.That(d != nil, "DB remained non-nil")
	return out, rows.Err()
}

// CreateAssetInterceptRule inserts a user-defined global asset intercept rule.
func (d *DB) CreateAssetInterceptRule(kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(kind != "", "rule kind must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	row := d.queryRowBG(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES ($1, $2, $3, $4, false)
RETURNING `+assetInterceptRuleCols,
		enabled, kind, pattern, note)
	return scanAssetInterceptRule(row)
}

// UpdateAssetInterceptRule updates editable fields on a global rule.
func (d *DB) UpdateAssetInterceptRule(id int64, kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(id > 0, "rule ID must be positive")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	row := d.queryRowBG(`
UPDATE asset_intercept_rules
   SET enabled=$2, kind=$3, pattern=$4, note=$5
WHERE id=$1
RETURNING `+assetInterceptRuleCols,
		id, enabled, kind, pattern, note)
	return scanAssetInterceptRule(row)
}

// DeleteAssetInterceptRule removes a global asset intercept rule by ID.
func (d *DB) DeleteAssetInterceptRule(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(id > 0, "rule ID must be positive")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM asset_intercept_rules WHERE id=$1`, id)
	return err
}

// ToggleAssetInterceptRule sets the enabled state of a global rule.
func (d *DB) ToggleAssetInterceptRule(id int64, enabled bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(id > 0, "rule ID must be positive")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`UPDATE asset_intercept_rules SET enabled=$2 WHERE id=$1`, id, enabled)
	return err
}
