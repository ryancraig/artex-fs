package db

import (
	"context"
	"database/sql"
	"errors"
	"sort"

	"github.com/infrashift/lantern/internal/assert"
)

// GetSetting returns the stored value and false when the key is absent.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.getSettingCtx(d.reqCtx, key)
}

func (d *DB) getSettingCtx(ctx context.Context, key string) (value string, ok bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(key != "", "setting key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// SetSetting stores or updates one setting value.
func (d *DB) SetSetting(key, value string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "setting key must not be empty")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.SetSettingContext(d.reqCtx, key, value)
}

// SetSettingContext stores or updates one setting value with ctx.
func (d *DB) SetSettingContext(ctx context.Context, key, value string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(key != "", "precondition failed: key != ''")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.ExecContext(ctx, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// SetSettingsAtomic stores multiple settings in one transaction in sorted key order.
func (d *DB) SetSettingsAtomic(ctx context.Context, values map[string]string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if len(values) == 0 {
		return nil
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, execErr := tx.ExecContext(ctx, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, values[key]); execErr != nil {
			return execErr
		}
	}
	return tx.Commit()
}

// InsertSettingIfAbsent inserts key only when no row exists for it.
func (d *DB) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "setting key must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// GetBool returns the boolean setting or def when the key is absent.
func (d *DB) GetBool(key string, def bool) bool {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.getBoolCtx(d.reqCtx, key, def)
}

func (d *DB) getBoolCtx(ctx context.Context, key string, def bool) bool {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(key != "", "setting key must not be empty")
	v, ok, err := d.getSettingCtx(ctx, key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true" or "false".
func (d *DB) SetBool(key string, val bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(key != "", "setting key must not be empty")
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}
