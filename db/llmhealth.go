package db

import (
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// LLMHealth holds circuit-breaker state for one LLM profile.
type LLMHealth struct {
	ProfileID int64      `json:"profile_id"`
	Fails     int        `json:"fails"`
	Trips     int        `json:"trips"`
	OpenUntil *time.Time `json:"open_until"`
	LastError string     `json:"last_error"`
	LastAt    time.Time  `json:"last_at"`
}

// LoadLLMHealth returns profiles with an active open circuit-breaker window.
func (d *DB) LoadLLMHealth() (out []LLMHealth, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT profile_id,fails,trips,open_until,COALESCE(last_error,''),last_at
FROM llm_profile_health WHERE open_until IS NOT NULL AND open_until > now()`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var h LLMHealth
		if scanErr := rows.Scan(&h.ProfileID, &h.Fails, &h.Trips, &h.OpenUntil, &h.LastError, &h.LastAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, h)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return out, rows.Err()
}

// SaveLLMHealth inserts or updates circuit-breaker state for one profile.
func (d *DB) SaveLLMHealth(h LLMHealth) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`
INSERT INTO llm_profile_health(profile_id,fails,trips,open_until,last_error,last_at)
VALUES ($1,$2,$3,$4,$5,now())
ON CONFLICT (profile_id) DO UPDATE SET
  fails=EXCLUDED.fails, trips=EXCLUDED.trips, open_until=EXCLUDED.open_until,
  last_error=EXCLUDED.last_error, last_at=now()`,
		h.ProfileID, h.Fails, h.Trips, h.OpenUntil, h.LastError)
	return err
}

// ClearLLMHealth deletes stored circuit-breaker state for profileID.
func (d *DB) ClearLLMHealth(profileID int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`DELETE FROM llm_profile_health WHERE profile_id=$1`, profileID)
	return err
}
