package db

import (
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// Log holds one persisted log row from server_logs.
type Log struct {
	ID        int64
	CreatedAt time.Time
	Level     string
	Tag       string
	Text      string
}

// InsertLog inserts one log line and returns its generated ID.
func (d *DB) InsertLog(level, tag, text string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var id int64
	err := d.queryRowBG(
		"INSERT INTO server_logs(level,tag,text) VALUES($1,$2,$3) RETURNING id",
		level, tag, text,
	).Scan(&id)
	assert.That(err != nil || id > 0, "inserted log ID must be positive")
	return id, err
}

// RecentLogs returns up to limit recent rows ordered from oldest to newest.
func (d *DB) RecentLogs(limit int) (out []*Log, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(
		`SELECT id, created_at, level, tag, text
		   FROM server_logs
		  ORDER BY id DESC
		  LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		l := &Log{}
		if scanErr := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, l)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	reverseLogs(out)
	assert.That(limit < 0 || len(out) <= limit, "recent logs cannot exceed limit")
	return out, nil
}

// ListLogsBefore returns up to limit rows with id less than beforeID, oldest first.
func (d *DB) ListLogsBefore(beforeID int64, limit int) (out []*Log, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(
		`SELECT id, created_at, level, tag, text
		   FROM server_logs
		  WHERE id < $1
		  ORDER BY id DESC
		  LIMIT $2`, beforeID, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		l := &Log{}
		if scanErr := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, l)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	reverseLogs(out)
	assert.That(limit < 0 || len(out) <= limit, "paged logs cannot exceed limit")
	return out, nil
}

func reverseLogs(items []*Log) {
	n := len(items)
	for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	assert.That(len(items) == n, "reversing logs must preserve length")
}
