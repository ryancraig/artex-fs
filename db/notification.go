package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/infrashift/lantern/alerts"
	"github.com/infrashift/lantern/internal/assert"
)

// ErrNotificationChannelNotFound reports that an alert channel does not exist.
const ErrNotificationChannelNotFound = sentinelError("notification channel not found")

// Alert delivery states.
const (
	NotifyStatePending = "pending"
	NotifyStateSending = "sending"
	NotifyStateSent    = "sent"
	NotifyStateFailed  = "failed"
	NotifyStateSkipped = "skipped"
)

// Alert delivery modes.
const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

// ValidNotifyMode reports if m is a supported alert mode.
func ValidNotifyMode(m string) bool {
	return m == NotifyModeRealtime || m == NotifyModeDigest
}

// NotificationChannel holds settings for one alert channel.
type NotificationChannel struct {
	ID         int64           `json:"id"`
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	Mode       string          `json:"mode"`
	Config     json.RawMessage `json:"config"`
	Filter     json.RawMessage `json:"filter"`
	Enabled    *bool           `json:"enabled,omitempty"`
	RatePerMin int             `json:"rate_per_min"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

// IsEnabled reports if the channel is active.
func (c *NotificationChannel) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

// NotificationEvent is one recorded alert event row.
type NotificationEvent struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	FindingID int64           `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

const notificationChannelCols = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`

func scanNotificationChannel(sc interface{ Scan(...any) error }) (*NotificationChannel, error) {
	assert.That(sc != nil, "row scanner must not be nil")
	var c NotificationChannel
	var enabled bool
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &enabled, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Enabled = &enabled
	return &c, nil
}

// ListNotificationChannels returns all channels with active channels first, then by ID.
func (d *DB) ListNotificationChannels(ctx context.Context) (out []*NotificationChannel, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels
ORDER BY enabled DESC, id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []*NotificationChannel{}
	for rows.Next() {
		c, scanErr := scanNotificationChannel(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, c)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// NotificationChannelByID returns one alert channel by ID.
func (d *DB) NotificationChannelByID(ctx context.Context, id int64) (*NotificationChannel, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	row := d.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=$1`, id)
	c, err := scanNotificationChannel(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotificationChannelNotFound
	}
	return c, err
}

// SaveNotificationChannel inserts or updates one alert channel.
func (d *DB) SaveNotificationChannel(ctx context.Context, c *NotificationChannel) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(c != nil, "c must not be nil")
	if c.Mode == "" {
		c.Mode = NotifyModeRealtime
	}
	if c.RatePerMin < 0 {
		return 0, errors.New("rate limit must not be negative")
	}
	if c.Config == nil {
		c.Config = json.RawMessage(`{}`)
	}
	if c.Filter == nil {
		c.Filter = json.RawMessage(`{}`)
	}
	enabled := c.IsEnabled()

	if c.ID == 0 {
		var id int64
		err := d.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin).Scan(&id)
		return id, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.ExecContext(ctx, `UPDATE notification_channels
SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8
WHERE id=$1`,
		c.ID, c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

// SetNotificationChannelEnabled sets a channel active or inactive and skips queued jobs if inactive.
func (d *DB) SetNotificationChannelEnabled(ctx context.Context, id int64, enabled bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	res, err := tx.ExecContext(ctx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, id, enabled)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotificationChannelNotFound
	}
	if !enabled {
		if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, last_error=$3
WHERE channel_id=$1 AND state IN ($4,$5)`,
			id, NotifyStateSkipped, "channel disabled", NotifyStatePending, NotifyStateSending); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteNotificationChannel deletes one alert channel by ID.
func (d *DB) DeleteNotificationChannel(ctx context.Context, id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

// RecordNotificationEventTx writes one push event inside tx within a savepoint.
func RecordNotificationEventTx(ctx context.Context, tx *sql.Tx, kind string, findingID int64, snap alerts.Snapshot) bool {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[notify] failed to serialize push event finding=%d: %v", findingID, err)
		return false
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	if _, err := tx.ExecContext(ctx, `SAVEPOINT notify_event`); err != nil {
		log.Printf("[notify] failed to create savepoint finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)`,
		kind, findingID, string(raw)); err != nil {
		log.Printf("[notify] failed to write push event finding=%d (finding record unaffected): %v", findingID, err)
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT notify_event`); rbErr != nil {
			log.Printf("[notify] failed to roll back to savepoint finding=%d: %v", findingID, rbErr)
		}
		return false
	}
	if _, relErr := tx.ExecContext(ctx, `RELEASE SAVEPOINT notify_event`); relErr != nil {
		log.Printf("[notify] failed to release savepoint finding=%d: %v", findingID, relErr)
	}
	return true
}

// AddNotificationEvent inserts one standalone alert event and returns its ID.
func (d *DB) AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap alerts.Snapshot) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, fmt.Errorf("failed to serialize notification event snapshot: %w", err)
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	var id int64
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id`,
		kind, findingID, string(raw)).Scan(&id)
	return id, err
}

type pendingDeliveryPair struct {
	eventID   int64
	channelID int64
}

func loadPendingNotificationEventsTx(ctx context.Context, tx *sql.Tx, limit int) (events []NotificationEvent, snaps []alerts.Snapshot, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, finding_id, snapshot FROM notification_events
WHERE NOT fanned_out ORDER BY id FOR UPDATE SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var ev NotificationEvent
		if scanErr := rows.Scan(&ev.ID, &ev.Kind, &ev.FindingID, &ev.Snapshot); scanErr != nil {
			return nil, nil, scanErr
		}
		var snap alerts.Snapshot
		if unmarshalErr := json.Unmarshal(ev.Snapshot, &snap); unmarshalErr != nil {
			log.Printf("[notify] parse snapshot for event=%d: %v", ev.ID, unmarshalErr)
		}
		snap.Kind = ev.Kind
		events = append(events, ev)
		snaps = append(snaps, snap)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return events, snaps, rows.Err()
}

func insertPendingDeliveriesTx(ctx context.Context, tx *sql.Tx, pairs []pendingDeliveryPair) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if len(pairs) == 0 {
		return nil
	}
	assert.That(len(pairs) > 0, "pairs must not be empty")
	eventIDs := make([]int64, len(pairs))
	channelIDs := make([]int64, len(pairs))
	for i, p := range pairs {
		eventIDs[i] = p.eventID
		channelIDs[i] = p.channelID
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(event_id,channel_id)
SELECT * FROM unnest($1::bigint[], $2::bigint[])`, eventIDs, channelIDs)
	return err
}

func markNotificationEventsFannedOutTx(ctx context.Context, tx *sql.Tx, events []NotificationEvent) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	ids := make([]int64, len(events))
	for i, ev := range events {
		ids[i] = ev.ID
	}
	_, err := tx.ExecContext(ctx, `UPDATE notification_events SET fanned_out=true WHERE id = ANY($1::bigint[])`, ids)
	return err
}

// FanOutPendingEvents expands pending events into delivery jobs for active channels.
func (d *DB) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if limit <= 0 {
		limit = 200
	}
	assert.That(limit > 0, "query limit must be positive")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)

	channels, err := listEnabledNotificationChannelsTx(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	events, parsedSnaps, err := loadPendingNotificationEventsTx(ctx, tx, limit)
	if err != nil {
		return 0, 0, err
	}
	if len(events) == 0 {
		return 0, 0, tx.Commit()
	}
	var toInsert []pendingDeliveryPair
	for i, snap := range parsedSnaps {
		for _, ch := range channels {
			if alerts.Match(alerts.ParseFilter(ch.Filter), snap) {
				toInsert = append(toInsert, pendingDeliveryPair{eventID: events[i].ID, channelID: ch.ID})
			}
		}
	}
	if err := insertPendingDeliveriesTx(ctx, tx, toInsert); err != nil {
		return 0, 0, err
	}
	if err := markNotificationEventsFannedOutTx(ctx, tx, events); err != nil {
		return 0, 0, err
	}
	return len(events), len(toInsert), tx.Commit()
}

func listEnabledNotificationChannelsTx(ctx context.Context, tx *sql.Tx) (out []*NotificationChannel, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, `SELECT id, name, kind, config, mode, filter, rate_per_min
FROM notification_channels WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []*NotificationChannel{}
	for rows.Next() {
		var c NotificationChannel
		if scanErr := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, &c)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// NotificationAssetNames resolves asset IDs to display labels in input order.
func (d *DB) NotificationAssetNames(ctx context.Context, ids []int64) (out []string, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if len(ids) == 0 {
		return nil, nil
	}
	ph, args := placeholders(1, ids)
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, `SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	labels := map[int64]string{}
	for rows.Next() {
		var (
			id                int64
			typ               string
			domain, ip, url   sql.NullString
			appName, bundleID sql.NullString
		)
		if scanErr := rows.Scan(&id, &typ, &domain, &ip, &url, &appName, &bundleID); scanErr != nil {
			return nil, scanErr
		}
		labels[id] = assetDisplayName(typ, domain.String, ip.String, url.String, appName.String, bundleID.String)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return orderedUniqueLabels(ids, labels), nil
}

func orderedUniqueLabels(ids []int64, labels map[int64]string) []string {
	out := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if label, ok := labels[id]; ok && label != "" {
			out = append(out, label)
		}
	}
	assert.That(out != nil, "result collection must not be nil")
	return out
}

func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return firstNonBlank(appName, bundleID)
	case "service", "endpoint":
		return firstNonBlank(url, domain, ip)
	default:
		return firstNonBlank(domain, ip, url, appName)
	}
}

// SetFindingStatusWithNotify updates finding status and records a push event in one transaction.
func (d *DB) SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found, notified bool, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return "", false, false, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	from, found, _, notified, err = SetFindingStatusTx(ctx, tx, id, status)
	if err != nil {
		return "", false, false, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return "", false, false, commitErr
	}
	return from, found, notified, nil
}

// SetFindingStatusTx updates finding status and records a status-change event inside tx.
func SetFindingStatusTx(ctx context.Context, tx *sql.Tx, id int64, status string) (from string, found, changed, notified bool, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var (
		vulnclass, name, severity, summary string
		taskID                             sql.NullInt64
		assetIDs                           []byte
	)
	scanErr := tx.QueryRowContext(ctx, `SELECT vulnclass, name, severity, summary, task_id, asset_ids, status
FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&vulnclass, &name, &severity, &summary, &taskID, &assetIDs, &from)
	if errors.Is(scanErr, sql.ErrNoRows) {
		return "", false, false, false, nil
	}
	if scanErr != nil {
		return "", false, false, false, scanErr
	}
	if from == status {
		return from, true, false, false, nil
	}
	if _, execErr := tx.ExecContext(ctx, `UPDATE findings SET status=$2 WHERE id=$1`, id, status); execErr != nil {
		return from, true, false, false, execErr
	}
	var assets []int64
	if unmarshalErr := json.Unmarshal(assetIDs, &assets); unmarshalErr != nil {
		log.Printf("[notify] parse finding asset_ids finding=%d: %v", id, unmarshalErr)
	}
	notified = RecordNotificationEventTx(ctx, tx, alerts.EventFindingStatusChanged, id, alerts.Snapshot{
		Kind:       alerts.EventFindingStatusChanged,
		FindingID:  id,
		TaskID:     taskID.Int64,
		VulnClass:  vulnclass,
		Name:       name,
		Severity:   severity,
		Summary:    summary,
		AssetIDs:   assets,
		FromStatus: from,
		ToStatus:   status,
	})
	return from, true, true, notified, nil
}

// NotificationStats holds summary counters for the alert pipeline.
type NotificationStats struct {
	Channels     int   `json:"channels"`
	ChannelsOn   int   `json:"channels_on"`
	Pending      int   `json:"pending"`
	Failed       int   `json:"failed"`
	SentToday    int   `json:"sent_today"`
	BacklogAgeMS int64 `json:"backlog_age_ms"`
}

// NotificationStatsSnapshot returns current alert counts and oldest backlog age.
func (d *DB) NotificationStatsSnapshot(ctx context.Context) (*NotificationStats, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var s NotificationStats
	if err := d.QueryRowContext(ctx, `SELECT
    (SELECT count(*) FROM notification_channels),
    (SELECT count(*) FROM notification_channels WHERE enabled),
    (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
    (SELECT count(*) FROM notification_deliveries WHERE state=$3),
    (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())),
    COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint`,
		NotifyStatePending, NotifyStateSending, NotifyStateFailed, NotifyStateSent).
		Scan(&s.Channels, &s.ChannelsOn, &s.Pending, &s.Failed, &s.SentToday, &s.BacklogAgeMS); err != nil {
		return nil, err
	}
	return &s, nil
}
