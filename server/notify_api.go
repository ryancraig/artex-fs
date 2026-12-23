package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/infrashift/lantern/alerts"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// This file is the HTTP API of the alert feature. Handler() puts all routes
// behind requireAuth, as for the other admin APIs.

// notifyChannelDTO is the external form of a channel.
//
// Config is the **masked** config: values that start with alerts.MaskedPrefix
// replace the credential fields. When the frontend sends a masked value back
// without a change, it means "no change to this field". The server then keeps
// the value in the database (see alerts.MergeConfig).
type notifyChannelDTO struct {
	ID         int64          `json:"id"`
	Name       string         `json:"name"`
	Kind       string         `json:"kind"`
	Enabled    bool           `json:"enabled"`
	Mode       string         `json:"mode"`
	Config     map[string]any `json:"config"`
	Filter     alerts.Filter  `json:"filter"`
	RatePerMin int            `json:"rate_per_min"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
	// SecretKeys tells the frontend which fields are credentials, so it can
	// show password inputs and the "leave empty to keep" hint. The channel
	// itself gives the list (alerts.Channel.SecretKeys), so the frontend does
	// not hard-code channel data.
	SecretKeys []string `json:"secret_keys"`
}

// notifyDeliveryDTO is the external form of the delivery history.
type notifyDeliveryDTO struct {
	ID          int64      `json:"id"`
	FindingID   int64      `json:"finding_id,string"`
	EventKind   string     `json:"event_kind"`
	ChannelID   int64      `json:"channel_id"`
	ChannelName string     `json:"channel_name"`
	ChannelKind string     `json:"channel_kind"`
	State       string     `json:"state"`
	Attempts    int        `json:"attempts"`
	LastError   string     `json:"last_error"`
	BatchID     *int64     `json:"batch_id,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	SentAt      *time.Time `json:"sent_at,omitempty"`
	NextAttempt time.Time  `json:"next_attempt_at"`
	// The title of the message, so the history list shows what the channel
	// got without an open row.
	Title    string `json:"title"`
	Severity string `json:"severity"`
}

func toNotifyChannelDTO(ch *db.NotificationChannel) notifyChannelDTO {
	var cfg map[string]any
	if len(ch.Config) > 0 {
		if err := json.Unmarshal(ch.Config, &cfg); err != nil {
			log.Printf("[notify] parse the config of channel=%d: %v", ch.ID, err)
			cfg = nil
		}
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	secrets := []string{}
	if c, ok := alerts.Get(ch.Kind); ok {
		secrets = c.SecretKeys()
	}
	return notifyChannelDTO{
		ID:         ch.ID,
		Name:       ch.Name,
		Kind:       ch.Kind,
		Enabled:    ch.IsEnabled(),
		Mode:       ch.Mode,
		Config:     alerts.MaskConfig(ch.Kind, cfg),
		Filter:     alerts.ParseFilter(ch.Filter),
		RatePerMin: ch.RatePerMin,
		CreatedAt:  ch.CreatedAt,
		UpdatedAt:  ch.UpdatedAt,
		SecretKeys: secrets,
	}
}

func toNotifyDeliveryDTO(dl *db.NotificationDelivery) notifyDeliveryDTO {
	snap, err := parseSnapshot(dl)
	if err != nil {
		// The history still shows the row, without a title or severity.
		log.Printf("[notify] delivery=%d: %v", dl.ID, err)
	}
	dto := notifyDeliveryDTO{
		ID:          dl.ID,
		FindingID:   dl.FindingID,
		EventKind:   dl.EventKind,
		ChannelID:   dl.ChannelID,
		ChannelName: dl.ChannelName,
		ChannelKind: dl.ChannelKind,
		State:       dl.State,
		Attempts:    dl.Attempts,
		LastError:   dl.LastError,
		BatchID:     dl.BatchID,
		CreatedAt:   dl.CreatedAt,
		SentAt:      dl.SentAt,
		NextAttempt: dl.NextAttemptAt,
		Severity:    snap.Severity,
	}
	if snap.Name != "" {
		dto.Title = snap.Name
	} else {
		dto.Title = snap.VulnClass
	}
	return dto
}

// notifyMeta gives the static metadata and the global settings of the alert
// page in one request. So the frontend does not send three requests for
// one dropdown.
func (s *Server) notifyMeta(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	kinds := make([]map[string]any, 0, len(alerts.Kinds()))
	for _, k := range alerts.Kinds() {
		ch, ok := alerts.Get(k)
		assert.That(ok, "each listed alert kind must be registered")
		kinds = append(kinds, map[string]any{
			"kind":                 k,
			"default_rate_per_min": ch.DefaultRatePerMin(),
			"secret_keys":          ch.SecretKeys(),
		})
	}
	baseURL := notifySetting(pg, settingNotifyPublicBaseURL)
	digest := notifySetting(pg, settingNotifyDigestMinutes)
	stats, err := pg.NotificationStatsSnapshot(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"kinds":               kinds,
		"enabled":             pg.GetBool(settingNotifyEnabled, true),
		"public_base_url":     baseURL,
		"digest_interval_min": digest,
		"defaults": map[string]any{
			"digest_interval_min": notifyDefaultDigestMinutes,
		},
		"stats": stats,
	})
}

// notifySetting gives the value of a setting. A failed read goes to the log
// and gives the value that the read returned.
func notifySetting(pg *db.DB, key string) string {
	v, _, err := pg.GetSetting(key)
	if err != nil {
		log.Printf("[notify] read setting %s: %v", key, err)
	}
	return v
}

func (s *Server) notifyListChannels(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	channels, err := pg.ListNotificationChannels(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]notifyChannelDTO, 0, len(channels))
	for _, ch := range channels {
		out = append(out, toNotifyChannelDTO(ch))
	}
	writeJSON(w, 200, map[string]any{"channels": out})
}

// notifyChannelRequest is the request body to make or change a channel.
//
// All data fields are pointers, so the server can see the difference between
// "not sent" and "sent as the zero value". For a PATCH, fields that the
// request does not send must keep the value in the database.
type notifyChannelRequest struct {
	Name       *string        `json:"name"`
	Kind       *string        `json:"kind"`
	Enabled    *bool          `json:"enabled"`
	Mode       *string        `json:"mode"`
	Config     map[string]any `json:"config"`
	Filter     *alerts.Filter `json:"filter"`
	RatePerMin *int           `json:"rate_per_min"`
}

func (s *Server) notifyCreateChannel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req notifyChannelRequest
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#AlertChannelRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "request body is not valid JSON: "+err.Error())
		return
	}
	if req.Kind == nil || !alerts.ValidKind(*req.Kind) {
		writeErr(w, 400, fmt.Sprintf("invalid channel type; valid options: %s", strings.Join(alerts.Kinds(), " / ")))
		return
	}
	name := ""
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" {
		writeErr(w, 400, "missing channel name")
		return
	}
	channel, ok := alerts.Get(*req.Kind)
	assert.That(ok, "a valid alert kind must be registered")
	if err := channel.Validate(req.Config); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ch := &db.NotificationChannel{
		Name:       name,
		Kind:       *req.Kind,
		Enabled:    req.Enabled,
		Mode:       db.NotifyModeRealtime,
		RatePerMin: channel.DefaultRatePerMin(),
	}
	if !applyChannelPolicy(w, ch, &req) {
		return
	}
	// Only an omitted field gets the channel default. Only the request body
	// shows "no field" (the default) apart from an explicit 0 (no rate
	// limit). The db layer reads 0 as "not set", so it cannot do this.
	if req.RatePerMin == nil {
		ch.RatePerMin = channel.DefaultRatePerMin()
	}
	rawCfg, err := json.Marshal(req.Config)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ch.Config = rawCfg

	id, err := pg.SaveNotificationChannel(r.Context(), ch)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

// applyChannelPolicy copies the mode, the rate limit, and the filter of the
// request into ch. It writes the error answer and returns false when a value
// is not valid.
func applyChannelPolicy(w http.ResponseWriter, ch *db.NotificationChannel, req *notifyChannelRequest) bool {
	if req.Mode != nil {
		if !db.ValidNotifyMode(*req.Mode) {
			writeErr(w, 400, "invalid delivery mode; valid options: realtime / digest")
			return false
		}
		ch.Mode = *req.Mode
	}
	if req.RatePerMin != nil {
		// The code uses an explicit value as it is. That includes 0, which
		// means "no rate limit" and is a valid config.
		if *req.RatePerMin < 0 {
			writeErr(w, 400, "rate limit must not be negative")
			return false
		}
		ch.RatePerMin = *req.RatePerMin
	}
	if req.Filter != nil {
		// Check the filter fields with a closed set of values (such as
		// min_severity) on write. See alerts.Filter.Verify: a typo in the
		// threshold silently turns the filter into "send all", so the entry
		// point must stop it.
		if err := req.Filter.Verify(); err != nil {
			writeErr(w, 400, err.Error())
			return false
		}
		raw, err := json.Marshal(req.Filter)
		if err != nil {
			writeErr(w, 500, err.Error())
			return false
		}
		ch.Filter = raw
	}
	return true
}

func (s *Server) notifyUpdateChannel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid channel id")
		return
	}
	current, err := pg.NotificationChannelByID(r.Context(), id)
	if err != nil {
		notifyChannelLookupErr(w, err)
		return
	}
	var req notifyChannelRequest
	if err = decodeBody(w, r, defaultAPIMaxBodyBytes, "#AlertChannelRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), "request body is not valid JSON: "+err.Error())
		return
	}
	rawCfg, kind, ok := updatedChannelConfig(w, current, &req)
	if !ok {
		return
	}
	ch := &db.NotificationChannel{
		ID:         id,
		Name:       current.Name,
		Kind:       kind,
		Enabled:    current.Enabled,
		Mode:       current.Mode,
		Config:     rawCfg,
		Filter:     current.Filter,
		RatePerMin: current.RatePerMin,
	}
	if req.Name != nil {
		if ch.Name = strings.TrimSpace(*req.Name); ch.Name == "" {
			writeErr(w, 400, "channel name must not be empty")
			return
		}
	}
	if req.Enabled != nil {
		ch.Enabled = req.Enabled
	}
	if !applyChannelPolicy(w, ch, &req) {
		return
	}
	if err := saveUpdatedChannel(r, pg, current, ch); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

// updatedChannelConfig gives the new config of a channel as JSON, and its
// kind. It merges the request config into the stored config. It writes the
// error answer and returns false when the request is not valid.
func updatedChannelConfig(w http.ResponseWriter, current *db.NotificationChannel, req *notifyChannelRequest) (rawCfg []byte, kind string, ok bool) {
	// A request can change kind. But a new type replaces the full set of
	// credential fields, so the code cannot merge it with the old config.
	kind = current.Kind
	if req.Kind != nil {
		if !alerts.ValidKind(*req.Kind) {
			writeErr(w, 400, fmt.Sprintf("invalid channel type; valid options: %s", strings.Join(alerts.Kinds(), " / ")))
			return nil, "", false
		}
		kind = *req.Kind
	}
	channel, registered := alerts.Get(kind)
	assert.That(registered, "a valid alert kind must be registered")

	var stored map[string]any
	if kind == current.Kind && len(current.Config) > 0 {
		if err := json.Unmarshal(current.Config, &stored); err != nil {
			log.Printf("[notify] parse the stored config of channel=%d: %v", current.ID, err)
			stored = nil
		}
	}
	if stored == nil {
		stored = map[string]any{}
	}
	// The code uses PrepareConfigUpdate and not a bare MergeConfig. When the
	// target address changes, the operator must give the credential fields
	// again. Else "change only the address, keep the credentials" sends the
	// real stored credentials to the new address.
	merged, err := alerts.PrepareConfigUpdate(kind, stored, req.Config)
	if err != nil {
		writeErr(w, 400, err.Error())
		return nil, "", false
	}
	if err = channel.Validate(merged); err != nil {
		writeErr(w, 400, err.Error())
		return nil, "", false
	}
	rawCfg, err = json.Marshal(merged)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, "", false
	}
	return rawCfg, kind, true
}

// saveUpdatedChannel saves ch. When the enabled switch changes, it goes
// through SetNotificationChannelEnabled and not only SaveNotificationChannel.
// So a disable also marks the pending deliveries as skipped, and a later
// enable does not send a batch of old backlog messages.
func saveUpdatedChannel(r *http.Request, pg *db.DB, current, ch *db.NotificationChannel) error {
	enabledChanged := ch.Enabled != nil && current.Enabled != nil && *ch.Enabled != *current.Enabled
	if !enabledChanged {
		_, err := pg.SaveNotificationChannel(r.Context(), ch)
		return err
	}
	// Save the config change first. Enabled keeps its old value here, so the
	// skip code does not start too early. Then change the switch alone. There
	// is no race window between the two steps: only this endpoint changes
	// these two fields.
	next := ch.Enabled
	ch.Enabled = current.Enabled
	if _, err := pg.SaveNotificationChannel(r.Context(), ch); err != nil {
		return err
	}
	return pg.SetNotificationChannelEnabled(r.Context(), ch.ID, *next)
}

func (s *Server) notifyDeleteChannel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid channel id")
		return
	}
	if err := pg.DeleteNotificationChannel(r.Context(), id); err != nil {
		notifyChannelLookupErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// notifyTestChannel sends a test message with the saved config.
//
// It calls Send of the channel directly and not through the delivery queue.
// A test must tell the user at once if this config can send. Through the
// queue, the result is in the delivery history, and the user must look for
// it. So this endpoint is **synchronous**. The HTTP client of the alerts
// package sets the timeout cap (15 seconds).
func (s *Server) notifyTestChannel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid channel id")
		return
	}
	ch, err := pg.NotificationChannelByID(r.Context(), id)
	if err != nil {
		notifyChannelLookupErr(w, err)
		return
	}
	channel, ok := alerts.Get(ch.Kind)
	if !ok {
		writeErr(w, 400, fmt.Sprintf("channel type %q is not registered", ch.Kind))
		return
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		if err := json.Unmarshal(ch.Config, &cfg); err != nil {
			// The channel check then reports the fields that it needs.
			log.Printf("[notify] parse the config of channel=%d: %v", ch.ID, err)
			cfg = nil
		}
	}
	if err := channel.Validate(cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	msg := notifyTestMessage(s.notifierBaseURL(pg))
	start := time.Now()
	// There is only one test message, so the code does not need the
	// delivered count. For one message, a cut handles the length limit of the
	// channel, and there is no split.
	if _, err := channel.Send(r.Context(), cfg, msg); err != nil {
		// Give the original error of the channel to the user without a change.
		// It is the only clue to find the fault in the config.
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"latency_ms": time.Since(start).Milliseconds(),
	})
}

// notifyTestMessage makes the test message. Its text shows at once that it is
// a test, so the person who gets it does not think it is a real finding.
func notifyTestMessage(baseURL string) alerts.Message {
	return alerts.Message{
		Items: []alerts.Item{{
			FindingID: 0,
			Name:      "Test message · channel configuration OK",
			VulnClass: "Connectivity test",
			Severity:  "low",
			Summary:   "This is a test message from a Lantern notification channel; receiving it means the channel configuration works.",
			Assets:    []string{"lantern.example.com"},
			DetailURL: baseURL,
		}},
		HomeURL: baseURL,
	}
}

// notifierBaseURL reads the external address for the links back.
func (s *Server) notifierBaseURL(pg *db.DB) string {
	return trimTrailingSlash(notifySetting(pg, settingNotifyPublicBaseURL))
}

func (s *Server) notifyListDeliveries(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f := db.NotificationDeliveryFilter{
		State:     r.URL.Query().Get("state"),
		EventKind: r.URL.Query().Get("event_kind"),
	}
	if v := r.URL.Query().Get("channel_id"); v != "" {
		f.ChannelID = int64(atoiDefault(v, 0))
	}
	page := queryInt(r, "page", 1)
	pageSize := queryInt(r, "page_size", 50)
	items, total, err := pg.ListNotificationDeliveries(r.Context(), f, page, pageSize)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]notifyDeliveryDTO, 0, len(items))
	for _, dl := range items {
		out = append(out, toNotifyDeliveryDTO(dl))
	}
	writeJSON(w, 200, map[string]any{"deliveries": out, "total": total, "page": page, "page_size": pageSize})
}

func (s *Server) notifyRetryDelivery(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid delivery id")
		return
	}
	if err := pg.RetryNotificationDelivery(r.Context(), id); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// notifyChannelLookupErr writes 404 for "channel not found" and 500 for each
// other error.
func notifyChannelLookupErr(w http.ResponseWriter, err error) {
	if errors.Is(err, db.ErrNotificationChannelNotFound) {
		writeErr(w, 404, "notification channel not found")
		return
	}
	writeErr(w, 500, err.Error())
}
