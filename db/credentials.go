package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// Settings keys and agent key for credential intelligence jobs.
const (
	SettingCredentialAgent   = "credential_" + "agent_enabled"
	SettingCredentialTraffic = "credential_" + "traffic_binding"
	CredentialAgentKey       = "credential_" + "processor"
)

// CredentialAccount holds extracted account details from an intelligence item.
type CredentialAccount struct {
	Label    string `json:"label,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Token    string `json:"token,omitempty"`
	Cookie   string `json:"cookie,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

// CredentialTraffic holds a verified traffic reference and bounded excerpt.
type CredentialTraffic struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Method   string `json:"method"`
	Status   int    `json:"status"`
	Side     string `json:"side"`
	Excerpt  string `json:"excerpt"`
	Accounts []int  `json:"accounts"`
}

// CredentialAnalysis holds credential job state, lease metadata, and results.
type CredentialAnalysis struct {
	ConversationID int64               `json:"conversation_id,omitempty"`
	ForceExtract   bool                `json:"force_extract,omitempty"`
	TrafficNote    string              `json:"traffic_note,omitempty"`
	State          string              `json:"state"`
	Lease          string              `json:"lease,omitempty"`
	LeaseUntil     time.Time           `json:"lease_until,omitempty"`
	SourceHash     string              `json:"source_hash,omitempty"`
	Method         string              `json:"method,omitempty"`
	Accounts       []CredentialAccount `json:"accounts"`
	Traffic        []CredentialTraffic `json:"traffic"`
	TrafficState   string              `json:"traffic_state"`
	Note           string              `json:"note,omitempty"`
	Error          string              `json:"error,omitempty"`
	Model          string              `json:"model,omitempty"`
	InputTokens    int                 `json:"input_tokens"`
	OutputTokens   int                 `json:"output_tokens"`
	ProcessedAt    *time.Time          `json:"processed_at,omitempty"`
}

// CredentialSourceHash returns the SHA-256 hex digest of credential source text.
func CredentialSourceHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	out := hex.EncodeToString(sum[:])
	assert.That(len(out) == 64, "credential source hash must be 64 hex chars")
	return out
}

// SetCredentialAgentSettings updates the credential agent and traffic link flags.
func (d *DB) SetCredentialAgentSettings(ctx context.Context, enabled, binding *bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	return d.SetIntelligenceSettings(ctx, nil, enabled, binding)
}

// SetIntelligenceSettings atomically updates intelligence, credential agent, and traffic link flags.
func (d *DB) SetIntelligenceSettings(ctx context.Context, recording, enabled, binding *bool) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if _, lockErr := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(7337741006)`); lockErr != nil {
		return lockErr
	}
	record, on, bind, err := loadIntelligenceSettingFlagsTx(ctx, tx)
	if err != nil {
		return err
	}
	record, on, bind, err = resolveIntelligenceSettingFlags(record, on, bind, recording, enabled, binding)
	if err != nil {
		return err
	}
	for _, entry := range []struct {
		key string
		val bool
	}{
		{SettingTaskIntelligence, record},
		{SettingCredentialAgent, on},
		{SettingCredentialTraffic, bind},
	} {
		if _, execErr := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`, entry.key, strconv.FormatBool(entry.val)); execErr != nil {
			return execErr
		}
	}
	return tx.Commit()
}

func loadIntelligenceSettingFlagsTx(ctx context.Context, tx *sql.Tx) (record, on, bind bool, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	record, err = loadBoolSettingTx(ctx, tx, SettingTaskIntelligence, DefaultTaskIntelligence)
	if err != nil {
		return false, false, false, err
	}
	on, err = loadBoolSettingTx(ctx, tx, SettingCredentialAgent, false)
	if err != nil {
		return false, false, false, err
	}
	bind, err = loadBoolSettingTx(ctx, tx, SettingCredentialTraffic, false)
	if err != nil {
		return false, false, false, err
	}
	return record, on, bind, nil
}

func loadBoolSettingTx(ctx context.Context, tx *sql.Tx, key string, fallback bool) (bool, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(key != "", "setting key must not be empty")
	var value string
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return fallback, nil
	}
	if err != nil {
		return false, err
	}
	return value == "true" || value == "1", nil
}

func resolveIntelligenceSettingFlags(record, on, bind bool, recording, enabled, binding *bool) (outRecord, outOn, outBind bool, err error) {
	if recording != nil {
		record = *recording
	}
	if enabled != nil {
		on = *enabled
	}
	if binding != nil {
		bind = *binding
	}
	if !record {
		if enabled != nil && *enabled {
			return false, false, false, fmt.Errorf("%w: enable Automatic Agent recording first, then the Credential processing Agent", ErrIntelligenceInvalid)
		}
		if binding != nil && *binding {
			return false, false, false, fmt.Errorf("%w: enable Automatic Agent recording and then the Credential processing Agent, in that order", ErrIntelligenceInvalid)
		}
		on = false
		bind = false
	}
	if !on {
		if binding != nil && *binding {
			return false, false, false, fmt.Errorf("%w: enable the Credential processing Agent first, then Bind traffic", ErrIntelligenceInvalid)
		}
		bind = false
	}
	assert.That(!bind || (record && on), "traffic link requires intelligence and credential agent enabled")
	return record, on, bind, nil
}

// ClaimCredentialJob leases one eligible credential intelligence job for a worker.
func (d *DB) ClaimCredentialJob(ctx context.Context, bind bool, taskID int64) (*Intelligence, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT i.id FROM task_intelligence i JOIN tasks t ON t.id=i.task_id
 WHERE i.kind='credential' AND EXISTS(SELECT 1 FROM settings WHERE key='credential_agent_enabled' AND value IN ('true','1')) AND NOT EXISTS(SELECT 1 FROM settings WHERE key='task_intelligence_enabled' AND value NOT IN ('true','1')) AND ($2::bigint=0 OR i.task_id=$2) AND t.deleted_at IS NULL AND t.archived_at IS NULL
 AND NOT EXISTS(SELECT 1 FROM task_archives a WHERE a.task_id=t.id AND a.state IN ('archive_queued','archiving','restore_queued','restoring','delete_queued','deleting'))
 AND (i.credential_analysis IS NULL OR i.credential_analysis->>'state'='queued'
 OR (i.credential_analysis->>'state'='processing' AND (i.credential_analysis->>'lease_until')::timestamptz < now())
 OR ($1 AND i.credential_analysis->>'state'='ready' AND i.credential_analysis->>'traffic_state'='off'))
 ORDER BY i.id FOR UPDATE OF i SKIP LOCKED LIMIT 1`, bind, taskID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	token := make([]byte, 16)
	if _, randErr := rand.Read(token); randErr != nil {
		return nil, randErr
	}
	patch, err := json.Marshal(map[string]any{"state": "processing", "lease": hex.EncodeToString(token), "lease_until": time.Now().UTC().Add(3 * time.Minute)})
	if err != nil {
		return nil, err
	}
	if _, execErr := tx.ExecContext(ctx, `UPDATE task_intelligence SET credential_analysis=COALESCE(credential_analysis,'{}'::jsonb)||$2::jsonb WHERE id=$1`, id, string(patch)); execErr != nil {
		return nil, execErr
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return nil, commitErr
	}
	return d.GetIntelligence(ctx, id)
}

// FinishCredentialJob commits one credential job result under the settings lock.
func (d *DB) FinishCredentialJob(ctx context.Context, item *Intelligence, result CredentialAnalysis) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(item != nil, "item must not be nil")
	assert.That(item.Credentials != nil, "item.Credentials must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if _, lockErr := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(7337741006)`); lockErr != nil {
		return lockErr
	}
	var enabled, binding bool
	if scanErr := tx.QueryRowContext(ctx, `SELECT (EXISTS(SELECT 1 FROM settings WHERE key=$1 AND value IN ('true','1')) AND NOT EXISTS(SELECT 1 FROM settings WHERE key='task_intelligence_enabled' AND value NOT IN ('true','1'))),EXISTS(SELECT 1 FROM settings WHERE key=$2 AND value IN ('true','1'))`, SettingCredentialAgent, SettingCredentialTraffic).Scan(&enabled, &binding); scanErr != nil {
		return scanErr
	}
	if !enabled {
		if _, execErr := tx.ExecContext(ctx, `UPDATE task_intelligence SET credential_analysis=credential_analysis||'{"state":"queued"}'::jsonb WHERE id=$1 AND credential_analysis->>'lease'=$2`, item.ID, item.Credentials.Lease); execErr != nil {
			return execErr
		}
		return tx.Commit()
	}
	if !binding {
		result.Traffic = item.Credentials.Traffic
		result.TrafficState = "off"
		result.TrafficNote = ""
	}
	result.Lease = ""
	result.LeaseUntil = time.Time{}
	now := time.Now().UTC()
	result.ProcessedAt = &now
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if _, execErr := tx.ExecContext(ctx, `UPDATE task_intelligence i SET credential_analysis=$3::jsonb
 WHERE i.id=$1 AND i.credential_analysis->>'lease'=$2
 AND EXISTS(SELECT 1 FROM tasks t WHERE t.id=i.task_id AND t.deleted_at IS NULL AND t.archived_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM task_archives a WHERE a.task_id=i.task_id AND a.state IN ('archive_queued','archiving','restore_queued','restoring','delete_queued','deleting'))`, item.ID, item.Credentials.Lease, string(raw)); execErr != nil {
		return execErr
	}
	return tx.Commit()
}

// RetryCredentialJob queues one non-active credential intelligence record for re-run.
func (d *DB) RetryCredentialJob(ctx context.Context, taskID, id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	result, err := d.ExecContext(ctx, `UPDATE task_intelligence i SET credential_analysis=COALESCE(credential_analysis,'{}'::jsonb)||'{"state":"queued","error":"","force_extract":true}'::jsonb
 WHERE id=$1 AND task_id=$2 AND kind='credential'
 AND COALESCE(credential_analysis->>'state','')<>'processing'
 AND EXISTS(SELECT 1 FROM tasks t WHERE t.id=i.task_id AND t.deleted_at IS NULL AND t.archived_at IS NULL)`, id, taskID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrIntelligenceNotFound
	}
	return nil
}
