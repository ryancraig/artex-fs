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
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

// SettingMCPServerEnabled controls access to the /mcp endpoint.
const SettingMCPServerEnabled = "mcp_server_enabled"

// SettingMCPServerAccess stores the /mcp source allowlist and trusted proxies as JSON.
const SettingMCPServerAccess = "mcp_server_access"

// API token scope identifiers.
const (
	APIScopeRead        = "read"
	APIScopeTaskCreate  = "task:create"
	APIScopeTaskControl = "task:control"
)

// API token prefix and validation bounds.
const (
	// APITokenPrefix marks generated MCP API tokens for secret scanners.
	APITokenPrefix       = "lantern_" + "mcp_"
	MaxAPITokenNameRunes = 80
	MaxAPITokenCompanies = 50
	MaxAPITokenLimit     = 10000
	mcpAuditKeep         = 20000
)

// API token sentinel errors.
const (
	ErrAPITokenInvalid  = sentinelError("invalid api token")
	ErrAPITokenNotFound = sentinelError("api token not found")
)

// APIToken is one revocable credential for external MCP clients.
type APIToken struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	Prefix          string     `json:"token_prefix"`
	Scopes          []string   `json:"scopes"`
	CompanyIDs      []int64    `json:"company_ids"`
	MaxActiveTasks  int        `json:"max_active_tasks"`
	MaxTasksPerHour int        `json:"max_tasks_per_hour"`
	ExpiresAt       *time.Time `json:"expires_at"`
	LastUsedAt      *time.Time `json:"last_used_at"`
	RevokedAt       *time.Time `json:"revoked_at"`
	CreatedAt       time.Time  `json:"created_at"`
}

// Usable reports if the token is active at now.
func (t *APIToken) Usable(now time.Time) bool {
	return t != nil && t.RevokedAt == nil && (t.ExpiresAt == nil || now.Before(*t.ExpiresAt))
}

// HasScope reports if the token includes scope.
func (t *APIToken) HasScope(scope string) bool {
	if t == nil {
		return false
	}
	for _, s := range t.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// APITokenInput holds caller-supplied fields for a new API token.
type APITokenInput struct {
	Name            string
	Scopes          []string
	CompanyIDs      []int64
	MaxActiveTasks  int
	MaxTasksPerHour int
	ExpiresAt       *time.Time
}

func normalizeAPITokenScopes(raw []string) ([]string, error) {
	seen := map[string]bool{}
	scopes := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s != APIScopeRead && s != APIScopeTaskCreate && s != APIScopeTaskControl {
			return nil, fmt.Errorf("%w: unknown permission scope %q", ErrAPITokenInvalid, s)
		}
		if !seen[s] {
			seen[s] = true
			scopes = append(scopes, s)
		}
	}
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w: select at least one permission scope", ErrAPITokenInvalid)
	}
	assert.That(len(scopes) > 0, "scopes must not be empty")
	sort.Strings(scopes)
	return scopes, nil
}

func normalizeAPITokenCompanies(raw []int64) ([]int64, error) {
	seen := map[int64]bool{}
	companies := make([]int64, 0, len(raw))
	for _, id := range raw {
		if id <= 0 {
			return nil, fmt.Errorf("%w: invalid company id", ErrAPITokenInvalid)
		}
		if !seen[id] {
			seen[id] = true
			companies = append(companies, id)
		}
	}
	if len(companies) > MaxAPITokenCompanies {
		return nil, fmt.Errorf("%w: at most %d companies can be specified", ErrAPITokenInvalid, MaxAPITokenCompanies)
	}
	sort.Slice(companies, func(i, j int) bool { return companies[i] < companies[j] })
	return companies, nil
}

// NormalizeAPITokenInput checks and normalizes a new API token definition.
func NormalizeAPITokenInput(in APITokenInput) (APITokenInput, error) {
	in.Name = strings.Join(strings.Fields(in.Name), " ")
	if in.Name == "" {
		return in, fmt.Errorf("%w: name is required", ErrAPITokenInvalid)
	}
	if utf8.RuneCountInString(in.Name) > MaxAPITokenNameRunes {
		return in, fmt.Errorf("%w: name must be at most %d characters", ErrAPITokenInvalid, MaxAPITokenNameRunes)
	}
	scopes, err := normalizeAPITokenScopes(in.Scopes)
	if err != nil {
		return in, err
	}
	in.Scopes = scopes
	companies, err := normalizeAPITokenCompanies(in.CompanyIDs)
	if err != nil {
		return in, err
	}
	in.CompanyIDs = companies
	if in.MaxActiveTasks < 0 || in.MaxActiveTasks > MaxAPITokenLimit ||
		in.MaxTasksPerHour < 0 || in.MaxTasksPerHour > MaxAPITokenLimit {
		return in, fmt.Errorf("%w: quotas must be between 0 and %d", ErrAPITokenInvalid, MaxAPITokenLimit)
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		return in, fmt.Errorf("%w: expiry time must be later than the current time", ErrAPITokenInvalid)
	}
	return in, nil
}

// HashAPIToken returns the SHA-256 hex digest of a plaintext token.
func HashAPIToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// NewAPITokenPlaintext creates a random plaintext API token.
func NewAPITokenPlaintext() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return APITokenPrefix + hex.EncodeToString(buf), nil
}

const mcpKeySelectCols = `id, name, token_prefix, scopes, company_ids, max_active_tasks,
       max_tasks_per_hour, expires_at, last_used_at, revoked_at, created_at`

func nullTimePtr(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	v := nt.Time
	return &v
}

func scanAPIToken(row interface{ Scan(...any) error }) (*APIToken, error) {
	assert.That(row != nil, "row scanner must not be nil")
	var (
		t                         APIToken
		scopes, companies         []byte
		expires, lastUsed, revoke sql.NullTime
	)
	if err := row.Scan(&t.ID, &t.Name, &t.Prefix, &scopes, &companies, &t.MaxActiveTasks,
		&t.MaxTasksPerHour, &expires, &lastUsed, &revoke, &t.CreatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(scopes, &t.Scopes); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(companies, &t.CompanyIDs); err != nil {
		return nil, err
	}
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	if t.CompanyIDs == nil {
		t.CompanyIDs = []int64{}
	}
	t.ExpiresAt = nullTimePtr(expires)
	t.LastUsedAt = nullTimePtr(lastUsed)
	t.RevokedAt = nullTimePtr(revoke)
	return &t, nil
}

// CreateAPIToken stores a new API token and returns the record and its plaintext.
func (d *DB) CreateAPIToken(in APITokenInput) (*APIToken, string, error) {
	assert.That(d != nil, "DB must not be nil")
	in, err := NormalizeAPITokenInput(in)
	if err != nil {
		return nil, "", err
	}
	plaintext, err := NewAPITokenPlaintext()
	if err != nil {
		return nil, "", err
	}
	scopes, err := json.Marshal(in.Scopes)
	if err != nil {
		return nil, "", err
	}
	assert.That(len(scopes) > 0, "marshaled JSON must not be empty")
	companies, err := json.Marshal(in.CompanyIDs)
	if err != nil {
		return nil, "", err
	}
	assert.That(len(companies) > 0, "marshaled JSON must not be empty")
	var expires any
	if in.ExpiresAt != nil {
		expires = *in.ExpiresAt
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	t, err := scanAPIToken(d.queryRowBG(`
INSERT INTO api_tokens(name, token_hash, token_prefix, scopes, company_ids, max_active_tasks, max_tasks_per_hour, expires_at)
VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8)
RETURNING `+mcpKeySelectCols, in.Name, HashAPIToken(plaintext), plaintext[:len(APITokenPrefix)+6],
		string(scopes), string(companies), in.MaxActiveTasks, in.MaxTasksPerHour, expires))
	if err != nil {
		return nil, "", err
	}
	return t, plaintext, nil
}

// ListAPITokens returns all API tokens in newest-first order.
func (d *DB) ListAPITokens() (out []*APIToken, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT ` + mcpKeySelectCols + ` FROM api_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []*APIToken{}
	for rows.Next() {
		t, scanErr := scanAPIToken(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, t)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// APITokenByHash returns the token with token_hash equal to hash, or nil if absent.
func (d *DB) APITokenByHash(hash string) (*APIToken, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	t, err := scanAPIToken(d.queryRowBG(`SELECT `+mcpKeySelectCols+` FROM api_tokens WHERE token_hash=$1`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

// TouchAPIToken updates last_used_at at most once per minute for a token.
func (d *DB) TouchAPIToken(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`
UPDATE api_tokens SET last_used_at = now()
WHERE id=$1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id)
	return err
}

// RevokeAPIToken marks an API token as revoked.
func (d *DB) RevokeAPIToken(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE id=$1`, id)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAPITokenNotFound
	}
	return nil
}

// DeleteAPIToken deletes one API token row by ID.
func (d *DB) DeleteAPIToken(id int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`DELETE FROM api_tokens WHERE id=$1`, id)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAPITokenNotFound
	}
	return nil
}

// RecordAPITokenTask records that tokenID created taskID.
func (d *DB) RecordAPITokenTask(tokenID, taskID int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	_, err := d.execBG(`INSERT INTO api_token_tasks(token_id, task_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, tokenID, taskID)
	return err
}

// APITokenTaskUsage returns the last-hour task count and all task IDs created by tokenID.
func (d *DB) APITokenTaskUsage(tokenID int64) (lastHour int, taskIDs []int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`
SELECT task_id, created_at > now() - interval '1 hour' FROM api_token_tasks WHERE token_id=$1`, tokenID)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var (
			id     int64
			recent bool
		)
		if scanErr := rows.Scan(&id, &recent); scanErr != nil {
			return 0, nil, scanErr
		}
		taskIDs = append(taskIDs, id)
		if recent {
			lastHour++
		}
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return lastHour, taskIDs, rows.Err()
}

// MCPAuditEntry is one recorded MCP tool call.
type MCPAuditEntry struct {
	ID         int64     `json:"id"`
	TokenID    int64     `json:"token_id"`
	TokenName  string    `json:"token_name"`
	Tool       string    `json:"tool"`
	Args       string    `json:"args"`
	OK         bool      `json:"ok"`
	Result     string    `json:"result"`
	RemoteAddr string    `json:"remote_addr"`
	DurationMS int64     `json:"duration_ms"`
	Delegator  string    `json:"delegator,omitempty"`
	Agent      string    `json:"agent,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// InsertMCPAudit inserts one audit row and trims rows older than mcpAuditKeep.
func (d *DB) InsertMCPAudit(e MCPAuditEntry) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var id int64
	if err := d.queryRowBG(`
INSERT INTO mcp_audit_log(token_id, token_name, tool, args, ok, result, remote_addr, duration_ms, delegator, agent)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
		e.TokenID, e.TokenName, e.Tool, e.Args, e.OK, e.Result, e.RemoteAddr, e.DurationMS, e.Delegator, e.Agent).Scan(&id); err != nil {
		return err
	}
	_, err := d.execBG(`DELETE FROM mcp_audit_log WHERE id <= $1`, id-mcpAuditKeep)
	return err
}

// ListMCPAudit returns recent MCP audit rows, optionally filtered by tokenID.
func (d *DB) ListMCPAudit(tokenID int64, limit int) (out []MCPAuditEntry, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	assert.That(limit > 0, "query limit must be positive")
	rows, err := d.queryBG(`
SELECT id, token_id, token_name, tool, args, ok, result, remote_addr, duration_ms, delegator, agent, created_at
FROM mcp_audit_log WHERE ($1 = 0 OR token_id = $1) ORDER BY id DESC LIMIT $2`, tokenID, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []MCPAuditEntry{}
	for rows.Next() {
		var e MCPAuditEntry
		if scanErr := rows.Scan(&e.ID, &e.TokenID, &e.TokenName, &e.Tool, &e.Args, &e.OK, &e.Result, &e.RemoteAddr, &e.DurationMS, &e.Delegator, &e.Agent, &e.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, e)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// maxAgentTaskRows limits the rows that AgentTaskUsage reads.
const maxAgentTaskRows = 2 * MaxAPITokenLimit

// AgentTaskUsage counts the tasks that an ACP Agent started in the last hour,
// and returns the IDs of its tasks that can still run. Deleted tasks count for
// the hour, so a delete does not give quota back.
func (d *DB) AgentTaskUsage(ctx context.Context, agent string) (lastHour int, openIDs []int64, err error) {
	assert.That(d != nil && ctx != nil, "DB and context must not be nil")
	assert.That(agent != "", "an ACP Agent has an ID")
	rows, err := d.QueryContext(ctx, `
SELECT id, created_at > now() - interval '1 hour',
       deleted_at IS NULL AND status NOT IN ('done','failed','timeout')
FROM tasks
WHERE agent=$1 AND (created_at > now() - interval '1 hour'
      OR (deleted_at IS NULL AND status NOT IN ('done','failed','timeout')))
LIMIT $2`, agent, maxAgentTaskRows)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var (
			id           int64
			recent, open bool
		)
		if scanErr := rows.Scan(&id, &recent, &open); scanErr != nil {
			return 0, nil, scanErr
		}
		if recent {
			lastHour++
		}
		if open {
			openIDs = append(openIDs, id)
		}
	}
	assert.That(lastHour <= maxAgentTaskRows && len(openIDs) <= maxAgentTaskRows, "the counts stay in the row limit")
	return lastHour, openIDs, rows.Err()
}
