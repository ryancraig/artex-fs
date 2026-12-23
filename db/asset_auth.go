package db

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// Credential source constants and size limits for asset and company auth entries.
const (
	AuthSourceOperator = "operator"
	AuthSourceAgent    = "agent"

	MaxAuthEntries  = 50
	MaxAuthValueLen = 16 << 10
)

// Sentinel errors returned by asset credential mutations.
const (
	ErrAssetNotFound        = sentinelError("asset not found")
	ErrAssetAuthUnsupported = sentinelError("credentials can only be stored on service and ip assets")
)

// AuthTypes returns the standard credential secret types.
func AuthTypes() []string {
	types := []string{"password", "token", "api_key", "cookie", "ssh_key", "hash", "other"}
	assert.That(len(types) == 7, "auth types vocabulary must have 7 entries")
	return types
}

// AuthStatuses returns the accepted credential status values.
func AuthStatuses() []string {
	statuses := []string{"unverified", "valid", "invalid"}
	assert.That(len(statuses) == 3, "auth statuses vocabulary must have 3 entries")
	return statuses
}

func authStringFields() []string {
	fields := []string{"type", "username", "password", "token", "description", "status", "source"}
	assert.That(len(fields) == 7, "auth string fields must have 7 entries")
	return fields
}

// NormalizeAuth validates credential entries and normalizes standard fields.
func NormalizeAuth(items []map[string]any, source string, forceSource bool) ([]map[string]any, error) {
	if source != AuthSourceOperator && source != AuthSourceAgent {
		return nil, fmt.Errorf("unknown credential source %q", source)
	}
	if len(items) > MaxAuthEntries {
		return nil, fmt.Errorf("too many credentials on one asset: %d (limit %d)", len(items), MaxAuthEntries)
	}
	out := make([]map[string]any, 0, len(items))
	for i, in := range items {
		entry, err := normalizeAuthEntry(in, i+1, source, forceSource)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	assert.That(len(out) == len(items), "normalized auth entry count mismatch")
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func normalizeAuthEntry(in map[string]any, index int, source string, forceSource bool) (map[string]any, error) {
	assert.That(index > 0, "credential index must be positive")
	entry := make(map[string]any, len(in)+1)
	for k, v := range in {
		entry[k] = v
	}
	if err := validateAuthStringFields(entry, index); err != nil {
		return nil, err
	}
	username := strings.TrimSpace(authField(entry, "username"))
	setAuthField(entry, "username", username)
	password, token := authField(entry, "password"), authField(entry, "token")
	if username == "" && password == "" && token == "" {
		return nil, fmt.Errorf("credential %d: give at least one of username, password or token", index)
	}
	entry["type"] = resolveAuthType(authField(entry, "type"), password, token)
	status := strings.ToLower(strings.TrimSpace(authField(entry, "status")))
	statuses := AuthStatuses()
	if status != "" && !slices.Contains(statuses, status) {
		return nil, fmt.Errorf("credential %d: status must be one of %s", index, strings.Join(statuses, ", "))
	}
	setAuthField(entry, "status", status)
	current := strings.ToLower(strings.TrimSpace(authField(entry, "source")))
	if forceSource || (current != AuthSourceOperator && current != AuthSourceAgent) {
		current = source
	}
	entry["source"] = current
	assert.That(entry["source"] != "", "normalized credential source must not be empty")
	return entry, nil
}

func validateAuthStringFields(entry map[string]any, index int) error {
	assert.That(entry != nil, "auth entry map must not be nil")
	assert.That(index > 0, "credential index must be positive")
	for _, k := range authStringFields() {
		v, ok := entry[k]
		if !ok {
			continue
		}
		s, isString := v.(string)
		if !isString {
			if v == nil {
				delete(entry, k)
				continue
			}
			return fmt.Errorf("credential %d: %s must be a string", index, k)
		}
		if len(s) > MaxAuthValueLen {
			return fmt.Errorf("credential %d: %s is too long (limit %d bytes)", index, k, MaxAuthValueLen)
		}
		if s == "" {
			delete(entry, k)
		}
	}
	return nil
}

func resolveAuthType(raw, password, token string) string {
	typ := strings.ToLower(strings.TrimSpace(raw))
	if typ != "" {
		return typ
	}
	switch {
	case password != "":
		return "password"
	case token != "":
		return "token"
	default:
		assert.That(password == "", "precondition failed: password == ''")
		assert.That(token == "", "precondition failed: token == ''")
		return "other"
	}
}

func authField(entry map[string]any, key string) string {
	assert.That(entry != nil, "auth entry map must not be nil")
	s, ok := entry[key].(string)
	if !ok {
		return ""
	}
	return s
}

func setAuthField(entry map[string]any, key, value string) {
	assert.That(entry != nil, "auth entry map must not be nil")
	assert.That(key != "", "auth field key must not be empty")
	if value == "" {
		delete(entry, key)
		return
	}
	entry[key] = value
}

func authMergeExpr(incoming string) string {
	assert.That(incoming != "", "incoming auth SQL expression must not be empty")
	expr := `(
        SELECT COALESCE(array_agg(merged.elem ORDER BY merged.ord), '{}'::jsonb[])
        FROM (
            SELECT DISTINCT ON (
                lower(COALESCE(u.elem->>'type','')), COALESCE(u.elem->>'username',''),
                COALESCE(u.elem->>'password',''), COALESCE(u.elem->>'token','')
            ) u.elem, u.ord
            FROM unnest(assets.auth || ` + incoming + `) WITH ORDINALITY AS u(elem, ord)
            ORDER BY lower(COALESCE(u.elem->>'type','')), COALESCE(u.elem->>'username',''),
                     COALESCE(u.elem->>'password',''), COALESCE(u.elem->>'token',''), u.ord
        ) merged
    )`
	assert.That(strings.Contains(expr, incoming), "auth merge SQL must include incoming expression")
	return expr
}

func authMergeExcludedSQL() string {
	expr := authMergeExpr("EXCLUDED.auth")
	assert.That(expr != "", "auth merge excluded SQL must not be empty")
	return expr
}

// SetAssetAuth replaces the credentials stored on a service or IP asset.
func (s *AssetStore) SetAssetAuth(id int64, items []map[string]any) error {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	authJSON, err := marshalJSONBArray(items)
	if err != nil {
		return err
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(
		`UPDATE assets SET auth = $1::jsonb[] WHERE id = $2 AND type IN ('service','ip')`,
		authJSON, id)
	if err != nil {
		return err
	}
	return s.authWriteResult(res, id)
}

// AppendAssetAuth merges credentials into a service or IP asset.
func (s *AssetStore) AppendAssetAuth(id int64, items []map[string]any) error {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	if len(items) == 0 {
		return nil
	}
	assert.That(len(items) > 0, "items must not be empty")
	authJSON, err := marshalJSONBArray(items)
	if err != nil {
		return err
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(
		`UPDATE assets SET auth = `+authMergeExpr("$1::jsonb[]")+` WHERE id = $2 AND type IN ('service','ip')`,
		authJSON, id)
	if err != nil {
		return err
	}
	return s.authWriteResult(res, id)
}

func (s *AssetStore) authWriteResult(res sql.Result, id int64) error {
	assert.That(s.db != nil, "asset store DB must not be nil")
	assert.That(s != nil, "asset store must not be nil")
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var typ string
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	if scanErr := s.db.queryRowBG(`SELECT type FROM assets WHERE id = $1`, id).Scan(&typ); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return ErrAssetNotFound
		}
		return scanErr
	}
	return ErrAssetAuthUnsupported
}
