package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

// Company is a row in the companies table.
type Company struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	NKey      string  `json:"nkey"`
	Logo      *string `json:"logo,omitempty"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

// CompanyWithScope extends Company with its scope rules and asset count.
type CompanyWithScope struct {
	Company
	Scope      []ScopeRule `json:"scope"`
	AssetCount int         `json:"asset_count"`

	// LoadCompanyAuth fills Auth for operator endpoints.
	// List methods leave it empty so agent tools do not carry credentials.
	Auth []map[string]any `json:"auth,omitempty"`
}

// CompanyScopeCreateResult summarizes a created company and its initial scope rules.
type CompanyScopeCreateResult struct {
	ID               int64
	Added            int
	Skipped          int
	Invalid          int
	ValidationErrors []string
}

// ScopeRule is one company_scope row.
type ScopeRule struct {
	ID        int64  `json:"id"`
	CompanyID int64  `json:"company_id"`
	Kind      string `json:"kind"`
	Domain    string `json:"domain,omitempty"`
	Net       string `json:"net,omitempty"`
	Value     string `json:"value,omitempty"`
	Raw       string `json:"raw"`
	Reason    string `json:"reason,omitempty"`
}

// CompanyStore operates on the companies and company_scope tables.
type CompanyStore struct{ db *DB }

// Sentinel errors for company store operations.
const (
	ErrCompanyNameConflict = sentinelError("company name already exists")
	ErrCompanyNotFound     = sentinelError("company not found")
)

// Rune length limits for company scope text values.
const (
	MaxCompanyScopeRawRunes   = 1024
	MaxCompanyScopeValueRunes = 1024
)

// CompanyScopeValidationError identifies a client-correctable scope error.
type CompanyScopeValidationError struct{ Message string }

// Error returns the scope error message.
func (e *CompanyScopeValidationError) Error() string { return e.Message }

// ValidateCompanyScopeInputBounds enforces per-rule rune limits before parse.
func ValidateCompanyScopeInputBounds(inputs []ScopeInput) error {
	for i, input := range inputs {
		if utf8.RuneCountInString(input.Value) > MaxCompanyScopeRawRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope rule %d raw value too long: at most %d characters", i+1, MaxCompanyScopeRawRunes,
			)}
		}
	}
	return nil
}

// Advisory lock key for serialized company scope writes.
const companyScopeMutationLock int64 = 7337741003

// Companies returns the company store.
func (d *DB) Companies() *CompanyStore {
	assert.That(d != nil, "DB must not be nil")
	return &CompanyStore{db: d}
}

func companyNKey(name string) string {
	return strings.Join(strings.Fields(strings.ToLower(name)), " ")
}

// UpsertCompany creates or updates a company by name.
func (s *CompanyStore) UpsertCompany(name, logo string) (id int64, created bool, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	nkey := companyNKey(name)
	var logoVal any
	if logo != "" {
		logoVal = logo
	}
	err = s.db.queryRowBG(`
INSERT INTO companies(name, nkey, logo)
VALUES ($1, $2, $3)
ON CONFLICT (nkey) DO UPDATE SET
    name = EXCLUDED.name,
    logo = COALESCE(EXCLUDED.logo, companies.logo),
    updated_at = now()
RETURNING id, (xmax = 0)`, name, nkey, logoVal).Scan(&id, &created)
	return id, created, err
}

// CreateCompanyWithScope inserts a company, its valid scope rules, and derived ownership.
func (s *CompanyStore) CreateCompanyWithScope(name, logo string, inputs []ScopeInput, reason string) (CompanyScopeCreateResult, error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	var out CompanyScopeCreateResult
	rules, invalid, validationErrors, err := prepareCompanyScopeInputs(inputs)
	out.Invalid = invalid
	out.ValidationErrors = validationErrors
	if err != nil {
		return out, err
	}
	tx, err := s.db.beginBG()
	if err != nil {
		return out, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := lockCompanyScopeMutation(s.db.reqCtx, tx); lockErr != nil {
		return out, lockErr
	}
	out.ID, err = insertCompanyTx(s.db.reqCtx, tx, name, logo)
	if err != nil {
		return out, err
	}
	added, skipped, needsRecompute, err := insertScopeRulesTx(s.db.reqCtx, tx, out.ID, rules, reason)
	if err != nil {
		return out, err
	}
	out.Added = added
	out.Skipped = skipped
	if needsRecompute {
		if recompErr := recomputeAndLogTx(s.db.reqCtx, tx); recompErr != nil {
			return out, recompErr
		}
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return out, commitErr
	}
	assert.That(out.ID > 0, "created company ID must be positive")
	return out, nil
}

func prepareCompanyScopeInputs(inputs []ScopeInput) (rules []ParsedScope, invalid int, validationErrors []string, err error) {
	if boundErr := ValidateCompanyScopeInputBounds(inputs); boundErr != nil {
		return nil, 0, nil, boundErr
	}
	rules, invalid, validationErrors = parseScopeInputs(inputs)
	if boundErr := validateParsedScopeBounds(rules); boundErr != nil {
		return nil, invalid, validationErrors, boundErr
	}
	assert.That(len(rules)+invalid == len(inputs), "parsed plus invalid rules must equal input count")
	return rules, invalid, validationErrors, nil
}

func insertCompanyTx(ctx context.Context, tx *sql.Tx, name, logo string) (int64, error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	nkey := companyNKey(name)
	var logoVal any
	if logo != "" {
		logoVal = logo
	}
	var id int64
	err := tx.QueryRowContext(ctx, `
INSERT INTO companies(name, nkey, logo)
VALUES ($1, $2, $3)
ON CONFLICT (nkey) DO NOTHING
RETURNING id`, name, nkey, logoVal).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrCompanyNameConflict
		}
		return 0, err
	}
	assert.That(id > 0, "inserted company ID must be positive")
	return id, nil
}

func recomputeAndLogTx(ctx context.Context, tx *sql.Tx) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	warning, err := recomputeAttributionTx(ctx, tx)
	if err != nil {
		return err
	}
	logAttributionWarning(warning)
	return nil
}

// GetCompany returns one company by ID, or nil when absent.
func (s *CompanyStore) GetCompany(id int64) (*Company, error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	c := &Company{}
	err := s.db.queryRowBG(`
SELECT id, name, nkey, logo, created_at::text, updated_at::text
FROM companies WHERE id = $1`, id).Scan(
		&c.ID, &c.Name, &c.NKey, &c.Logo, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// GetCompanyByName returns one company by normalized name, or nil when absent.
func (s *CompanyStore) GetCompanyByName(name string) (*Company, error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	nkey := companyNKey(name)
	c := &Company{}
	err := s.db.queryRowBG(`
SELECT id, name, nkey, logo, created_at::text, updated_at::text
FROM companies WHERE nkey = $1`, nkey).Scan(
		&c.ID, &c.Name, &c.NKey, &c.Logo, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// UpsertByName creates the company if absent and returns its ID.
func (s *CompanyStore) UpsertByName(name string) (int64, error) {
	assert.That(s != nil, "company store must not be nil")
	id, _, err := s.UpsertCompany(name, "")
	return id, err
}

// DeleteCompany deletes a company and recalculates automatic asset ownership.
func (s *CompanyStore) DeleteCompany(id int64) error {
	assert.That(s != nil, "company store must not be nil")
	_, err := s.DeleteCompanyWithAssets(id, false)
	return err
}

// DeleteCompanyWithAssets deletes a company and optionally its assets, then recalculates ownership.
func (s *CompanyStore) DeleteCompanyWithAssets(id int64, deleteAssets bool) (assetsDeleted int64, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := lockCompanyScopeMutation(s.db.reqCtx, tx); lockErr != nil {
		return 0, lockErr
	}
	if deleteAssets {
		res, delErr := s.db.txExec(tx, `DELETE FROM assets WHERE company_id = $1`, id)
		if delErr != nil {
			return 0, delErr
		}
		assetsDeleted, err = res.RowsAffected()
		if err != nil {
			return 0, err
		}
	}
	res, err := s.db.txExec(tx, `DELETE FROM companies WHERE id = $1`, id)
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	deleted, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if deleted == 0 {
		return 0, ErrCompanyNotFound
	}
	if recompErr := recomputeAndLogTx(s.db.reqCtx, tx); recompErr != nil {
		return 0, recompErr
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, commitErr
	}
	return assetsDeleted, nil
}

// ListCompanies returns all companies with their scope rules and asset counts.
func (s *CompanyStore) ListCompanies() (out []*CompanyWithScope, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	rows, err := s.db.queryBG(`
SELECT c.id, c.name, c.nkey, c.logo, c.created_at::text, c.updated_at::text,
       COUNT(DISTINCT a.id) AS asset_count
FROM companies c
LEFT JOIN assets a ON a.company_id = c.id
GROUP BY c.id
ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		cws := &CompanyWithScope{}
		if scanErr := rows.Scan(&cws.ID, &cws.Name, &cws.NKey, &cws.Logo,
			&cws.CreatedAt, &cws.UpdatedAt, &cws.AssetCount); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, cws)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	for _, cws := range out {
		cws.Scope, err = s.GetScope(cws.ID)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ListCompaniesForTask returns companies visible to a task and explicitly linked ones.
func (s *CompanyStore) ListCompaniesForTask(taskID int64) (out []*CompanyWithScope, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	if taskID <= 0 {
		return s.ListCompanies()
	}
	var shared bool
	if scanErr := s.db.queryRowBG(`SELECT share_global_assets FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&shared); scanErr != nil {
		return nil, scanErr
	}
	if shared {
		return s.ListCompanies()
	}
	rows, err := s.db.queryBG(`WITH `+directTaskContextCTE+taskAssetVisibilityCTE+`
 SELECT c.id,c.name,c.nkey,c.logo,c.created_at::text,c.updated_at::text,COUNT(a.id),
 EXISTS(SELECT 1 FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id WHERE ts.company_id=c.id AND ts.kind='company')
 FROM companies c LEFT JOIN assets a ON a.company_id=c.id AND a.id IN (SELECT id FROM visible_assets)
 WHERE a.id IS NOT NULL OR EXISTS(SELECT 1 FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id WHERE ts.company_id=c.id AND ts.kind='company')
 GROUP BY c.id ORDER BY c.name`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, linked, err := scanTaskCompanies(rows)
	if err != nil {
		return nil, err
	}
	for _, c := range out {
		if linked[c.ID] {
			c.Scope, err = s.GetScope(c.ID)
			if err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func scanTaskCompanies(rows *sql.Rows) (out []*CompanyWithScope, linked map[int64]bool, err error) {
	assert.That(rows != nil, "rows must not be nil")
	out = []*CompanyWithScope{}
	linked = map[int64]bool{}
	for rows.Next() {
		c := &CompanyWithScope{Scope: []ScopeRule{}}
		var explicit bool
		if scanErr := rows.Scan(&c.ID, &c.Name, &c.NKey, &c.Logo, &c.CreatedAt, &c.UpdatedAt, &c.AssetCount, &explicit); scanErr != nil {
			return nil, nil, scanErr
		}
		out = append(out, c)
		linked[c.ID] = explicit
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, nil, rowErr
	}
	assert.That(len(linked) == len(out), "linked map must match scanned company count")
	assert.That(out != nil, "result collection must not be nil")
	return out, linked, nil
}

// GetScope returns all scope rules for a company.
func (s *CompanyStore) GetScope(companyID int64) (out []ScopeRule, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	rows, err := s.db.queryBG(`
SELECT id, company_id, kind,
       COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), raw, COALESCE(reason,'')
FROM company_scope
WHERE company_id = $1
ORDER BY id`, companyID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = make([]ScopeRule, 0)
	for rows.Next() {
		var r ScopeRule
		if scanErr := rows.Scan(&r.ID, &r.CompanyID, &r.Kind, &r.Domain, &r.Net, &r.Value, &r.Raw, &r.Reason); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// AddScope parses and inserts raw scope lines for a company, then updates asset ownership.
func (s *CompanyStore) AddScope(companyID int64, lines []string, reason string) (added, skipped, invalid int, errs []string) {
	assert.That(s != nil, "company store must not be nil")
	inputs := make([]ScopeInput, 0, len(lines))
	for _, line := range lines {
		inputs = append(inputs, ScopeInput{Value: line})
	}
	assert.That(len(inputs) == len(lines), "converted scope inputs must match lines")
	return s.AddScopeInputs(companyID, inputs, reason)
}

// AddScopeInputs inserts structured scope rules for a company.
func (s *CompanyStore) AddScopeInputs(companyID int64, inputs []ScopeInput, reason string) (added, skipped, invalid int, errs []string) {
	assert.That(s != nil, "company store must not be nil")
	added, skipped, invalid, validationErrors, err := s.AddScopeInputsChecked(companyID, inputs, reason)
	if err != nil {
		validationErrors = append(validationErrors, err.Error())
	}
	return added, skipped, invalid, validationErrors
}

// AddScopeInputsChecked inserts structured scope rules and separates input errors from storage errors.
func (s *CompanyStore) AddScopeInputsChecked(companyID int64, inputs []ScopeInput, reason string) (
	added, skipped, invalid int, validationErrors []string, err error,
) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	rules, invalid, validationErrors, err := prepareCompanyScopeInputs(inputs)
	if err != nil {
		return 0, 0, invalid, validationErrors, err
	}
	tx, err := s.db.beginBG()
	if err != nil {
		return 0, 0, invalid, validationErrors, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := lockCompanyScopeMutation(s.db.reqCtx, tx); lockErr != nil {
		return 0, 0, invalid, validationErrors, lockErr
	}
	if existsErr := ensureCompanyExistsTx(s.db.reqCtx, tx, companyID); existsErr != nil {
		return 0, 0, invalid, validationErrors, existsErr
	}
	if len(rules) == 0 {
		if commitErr := tx.Commit(); commitErr != nil {
			return 0, 0, invalid, validationErrors, commitErr
		}
		return 0, 0, invalid, validationErrors, nil
	}
	added, skipped, needsRecompute, err := insertScopeRulesTx(s.db.reqCtx, tx, companyID, rules, reason)
	if err != nil {
		return 0, 0, invalid, validationErrors, err
	}
	if needsRecompute {
		if recompErr := recomputeAndLogTx(s.db.reqCtx, tx); recompErr != nil {
			return 0, 0, invalid, validationErrors, fmt.Errorf("failed to recompute company attribution: %w", recompErr)
		}
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, 0, invalid, validationErrors, commitErr
	}
	return added, skipped, invalid, validationErrors, nil
}

func parseScopeInputs(inputs []ScopeInput) (rules []ParsedScope, invalid int, validationErrors []string) {
	rules = make([]ParsedScope, 0, len(inputs))
	for _, input := range inputs {
		rule, err := ParseScopeInput(input)
		if err != nil {
			invalid++
			validationErrors = append(validationErrors, fmt.Sprintf("%s: %v", input.Value, err))
			continue
		}
		rules = append(rules, rule)
	}
	assert.That(len(rules)+invalid == len(inputs), "parseScopeInputs must account for every input")
	return rules, invalid, validationErrors
}

func validateParsedScopeBounds(rules []ParsedScope) error {
	for i, rule := range rules {
		if utf8.RuneCountInString(rule.Raw) > MaxCompanyScopeRawRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope rule %d raw value too long: at most %d characters", i+1, MaxCompanyScopeRawRunes,
			)}
		}
		if utf8.RuneCountInString(rule.Value) > MaxCompanyScopeValueRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope rule %d normalized value too long: at most %d characters", i+1, MaxCompanyScopeValueRunes,
			)}
		}
	}
	return nil
}

func ensureCompanyExistsTx(ctx context.Context, tx *sql.Tx, companyID int64) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)`, companyID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrCompanyNotFound
	}
	return nil
}

func lockCompanyScopeMutation(ctx context.Context, tx *sql.Tx) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, companyScopeMutationLock)
	return err
}

func insertScopeRulesTx(ctx context.Context, tx *sql.Tx, companyID int64, rules []ParsedScope, reason string) (
	added, skipped int, needsRecompute bool, err error,
) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	for _, rule := range rules {
		inserted, insertErr := insertScopeRuleTx(ctx, tx, companyID, rule, reason)
		if insertErr != nil {
			return 0, 0, false, insertErr
		}
		if !inserted {
			skipped++
			continue
		}
		added++
		needsRecompute = needsRecompute || rule.Kind != "keyword"
	}
	assert.That(added+skipped == len(rules), "added plus skipped rules must equal total rules")
	return added, skipped, needsRecompute, nil
}

func insertScopeRuleTx(ctx context.Context, tx *sql.Tx, companyID int64, rule ParsedScope, reason string) (inserted bool, err error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	assert.That(companyID > 0, "company ID must be positive")
	var res sql.Result
	switch rule.Kind {
	case "domain":
		res, err = tx.ExecContext(ctx, `
INSERT INTO company_scope(company_id, kind, domain, raw, reason)
VALUES ($1, 'domain', $2, $3, $4)
ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING`,
			companyID, rule.Domain, rule.Raw, reason)
	case "ip", "cidr":
		res, err = tx.ExecContext(ctx, `
INSERT INTO company_scope(company_id, kind, net, raw, reason)
VALUES ($1, $2, $3::cidr, $4, $5)
ON CONFLICT ON CONSTRAINT uq_sv2_net DO NOTHING`,
			companyID, rule.Kind, rule.Net, rule.Raw, reason)
	case "icp", "keyword":
		res, err = tx.ExecContext(ctx, `
INSERT INTO company_scope(company_id, kind, value, raw, reason)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (company_id, kind, value) WHERE kind IN ('icp','keyword') DO NOTHING`,
			companyID, rule.Kind, rule.Value, rule.Raw, reason)
	default:
		return false, fmt.Errorf("unsupported company scope kind %q", rule.Kind)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RecomputeAttribution rebuilds scope-derived asset ownership while explicit links stay fixed.
func (s *CompanyStore) RecomputeAttribution() error {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := lockCompanyScopeMutation(s.db.reqCtx, tx); lockErr != nil {
		return lockErr
	}
	if recompErr := recomputeAndLogTx(s.db.reqCtx, tx); recompErr != nil {
		return recompErr
	}
	return tx.Commit()
}

func recomputeAttributionTx(ctx context.Context, tx *sql.Tx) (string, error) {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	if err := clearScopeOwnedAssetsTx(ctx, tx); err != nil {
		return "", err
	}
	if err := assignDomainOwnedAssetsTx(ctx, tx); err != nil {
		return "", err
	}
	if err := assignNetworkOwnedAssetsTx(ctx, tx); err != nil {
		return "", err
	}
	if err := assignICPOwnedAssetsTx(ctx, tx); err != nil {
		return "", err
	}
	return malformedIPAssetWarning(ctx, tx)
}

func clearScopeOwnedAssetsTx(ctx context.Context, tx *sql.Tx) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	_, err := tx.ExecContext(ctx, `
UPDATE assets
SET company_id = NULL, company_source = 'scope'
WHERE company_source = 'scope'`)
	return err
}

func assignDomainOwnedAssetsTx(ctx context.Context, tx *sql.Tx) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	_, err := tx.ExecContext(ctx, `
WITH matched AS (
    SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
    FROM assets a
    JOIN company_scope cs ON cs.kind = 'domain' AND a.root_domain = cs.domain
    WHERE a.company_id IS NULL
      AND a.type IN ('root_domain','subdomain','service','endpoint')
      AND a.root_domain IS NOT NULL
    ORDER BY a.id, length(cs.domain) DESC, cs.company_id
)
UPDATE assets a
SET company_id = matched.company_id, company_source = 'scope'
FROM matched
WHERE a.id = matched.asset_id`)
	return err
}

func assignNetworkOwnedAssetsTx(ctx context.Context, tx *sql.Tx) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	_, err := tx.ExecContext(ctx, `
WITH matched AS (
    SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
    FROM assets a
    JOIN company_scope cs ON cs.kind IN ('ip','cidr') AND cs.net >>= try_inet(a.ip)
    WHERE a.company_id IS NULL
      AND a.type IN ('ip','subdomain','service','endpoint')
      AND a.ip IS NOT NULL
    ORDER BY a.id, masklen(cs.net) DESC, cs.company_id
)
UPDATE assets a
SET company_id = matched.company_id, company_source = 'scope'
FROM matched
WHERE a.id = matched.asset_id`)
	return err
}

func assignICPOwnedAssetsTx(ctx context.Context, tx *sql.Tx) error {
	assert.That(ctx != nil && tx != nil, "context and transaction must not be nil")
	_, err := tx.ExecContext(ctx, `
WITH matched AS (
    SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
    FROM assets a
    JOIN company_scope cs ON cs.kind = 'icp'
      AND (
        lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = cs.value
        OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = cs.value
      )
    WHERE a.company_id IS NULL
      AND (COALESCE(a.icp,'') <> '' OR COALESCE(a.app_icp,'') <> '')
    ORDER BY a.id, cs.company_id
)
UPDATE assets a
SET company_id = matched.company_id, company_source = 'scope'
FROM matched
WHERE a.id = matched.asset_id`)
	return err
}

const malformedIPAssetsSampled = 5

func logAttributionWarning(warning string) {
	if warning != "" {
		log.Printf("[assets] %s", warning)
	}
}

type malformedIPAssetQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// MalformedIPAssetWarning reports assets that have an invalid IP value.
func (s *CompanyStore) MalformedIPAssetWarning() (string, error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil && s.db.reqCtx != nil, "company store DB and context must not be nil")
	return malformedIPAssetWarning(s.db.reqCtx, s.db)
}

func malformedIPAssetWarning(ctx context.Context, q malformedIPAssetQueryer) (warning string, err error) {
	assert.That(ctx != nil && q != nil, "context and queryer must not be nil")
	rows, err := q.QueryContext(ctx, `
SELECT id, ip, count(*) OVER () AS total
FROM assets
WHERE ip IS NOT NULL AND ip <> '' AND try_inet(ip) IS NULL
  AND type IN ('ip','subdomain','service','endpoint')
ORDER BY id
LIMIT $1`, malformedIPAssetsSampled)
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	var total int
	samples := make([]string, 0, malformedIPAssetsSampled)
	for rows.Next() {
		var id int64
		var ip string
		if scanErr := rows.Scan(&id, &ip, &total); scanErr != nil {
			return "", scanErr
		}
		samples = append(samples, fmt.Sprintf("#%d %s", id, ip))
	}
	if rowErr := rows.Err(); rowErr != nil {
		return "", rowErr
	}
	if total == 0 {
		return "", nil
	}
	warning = fmt.Sprintf(
		"%d asset(s) have an ip field that is not a valid IP and were skipped for IP/CIDR scope matching (these assets will not be attributed to a company by network-range rules): %s",
		total, strings.Join(samples, ", "),
	)
	if total > len(samples) {
		warning += fmt.Sprintf(" and others, %d in total", total)
	}
	assert.That(warning != "", "malformed IP warning must not be empty when total > 0")
	return warning, nil
}

// UpdateScope replaces all scope rules for a company and updates asset ownership.
func (s *CompanyStore) UpdateScope(companyID int64, lines []string, reason string) (added, invalid int, errs []string) {
	assert.That(s != nil, "company store must not be nil")
	inputs := make([]ScopeInput, 0, len(lines))
	for _, line := range lines {
		inputs = append(inputs, ScopeInput{Value: line})
	}
	assert.That(len(inputs) == len(lines), "converted scope inputs must match lines")
	return s.UpdateScopeInputs(companyID, inputs, reason)
}

// UpdateScopeInputs replaces all scope rules for a company with structured rules.
func (s *CompanyStore) UpdateScopeInputs(companyID int64, inputs []ScopeInput, reason string) (added, invalid int, errs []string) {
	assert.That(s != nil, "company store must not be nil")
	added, invalid, validationErrors, err := s.UpdateScopeInputsChecked(companyID, inputs, reason)
	if err != nil {
		validationErrors = append(validationErrors, err.Error())
	}
	return added, invalid, validationErrors
}

// UpdateScopeInputsChecked replaces all rules and separates input errors from storage errors.
func (s *CompanyStore) UpdateScopeInputsChecked(companyID int64, inputs []ScopeInput, reason string) (
	added, invalid int, validationErrors []string, err error,
) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	rules, invalid, validationErrors, err := prepareReplaceScopeInputs(inputs)
	if err != nil {
		return 0, invalid, validationErrors, err
	}
	tx, err := s.db.beginBG()
	if err != nil {
		return 0, invalid, validationErrors, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := lockCompanyScopeMutation(s.db.reqCtx, tx); lockErr != nil {
		return 0, invalid, validationErrors, lockErr
	}
	if existsErr := ensureCompanyExistsTx(s.db.reqCtx, tx, companyID); existsErr != nil {
		return 0, invalid, validationErrors, existsErr
	}
	if _, delErr := s.db.txExec(tx, `DELETE FROM company_scope WHERE company_id = $1`, companyID); delErr != nil {
		return 0, invalid, validationErrors, delErr
	}
	added, _, _, err = insertScopeRulesTx(s.db.reqCtx, tx, companyID, rules, reason)
	if err != nil {
		return 0, invalid, validationErrors, err
	}
	if recompErr := recomputeAndLogTx(s.db.reqCtx, tx); recompErr != nil {
		return 0, invalid, validationErrors, fmt.Errorf("failed to recompute company attribution: %w", recompErr)
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, invalid, validationErrors, commitErr
	}
	return added, invalid, validationErrors, nil
}

func prepareReplaceScopeInputs(inputs []ScopeInput) (rules []ParsedScope, invalid int, validationErrors []string, err error) {
	if boundErr := ValidateCompanyScopeInputBounds(inputs); boundErr != nil {
		return nil, 0, nil, boundErr
	}
	rules, invalid, validationErrors = parseScopeInputs(inputs)
	if invalid > 0 {
		return nil, invalid, validationErrors, &CompanyScopeValidationError{Message: fmt.Sprintf(
			"company scope contains %d invalid rule(s); the existing scope was not overwritten", invalid,
		)}
	}
	if boundErr := validateParsedScopeBounds(rules); boundErr != nil {
		return nil, invalid, validationErrors, boundErr
	}
	assert.That(len(rules) == len(inputs), "valid replacement rules must equal input count")
	return rules, invalid, validationErrors, nil
}

// ResolveCompany returns the company ID for a root domain or IP, or nil if unmatched.
func (s *CompanyStore) ResolveCompany(rootDomain, ipStr string) (*int64, error) {
	assert.That(s != nil, "company store must not be nil")
	return s.ResolveCompanyWithICP(rootDomain, ipStr, "")
}

// OwnsPrefix reports if the companies own each address of the CIDR range. The
// narrowest range that contains cidr sets the owner, and no range of a different
// company can be inside it.
func (s *CompanyStore) OwnsPrefix(ctx context.Context, cidr string, companyIDs []int64) (bool, error) {
	assert.That(s != nil && s.db != nil && ctx != nil, "company store and context must not be nil")
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false, fmt.Errorf("parse CIDR: %w", err)
	}
	assert.That(prefix.IsValid(), "parsed prefix must be valid")
	var owned bool
	err = s.db.QueryRowContext(ctx, `
SELECT COALESCE((
    SELECT company_id = ANY($2) FROM company_scope
    WHERE kind IN ('ip','cidr') AND net >>= $1::cidr
    ORDER BY masklen(net) DESC, company_id LIMIT 1), false)
  AND NOT EXISTS (
    SELECT 1 FROM company_scope
    WHERE kind IN ('ip','cidr') AND net << $1::cidr AND NOT company_id = ANY($2))`,
		prefix.Masked().String(), companyIDs).Scan(&owned)
	return owned, err
}

// ResolveCompanyWithICP resolves company ownership by domain, IP or CIDR, then exact ICP.
func (s *CompanyStore) ResolveCompanyWithICP(rootDomain, ipStr, icp string) (*int64, error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil && s.db.reqCtx != nil, "company store DB and context must not be nil")
	return resolveCompanyWithICP(s.db.reqCtx, s.db, rootDomain, ipStr, icp)
}

type companyScopeQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func resolveCompanyWithICP(ctx context.Context, q companyScopeQueryer, rootDomain, ipStr, icp string) (*int64, error) {
	assert.That(ctx != nil && q != nil, "context and company scope queryer must not be nil")
	if rootDomain != "" {
		cid, found, err := queryCompanyID(ctx, q, `
SELECT company_id FROM company_scope
WHERE kind = 'domain'
  AND domain = $1
ORDER BY length(domain) DESC, company_id
LIMIT 1`, rootDomain)
		if err != nil || found {
			return cid, err
		}
	}
	if ipStr != "" && net.ParseIP(ipStr) != nil {
		cid, found, err := queryCompanyID(ctx, q, `
SELECT company_id FROM company_scope
WHERE kind IN ('ip','cidr')
  AND net >>= $1::inet
ORDER BY masklen(net) DESC, company_id
LIMIT 1`, ipStr)
		if err != nil || found {
			return cid, err
		}
	}
	if normalized := NormalizeICP(icp); normalized != "" {
		cid, found, err := queryCompanyID(ctx, q, `
SELECT company_id FROM company_scope
WHERE kind = 'icp' AND value = $1
ORDER BY company_id
LIMIT 1`, normalized)
		if err != nil || found {
			return cid, err
		}
	}
	return nil, nil
}

func queryCompanyID(ctx context.Context, q companyScopeQueryer, query, arg string) (companyID *int64, found bool, err error) {
	assert.That(ctx != nil && q != nil, "context and company scope queryer must not be nil")
	assert.That(query != "", "SQL query must not be empty")
	var cid int64
	err = q.QueryRowContext(ctx, query, arg).Scan(&cid)
	if err == nil {
		return &cid, true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return nil, false, err
}
