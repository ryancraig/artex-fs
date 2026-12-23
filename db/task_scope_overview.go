package db

import "github.com/infrashift/lantern/internal/assert"

// TaskCompanyScope holds bounded scope rules for one company linked to a task.
type TaskCompanyScope struct {
	CompanyID int64       `json:"company_id"`
	Company   string      `json:"company"`
	Rules     []ScopeRule `json:"rules"`
	RuleCount int         `json:"rule_count"`
}

// TaskCompanyScopes returns bounded scope rules for companies linked to taskID.
func (s *CompanyStore) TaskCompanyScopes(taskID int64, perCompany, total int) (out []TaskCompanyScope, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	out = []TaskCompanyScope{}
	if taskID <= 0 {
		return out, nil
	}
	out, err = s.listLinkedCompanyRuleCounts(taskID)
	if err != nil {
		return nil, err
	}
	for i := range out {
		limit := min(perCompany, total)
		if limit <= 0 || out[i].RuleCount == 0 {
			continue
		}
		rules, ruleErr := s.scopeRulesLimited(out[i].CompanyID, limit)
		if ruleErr != nil {
			return nil, ruleErr
		}
		out[i].Rules = rules
		total -= len(rules)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func (s *CompanyStore) listLinkedCompanyRuleCounts(taskID int64) (out []TaskCompanyScope, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(taskID > 0, "task ID must be positive")
	rows, err := s.db.queryBG(`WITH `+directTaskContextCTE+`
SELECT c.id, c.name, (SELECT count(*) FROM company_scope cs WHERE cs.company_id = c.id)
FROM companies c
WHERE EXISTS (
  SELECT 1 FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id = ts.task_id
  WHERE ts.kind = 'company' AND ts.company_id = c.id)
ORDER BY c.name, c.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []TaskCompanyScope{}
	for rows.Next() {
		item := TaskCompanyScope{Rules: []ScopeRule{}}
		if scanErr := rows.Scan(&item.CompanyID, &item.Company, &item.RuleCount); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

func (s *CompanyStore) scopeRulesLimited(companyID int64, limit int) (out []ScopeRule, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(limit > 0, "scope rule limit must be positive")
	rows, err := s.db.queryBG(`
SELECT id, company_id, kind,
       COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), raw, COALESCE(reason,'')
FROM company_scope
WHERE company_id = $1
ORDER BY id
LIMIT $2`, companyID, limit)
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
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

// ListStatedTaskScope returns non-auto, non-company scope entries for taskID.
func (s *AssetStore) ListStatedTaskScope(taskID int64, limit int) (entries []TaskScope, total int, err error) {
	assert.That(s != nil, "asset store must not be nil")
	assert.That(s.db != nil, "asset store DB must not be nil")
	entries = []TaskScope{}
	if taskID <= 0 {
		return entries, 0, nil
	}
	const where = ` FROM task_scope ts WHERE ts.task_id = $1 AND ts.kind <> 'company' AND ts.source <> 'auto'`
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	if scanErr := s.db.queryRowBG(`SELECT count(*)`+where, taskID).Scan(&total); scanErr != nil {
		return nil, 0, scanErr
	}
	if total == 0 || limit <= 0 {
		return entries, total, nil
	}
	rows, err := s.db.queryBG(`
SELECT ts.id, ts.kind, COALESCE(ts.domain,''), COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')`+where+`
ORDER BY CASE WHEN ts.source = 'manual' THEN 0 ELSE 1 END, ts.id
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		entry := TaskScope{TaskID: taskID}
		if scanErr := rows.Scan(&entry.ID, &entry.Kind, &entry.Domain, &entry.Net, &entry.Value, &entry.Source, &entry.Reason); scanErr != nil {
			return nil, 0, scanErr
		}
		entries = append(entries, entry)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	return entries, total, rows.Err()
}
