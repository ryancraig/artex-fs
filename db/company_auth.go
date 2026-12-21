package db

import (
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/infrashift/lantern/internal/assert"
)

// CompanyCredentials holds the credential list of one linked company.
type CompanyCredentials struct {
	CompanyID   int64            `json:"company_id"`
	Company     string           `json:"company"`
	Credentials []map[string]any `json:"credentials"`
}

// CompanyAuth returns the credentials stored on a company.
func (s *CompanyStore) CompanyAuth(id int64) ([]map[string]any, error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	var raw []byte
	err := s.db.queryRowBG(`SELECT array_to_json(auth)::text FROM companies WHERE id = $1`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCompanyNotFound
	}
	if err != nil {
		return nil, err
	}
	return decodeAuthArray(raw)
}

// SetCompanyAuth replaces the credentials stored on a company.
func (s *CompanyStore) SetCompanyAuth(id int64, items []map[string]any) error {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	authJSON, err := marshalJSONBArray(items)
	if err != nil {
		return err
	}
	res, err := s.db.execBG(`UPDATE companies SET auth = $1::jsonb[] WHERE id = $2`, authJSON, id)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrCompanyNotFound
	}
	return nil
}

// LoadCompanyAuth populates Auth on a list of company records.
func (s *CompanyStore) LoadCompanyAuth(companies []*CompanyWithScope) (err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	if len(companies) == 0 {
		return nil
	}
	rows, err := s.db.queryBG(`SELECT id, array_to_json(auth)::text FROM companies WHERE cardinality(auth) > 0`)
	if err != nil {
		return err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	byID := map[int64][]map[string]any{}
	for rows.Next() {
		var id int64
		var raw []byte
		if scanErr := rows.Scan(&id, &raw); scanErr != nil {
			return scanErr
		}
		items, decErr := decodeAuthArray(raw)
		if decErr != nil {
			return decErr
		}
		byID[id] = items
	}
	if rowErr := rows.Err(); rowErr != nil {
		return rowErr
	}
	for _, c := range companies {
		c.Auth = byID[c.ID]
	}
	return nil
}

// TaskCredentials returns credentials for companies linked to taskID or direct sources.
func (s *CompanyStore) TaskCredentials(taskID int64) (out []CompanyCredentials, err error) {
	assert.That(s != nil, "company store must not be nil")
	assert.That(s.db != nil, "company store DB must not be nil")
	out = []CompanyCredentials{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := s.db.queryBG(`WITH `+directTaskContextCTE+`
SELECT c.id, c.name, array_to_json(c.auth)::text
FROM companies c
WHERE cardinality(c.auth) > 0
  AND EXISTS (
    SELECT 1 FROM task_scope ts
    JOIN context_tasks ctx ON ctx.task_id = ts.task_id
    WHERE ts.kind = 'company' AND ts.company_id = c.id
  )
ORDER BY c.name, c.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var c CompanyCredentials
		var raw []byte
		if scanErr := rows.Scan(&c.CompanyID, &c.Company, &raw); scanErr != nil {
			return nil, scanErr
		}
		if c.Credentials, err = decodeAuthArray(raw); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	assert.That(out != nil, "result collection must not be nil")
	return out, rows.Err()
}

func decodeAuthArray(raw []byte) ([]map[string]any, error) {
	items := []map[string]any{}
	if len(raw) == 0 {
		return items, nil
	}
	assert.That(len(raw) > 0, "raw must not be empty")
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	if items == nil {
		items = []map[string]any{}
	}
	assert.That(items != nil, "decoded auth array must not be nil")
	return items, nil
}
