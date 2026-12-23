package db

import (
	"fmt"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// Constraint is one allow or deny rule scoped to an exploration.
type Constraint struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Text      string    `json:"text"`
	Origin    string    `json:"origin,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ListConstraints returns exploration constraints with allow rules before deny rules.
func (s *ExplorationStore) ListConstraints() (out []Constraint, err error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	rows, err := s.db.queryBG(`
SELECT id, kind, text, COALESCE(origin,''), created_at
FROM task_constraints WHERE exploration_id=$1
ORDER BY (kind='deny'), id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var c Constraint
		if scanErr := rows.Scan(&c.ID, &c.Kind, &c.Text, &c.Origin, &c.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, c)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}

// AddConstraint inserts one allow or deny constraint and returns its ID.
func (s *ExplorationStore) AddConstraint(kind, text, origin string) (int64, error) {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("kind must be allow or deny")
	}
	if origin == "" {
		origin = "system"
	}
	var id int64
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	err := s.db.queryRowBG(`
INSERT INTO task_constraints(exploration_id, kind, text, origin)
VALUES ($1, $2, $3, $4) RETURNING id`, s.expID, kind, text, origin).Scan(&id)
	return id, err
}

// UpdateConstraint updates the kind and text of one constraint in this exploration.
func (s *ExplorationStore) UpdateConstraint(id int64, kind, text string) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.expID >= 0, "exploration ID must be non-negative")
	if kind != "allow" && kind != "deny" {
		return fmt.Errorf("kind must be allow or deny")
	}
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`
UPDATE task_constraints SET kind=$1, text=$2, updated_at=now()
WHERE id=$3 AND exploration_id=$4`, kind, text, id, s.expID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("constraint not found")
	}
	return nil
}

// DeleteConstraint deletes one constraint in this exploration by ID.
func (s *ExplorationStore) DeleteConstraint(id int64) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	res, err := s.db.execBG(`DELETE FROM task_constraints WHERE id=$1 AND exploration_id=$2`, id, s.expID)
	if err != nil {
		return err
	}
	assert.That(res != nil, "SQL result must not be nil")
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("constraint not found")
	}
	return nil
}
