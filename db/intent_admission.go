package db

import (
	"fmt"

	"github.com/infrashift/lantern/internal/assert"
)

// DiscardOpenIntent removes an unclaimed intent and its activity when a task cannot start.
func (s *ExplorationStore) DiscardOpenIntent(id int64) error {
	assert.That(s != nil, "store must not be nil")
	assert.That(s.db != nil, "store DB must not be nil")
	assert.That(s.db.DB != nil, "store sql.DB must not be nil")
	tx, err := s.db.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if _, delErr := execTx(s.db.reqCtx, tx, `DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, s.expID, id); delErr != nil {
		return delErr
	}
	res, err := execTx(s.db.reqCtx, tx, `DELETE FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='open'`, id, s.expID)
	if err != nil {
		return err
	}
	removed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if removed != 1 {
		return fmt.Errorf("open intent %d was not available for admission rollback", id)
	}
	return tx.Commit()
}
