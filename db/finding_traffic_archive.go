package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/infrashift/lantern/internal/assert"
)

// ArchiveEvidenceSnapshots decodes archived traffic evidence snapshots from a task archive.
func ArchiveEvidenceSnapshots(snapshot *TaskArchiveSnapshot) ([]TrafficEvidenceSnapshot, error) {
	assert.That(snapshot != nil, "task archive snapshot must not be nil")
	var out []TrafficEvidenceSnapshot
	if rawRowCount(snapshot.Tables["traffic_evidence_snapshots"]) == 0 {
		return out, nil
	}
	if snapshot.FormatVersion < 3 {
		return nil, ErrTaskArchiveFormatMismatch
	}
	err := json.Unmarshal(snapshot.Tables["traffic_evidence_snapshots"], &out)
	return out, err
}

func restoreFindingTrafficTx(ctx context.Context, tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(snapshot != nil, "task archive snapshot must not be nil")
	allowed, err := restoreEvidenceSnapshotsTx(ctx, tx, snapshot)
	if err != nil {
		return err
	}
	rows, err := decodeArchiveRows(snapshot.Tables["finding_traffic_bindings"])
	if err != nil {
		return err
	}
	if len(rows) > 0 && snapshot.FormatVersion < 3 {
		return ErrTaskArchiveFormatMismatch
	}
	for _, row := range rows {
		if rowErr := validateArchivedTrafficBindingTx(ctx, tx, snapshot.TaskID, allowed, row); rowErr != nil {
			return rowErr
		}
	}
	if len(rows) == 0 {
		return nil
	}
	assert.That(len(rows) > 0, "rows must not be empty")
	raw, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	if _, execErr := execTx(ctx, tx, `INSERT INTO finding_traffic_bindings SELECT * FROM json_populate_recordset(NULL::finding_traffic_bindings,$1::json)`, string(raw)); execErr != nil {
		return execErr
	}
	_, err = execTx(ctx, tx, `UPDATE traffic_evidence_snapshots s SET unreferenced_at=NULL WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`)
	return err
}

func restoreEvidenceSnapshotsTx(ctx context.Context, tx *sql.Tx, snapshot *TaskArchiveSnapshot) (map[string]bool, error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(snapshot != nil, "snapshot must not be nil")
	snapshots, err := ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, v := range snapshots {
		if allowed[v.ID] {
			return nil, errors.New("duplicate archived evidence snapshot")
		}
		allowed[v.ID] = true
		if insErr := insertEvidenceSnapshotTxCtx(ctx, tx, v); insErr != nil {
			return nil, insErr
		}
	}
	assert.That(len(allowed) == len(snapshots), "restored snapshot set must match snapshot count")
	return allowed, nil
}

func validateArchivedTrafficBindingTx(ctx context.Context, tx *sql.Tx, taskID int64, allowed map[string]bool, row map[string]any) error {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(allowed != nil, "allowed must not be nil")
	fid, ok := jsonInt64(row["finding_id"])
	if !ok {
		return errors.New("invalid archived evidence finding id")
	}
	sid, sidOK := row["snapshot_id"].(string)
	role, roleOK := row["role"].(string)
	if !sidOK || !roleOK || !allowed[sid] || !ValidTrafficRole(role) {
		return errors.New("invalid archived evidence binding")
	}
	var owned bool
	if err := queryRowTx(ctx, tx, `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, fid, taskID).Scan(&owned); err != nil {
		return err
	}
	if !owned {
		return fmt.Errorf("evidence references finding outside archived task: %d", fid)
	}
	return nil
}

func normalizeArchivedFindingVersions(raw json.RawMessage) (json.RawMessage, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		for _, key := range []string{"evidence_version", "report_evidence_version"} {
			if row[key] == nil {
				row[key] = 0
			}
		}
		if row["remark"] == nil {
			row["remark"] = ""
		}
		if row["location"] == nil {
			row["location"] = map[string]any{}
		}
	}
	return json.Marshal(rows)
}
