package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

const maxStreamedArchiveRows = 10_000_000

// CompleteTaskArchive compacts hot rows into stubs after archive verification passes.
func (d *DB) CompleteTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	archivePath, sha256 string,
	originalSize, compressedSize int64,
) error {
	assert.That(d != nil, "DB must not be nil")
	if snapshot == nil || snapshot.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	countsRaw, err := json.Marshal(snapshot.DataCounts)
	if err != nil {
		return err
	}
	assert.That(len(countsRaw) > 0, "marshaled JSON must not be empty")
	statsRaw, err := json.Marshal(snapshot.AggregateStats)
	if err != nil {
		return err
	}
	assert.That(len(statsRaw) > 0, "marshaled JSON must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	taskID, expID, err := lockArchiveStateTx(d.reqCtx, tx, archiveID, Archiving, snapshot)
	if err != nil {
		return err
	}
	if depErr := ensureNoAnyLiveDependentTx(d.reqCtx, tx, taskID); depErr != nil {
		return depErr
	}
	if purgeErr := purgeCompactedTaskRowsTx(d.reqCtx, tx, taskID, expID, snapshot.ExclusiveAssetIDs); purgeErr != nil {
		return purgeErr
	}
	if stubErr := markTaskArchivedStubTx(d.reqCtx, tx, archiveID, taskID, expID, archivePath, sha256, originalSize, compressedSize, countsRaw, statsRaw, snapshot.FormatVersion); stubErr != nil {
		return stubErr
	}
	return tx.Commit()
}

func lockArchiveStateTx(ctx context.Context, tx *sql.Tx, archiveID int64, expectedState string, snapshot *TaskArchiveSnapshot) (taskID, expID int64, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(snapshot != nil, "snapshot must not be nil")
	if migErr := coordinateWithSchemaMigration(ctx, tx); migErr != nil {
		return 0, 0, migErr
	}
	var state string
	if scanErr := queryRowTx(ctx, tx, `SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); scanErr != nil {
		return 0, 0, scanErr
	}
	if state != expectedState || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return 0, 0, fmt.Errorf("%w: archive snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	return taskID, expID, nil
}

func ensureNoAnyLiveDependentTx(ctx context.Context, tx *sql.Tx, taskID int64) error {
	assert.That(tx != nil, "transaction must not be nil")
	var dependent int64
	err := queryRowTx(ctx, tx, `SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
WHERE relation.source_task_id=$1 LIMIT 1`, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func purgeCompactedTaskRowsTx(ctx context.Context, tx *sql.Tx, taskID, expID int64, exclusiveAssetIDs []int64) error {
	assert.That(tx != nil, "transaction must not be nil")
	if _, err := execTx(ctx, tx, `LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	taskIDText := strconv.FormatInt(taskID, 10)
	statements := []struct {
		query string
		args  []any
	}{
		{`DELETE FROM intercept_pending WHERE COALESCE(task_id,'')=$1`, []any{taskIDText}},
		{`DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, []any{taskIDText}},
		{`DELETE FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2`, []any{taskIDText, expID}},
		{`DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2`, []any{taskID, expID}},
		{`DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2`, []any{taskID, expID}},
		{`DELETE FROM side_question_sessions WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM findings WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1`, []any{taskID}},
		{`DELETE FROM task_asset_links WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_llm_profiles WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_scope WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_intelligence WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_constraints WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM activity WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM exploration_nodes WHERE exploration_id=$1`, []any{expID}},
		{`UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)`, []any{taskID}},
	}
	for _, stmt := range statements {
		if _, err := execTx(ctx, tx, stmt.query, stmt.args...); err != nil {
			return err
		}
	}
	if len(exclusiveAssetIDs) == 0 {
		return nil
	}
	assert.That(len(exclusiveAssetIDs) > 0, "exclusiveAssetIDs must not be empty")
	_, err := execTx(ctx, tx, `DELETE FROM assets asset
WHERE asset.id=ANY($2::bigint[]) AND asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
 SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
 JOIN tasks task ON task.exploration_id=node.exploration_id
 WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
)`, taskID, exclusiveAssetIDs)
	return err
}

func markTaskArchivedStubTx(ctx context.Context,
	tx *sql.Tx,
	archiveID, taskID, expID int64,
	archivePath, sha256 string,
	originalSize, compressedSize int64,
	countsRaw, statsRaw []byte,
	formatVersion int,
) error {
	assert.That(tx != nil, "transaction must not be nil")
	if _, err := execTx(ctx, tx, `UPDATE explorations SET description='',goal='',status='open' WHERE id=$1`, expID); err != nil {
		return err
	}
	if _, err := execTx(ctx, tx, `UPDATE tasks SET
 name='',remark='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
 company_id=NULL,parent_ref=NULL,timeout_seconds=0,coverage_enabled=true,share_global_assets=false,worker_count=0,pinned_at=NULL,
 no_result_seconds=0,no_result_min_findings=1,no_result_min_severity='',no_result_base_seconds=0,no_result_checked_at=NULL,stop_reason='',
 first_run_at=NULL,deadline_at=NULL,archived_at=now(),deleted_at=now()
WHERE id=$1`, taskID); err != nil {
		return err
	}
	_, err := execTx(ctx, tx, `UPDATE task_archives SET
	 state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
	 original_size=$5,compressed_size=$6,data_counts=$7,aggregate_stats=$8,
	 format_version=$9,archived_at=now(),warnings='[]'
WHERE id=$1`, archiveID, ArchiveReady, archivePath, sha256, originalSize, compressedSize,
		string(countsRaw), string(statsRaw), formatVersion)
	return err
}

// RestoreTaskArchive restores PostgreSQL rows from a verified archive snapshot.
func (d *DB) RestoreTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	assert.That(d != nil, "DB must not be nil")
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, nil)
}

// RestoreTaskArchiveWithLLMRecords restores an archive snapshot with streamed LLM records.
func (d *DB) RestoreTaskArchiveWithLLMRecords(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	assert.That(d != nil, "DB must not be nil")
	if llmRecords == nil {
		return nil, errors.New("nil streamed LLM record reader")
	}
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, llmRecords)
}

func validateRestoreSnapshotMetadata(snapshot *TaskArchiveSnapshot, llmRecords io.Reader) (string, error) {
	if snapshot == nil || !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return "", ErrTaskArchiveFormatMismatch
	}
	streamedLLMRecords := snapshot.StreamedTables["llm_records"]
	if (len(snapshot.StreamedTables) > 0 && snapshot.FormatVersion < 2) ||
		len(snapshot.StreamedTables) > 1 ||
		(len(snapshot.StreamedTables) == 1 && streamedLLMRecords != TaskArchiveLLMRecordsPath) {
		return "", fmt.Errorf("%w: unsupported streamed table metadata", ErrTaskArchiveFormatMismatch)
	}
	if streamedLLMRecords != "" && llmRecords == nil {
		return "", fmt.Errorf("%w: streamed LLM records are missing", ErrTaskArchiveFormatMismatch)
	}
	return streamedLLMRecords, nil
}

func (d *DB) restoreTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	assert.That(d != nil, "DB must not be nil")
	streamedLLMRecords, err := validateRestoreSnapshotMetadata(snapshot, llmRecords)
	if err != nil {
		return nil, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return nil, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	taskID, expID, err := lockArchiveStateTx(d.reqCtx, tx, archiveID, Restoring, snapshot)
	if err != nil {
		return nil, err
	}
	warnings, assetMap, err := restoreTaskCoreStubsTx(d.reqCtx, tx, taskID, expID, snapshot, remainingTimeoutSeconds)
	if err != nil {
		return nil, err
	}
	remappedTables, err := prepareRemappedArchiveTables(snapshot.Tables, assetMap)
	if err != nil {
		return nil, err
	}
	tableWarnings, err := restoreTaskDetailTablesTx(d.reqCtx, tx, taskID, snapshot, remappedTables, streamedLLMRecords, llmRecords)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, tableWarnings...)
	warningsRaw, err := json.Marshal(warnings)
	if err != nil {
		return nil, err
	}
	assert.That(len(warningsRaw) > 0, "marshaled JSON must not be empty")
	if _, updErr := execTx(d.reqCtx, tx, `UPDATE task_archives SET warnings=$2,phase='database_restored',progress=85,error='' WHERE id=$1`, archiveID, string(warningsRaw)); updErr != nil {
		return nil, updErr
	}
	return warnings, tx.Commit()
}

func restoreTaskCoreStubsTx(ctx context.Context, tx *sql.Tx, taskID, expID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) (warnings []string, assetMap map[int64]int64, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(snapshot != nil, "snapshot must not be nil")
	assetMap, assetWarnings, err := restoreArchiveAssets(ctx, tx, taskID, snapshot.Tables["assets"])
	if err != nil {
		return nil, nil, err
	}
	warnings = append(warnings, assetWarnings...)
	taskRows, err := decodeArchiveRows(snapshot.Tables["tasks"])
	if err != nil || len(taskRows) != 1 {
		return nil, nil, fmt.Errorf("restore task row: expected one row: %w", err)
	}
	taskRow := taskRows[0]
	warnings = append(warnings, sanitizeArchivedTaskRefsTx(ctx, tx, taskRow)...)
	if expErr := restoreExplorationStub(ctx, tx, snapshot.Tables["explorations"], expID); expErr != nil {
		return nil, nil, expErr
	}
	if taskErr := restoreTaskStub(ctx, tx, taskRow, taskID, remainingTimeoutSeconds); taskErr != nil {
		return nil, nil, taskErr
	}
	return warnings, assetMap, nil
}

func sanitizeArchivedTaskRefsTx(ctx context.Context, tx *sql.Tx, taskRow map[string]any) []string {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(taskRow != nil, "taskRow must not be nil")
	var warnings []string
	if categoryID, ok := jsonInt64(taskRow["category_id"]); ok && categoryID > 0 && !rowExists(ctx, tx, "task_categories", categoryID) {
		taskRow["category_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task category %d was deleted; restored as uncategorized", categoryID))
	}
	if companyID, ok := jsonInt64(taskRow["company_id"]); ok && companyID > 0 && !rowExists(ctx, tx, "companies", companyID) {
		taskRow["company_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task company %d was deleted; company link skipped", companyID))
	}
	for _, key := range []string{"llm_profile_id", "active_llm_profile_id"} {
		if profileID, ok := jsonInt64(taskRow[key]); ok && profileID > 0 && !rowExists(ctx, tx, "llm_profiles", profileID) {
			taskRow[key] = nil
			warnings = append(warnings, fmt.Sprintf("LLM profile %d was deleted; removed from the task configuration", profileID))
		}
	}
	return warnings
}

func prepareRemappedArchiveTables(tables map[string]json.RawMessage, assetMap map[int64]int64) (map[string]json.RawMessage, error) {
	remappedTables, err := remapArchiveAssetReferences(tables, assetMap)
	if err != nil {
		return nil, err
	}
	remappedTables["findings"], err = normalizeArchivedFindingVersions(remappedTables["findings"])
	if err != nil {
		return nil, err
	}
	return remappedTables, nil
}

func restoreTaskDetailTablesTx(ctx context.Context,
	tx *sql.Tx,
	taskID int64,
	snapshot *TaskArchiveSnapshot,
	remappedTables map[string]json.RawMessage,
	streamedLLMRecords string,
	llmRecords io.Reader,
) ([]string, error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(snapshot != nil, "snapshot must not be nil")
	var warnings []string
	for _, table := range []string{"exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity", "task_intelligence"} {
		if err := insertArchiveRows(ctx, tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	relWarnings, err := restoreTaskRelations(ctx, tx, taskID, remappedTables["task_relations"])
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, relWarnings...)
	for _, table := range []string{"side_question_sessions", "side_question_requests"} {
		if insErr := insertArchiveRows(ctx, tx, table, remappedTables[table]); insErr != nil {
			return nil, fmt.Errorf("restore %s: %w", table, insErr)
		}
	}
	scopeWarnings, err := restoreTaskScopes(ctx, tx, remappedTables["task_scope"])
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, scopeWarnings...)
	profileWarnings, err := restoreTaskLLMProfiles(ctx, tx, remappedTables["task_llm_profiles"])
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, profileWarnings...)
	if err := restoreFindingAndUsageTablesTx(ctx, tx, snapshot, remappedTables, streamedLLMRecords, llmRecords); err != nil {
		return nil, err
	}
	return warnings, nil
}

func restoreFindingAndUsageTablesTx(ctx context.Context,
	tx *sql.Tx,
	snapshot *TaskArchiveSnapshot,
	remappedTables map[string]json.RawMessage,
	streamedLLMRecords string,
	llmRecords io.Reader,
) error {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(snapshot != nil, "snapshot must not be nil")
	for _, table := range []string{"task_asset_links", "findings"} {
		if err := insertArchiveRows(ctx, tx, table, remappedTables[table]); err != nil {
			return fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if err := restoreFindingTrafficTx(ctx, tx, snapshot); err != nil {
		return fmt.Errorf("restore finding traffic: %w", err)
	}
	if streamedLLMRecords != "" {
		count, err := insertArchiveJSONSequenceRows(ctx, tx, "llm_records", llmRecords)
		if err != nil {
			return fmt.Errorf("restore llm_records: %w", err)
		}
		if expected := snapshot.DataCounts["llm_records"]; count != expected {
			return fmt.Errorf("restore llm_records: row count %d does not match manifest %d", count, expected)
		}
	} else if err := insertArchiveRows(ctx, tx, "llm_records", remappedTables["llm_records"]); err != nil {
		return fmt.Errorf("restore llm_records: %w", err)
	}
	for _, table := range []string{"llm_usage", "skill_usage", "tool_usage"} {
		if err := insertArchiveRows(ctx, tx, table, remappedTables[table]); err != nil {
			return fmt.Errorf("restore %s: %w", table, err)
		}
	}
	return restoreInterceptRows(ctx, tx, remappedTables["intercept_pending"])
}

func restoreExplorationStub(ctx context.Context, tx *sql.Tx, raw json.RawMessage, expID int64) error {
	assert.That(tx != nil, "transaction must not be nil")
	_, err := execTx(ctx, tx, `UPDATE explorations current SET
 description=archived.description,goal=archived.goal,status=archived.status,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::explorations,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, expID, string(firstArchiveRow(raw)))
	return err
}

func restoreTaskStub(ctx context.Context, tx *sql.Tx, row map[string]any, taskID, remaining int64) error {
	assert.That(tx != nil, "transaction must not be nil")
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	_, err = execTx(ctx, tx, `UPDATE tasks current SET
 name=archived.name,remark=COALESCE(archived.remark,''),category_id=archived.category_id,description=archived.description,goal=archived.goal,
 status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=archived.llm_profile_id,active_llm_profile_id=archived.active_llm_profile_id,
 llm_chain_revision=archived.llm_chain_revision,company_id=archived.company_id,parent_ref=archived.parent_ref,
 timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
 no_result_seconds=COALESCE(archived.no_result_seconds,0),
 no_result_min_findings=COALESCE(archived.no_result_min_findings,1),
 no_result_min_severity=COALESCE(archived.no_result_min_severity,''),
 no_result_base_seconds=COALESCE(archived.no_result_base_seconds,0),
 no_result_checked_at=archived.no_result_checked_at,stop_reason=COALESCE(archived.stop_reason,''),
 coverage_enabled=archived.coverage_enabled,share_global_assets=COALESCE(archived.share_global_assets,false),worker_count=COALESCE(archived.worker_count,0),pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
 deadline_at=CASE WHEN archived.paused AND $3>0 THEN now()+make_interval(secs=>$3::double precision)
                  ELSE archived.deadline_at END,
 deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::tasks,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, taskID, string(raw), remaining)
	return err
}

func firstArchiveRow(raw json.RawMessage) json.RawMessage {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		return json.RawMessage("{}")
	}
	return rows[0]
}

func decodeArchiveRows(raw json.RawMessage) ([]map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	assert.That(len(raw) > 0, "raw must not be empty")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var rows []map[string]any
	if err := decoder.Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func rowExists(ctx context.Context, tx *sql.Tx, table string, id int64) bool {
	assert.That(tx != nil, "transaction must not be nil")
	if table != "task_categories" && table != "llm_profiles" && table != "companies" && table != "tasks" && table != "assets" {
		return false
	}
	var exists bool
	if err := queryRowTx(ctx, tx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id=$1)`, id).Scan(&exists); err != nil {
		return false
	}
	return exists
}

func isAllowedArchiveRestoreTable(table string) bool {
	switch table {
	case "exploration_nodes", "exploration_edges", "exploration_anchors",
		"task_intelligence", "task_constraints", "activity", "task_asset_links", "findings",
		"llm_records", "llm_usage", "skill_usage", "tool_usage",
		"side_question_sessions", "side_question_requests":
		return true
	default:
		return false
	}
}

func insertArchiveRows(ctx context.Context, tx *sql.Tx, table string, raw json.RawMessage) error {
	assert.That(tx != nil, "transaction must not be nil")
	if !isAllowedArchiveRestoreTable(table) {
		return fmt.Errorf("archive restore table %q is not allowed", table)
	}
	if (table == "side_question_sessions" || table == "side_question_requests") && len(raw) > 0 {
		patched, err := fillSideQuestionArchiveDefaults(table, raw)
		if err != nil {
			return err
		}
		raw = patched
	}
	if rawRowCount(raw) == 0 {
		return nil
	}
	_, err := execTx(ctx, tx, `INSERT INTO `+table+` SELECT * FROM json_populate_recordset(NULL::`+table+`,$1::json)`, string(raw))
	return err
}

func fillSideQuestionArchiveDefaults(table string, raw json.RawMessage) (json.RawMessage, error) {
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	field := "memory"
	if table == "side_question_requests" {
		field = "context_info"
	}
	for _, row := range rows {
		if len(row[field]) == 0 || string(row[field]) == "null" {
			row[field] = json.RawMessage(`{}`)
		}
	}
	return json.Marshal(rows)
}

func insertArchiveJSONSequenceRows(ctx context.Context, tx *sql.Tx, table string, reader io.Reader) (count int64, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(reader != nil, "reader must not be nil")
	if table != "llm_records" {
		return 0, fmt.Errorf("archive streamed restore table %q is not allowed", table)
	}
	statement, err := prepareTx(ctx, tx, `INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records,$1::json)`)
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := statement.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	decoder := json.NewDecoder(reader)
	for count < maxStreamedArchiveRows {
		var raw json.RawMessage
		decErr := decoder.Decode(&raw)
		if errors.Is(decErr, io.EOF) {
			return count, nil
		}
		if decErr != nil {
			return 0, decErr
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return 0, errors.New("streamed archive row must be a JSON object")
		}
		if _, execErr := execStmt(ctx, statement, string(trimmed)); execErr != nil {
			return 0, execErr
		}
		count++
	}
	return 0, fmt.Errorf("streamed archive exceeds maximum row limit %d", maxStreamedArchiveRows)
}

func restoreArchiveAssets(ctx context.Context, tx *sql.Tx, taskID int64, raw json.RawMessage) (mapping map[int64]int64, warnings []string, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	mapping = make(map[int64]int64, len(rows))
	warnings = []string{}
	for _, row := range rows {
		oldID, newID, rowWarnings, rowErr := restoreSingleArchiveAssetTx(ctx, tx, taskID, row)
		if rowErr != nil {
			return nil, nil, rowErr
		}
		mapping[oldID] = newID
		warnings = append(warnings, rowWarnings...)
	}
	return mapping, warnings, nil
}

func appendTaskToAssetTx(ctx context.Context, tx *sql.Tx, taskID, assetID int64) error {
	assert.That(tx != nil, "transaction must not be nil")
	_, err := execTx(ctx, tx, `UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, assetID)
	return err
}

func insertOrAttachArchiveAssetTx(ctx context.Context, tx *sql.Tx, taskID, oldID, candidate int64, row map[string]any) (int64, error) {
	assert.That(tx != nil, "transaction must not be nil")
	row["task_ids"] = mergeJSONTaskID(row["task_ids"], taskID)
	assetRaw, err := json.Marshal(row)
	if err != nil {
		return 0, err
	}
	assert.That(len(assetRaw) > 0, "marshaled JSON must not be empty")
	res, err := execTx(ctx, tx, `INSERT INTO assets SELECT * FROM json_populate_record(NULL::assets,$1::json) ON CONFLICT DO NOTHING`, string(assetRaw))
	if err != nil {
		return 0, err
	}
	assert.That(res != nil, "SQL result must not be nil")
	inserted, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if inserted > 0 {
		return candidate, nil
	}
	existing, found, conflictErr := findArchiveAssetNaturalID(ctx, tx, row)
	if conflictErr != nil || !found {
		return 0, errors.Join(conflictErr, fmt.Errorf("could not restore asset %d", oldID))
	}
	if err := appendTaskToAssetTx(ctx, tx, taskID, existing); err != nil {
		return 0, err
	}
	return existing, nil
}

func restoreSingleArchiveAssetTx(ctx context.Context, tx *sql.Tx, taskID int64, row map[string]any) (oldID, newID int64, warnings []string, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(row != nil, "row scanner must not be nil")
	oldID, ok := jsonInt64(row["id"])
	if !ok || oldID <= 0 {
		return 0, 0, nil, errors.New("archived asset has invalid id")
	}
	if companyID, hasCompany := jsonInt64(row["company_id"]); hasCompany && companyID > 0 && !rowExists(ctx, tx, "companies", companyID) {
		row["company_id"] = nil
		row["company_source"] = "explicit"
		warnings = append(warnings, fmt.Sprintf("asset %d: company %d was deleted; restored as unattributed", oldID, companyID))
	}
	existing, found, findErr := findArchiveAssetNaturalID(ctx, tx, row)
	if findErr != nil {
		return 0, 0, nil, findErr
	}
	if found {
		if updErr := appendTaskToAssetTx(ctx, tx, taskID, existing); updErr != nil {
			return 0, 0, nil, updErr
		}
		return oldID, existing, warnings, nil
	}
	candidate := oldID
	if rowExists(ctx, tx, "assets", oldID) {
		if seqErr := queryRowTx(ctx, tx, `SELECT nextval(pg_get_serial_sequence('assets','id'))`).Scan(&candidate); seqErr != nil {
			return 0, 0, nil, seqErr
		}
		row["id"] = candidate
		warnings = append(warnings, fmt.Sprintf("asset ID %d is already taken; restored as %d", oldID, candidate))
	}
	newID, err = insertOrAttachArchiveAssetTx(ctx, tx, taskID, oldID, candidate, row)
	if err != nil {
		return 0, 0, nil, err
	}
	return oldID, newID, warnings, nil
}

func mergeJSONTaskID(value any, taskID int64) []int64 {
	out := []int64{}
	seen := map[int64]bool{}
	if values, ok := value.([]any); ok {
		for _, item := range values {
			if id, ok := jsonInt64(item); ok && id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	if !seen[taskID] {
		out = append(out, taskID)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out
}

func archiveRowString(row map[string]any, key string) string {
	value, ok := row[key].(string)
	if !ok {
		return ""
	}
	return value
}

func findArchiveAssetNaturalID(ctx context.Context, tx *sql.Tx, row map[string]any) (id int64, found bool, err error) {
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(row != nil, "row scanner must not be nil")
	typeName := archiveRowString(row, "type")
	var query string
	var args []any
	switch typeName {
	case "root_domain":
		query, args = `SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, []any{archiveRowString(row, "domain")}
	case "ip":
		query, args = `SELECT id FROM assets WHERE type='ip' AND ip=$1`, []any{archiveRowString(row, "ip")}
	case "subdomain":
		query, args = `SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2`, []any{archiveRowString(row, "domain"), archiveRowString(row, "record_type")}
	case "app":
		if bundle := archiveRowString(row, "bundle_id"); bundle != "" {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id=$1`, []any{bundle}
		} else {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1`, []any{archiveRowString(row, "app_name")}
		}
	case "service":
		if archiveRowString(row, "service_type") == "http" {
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1`, []any{archiveRowString(row, "url")}
		} else {
			port, ok := jsonInt64(row["port"])
			if !ok {
				port = 0
			}
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4`,
				[]any{archiveRowString(row, "domain"), archiveRowString(row, "ip"), port, archiveRowString(row, "service_name")}
		}
	case "endpoint":
		query, args = `SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2`, []any{archiveRowString(row, "url"), archiveRowString(row, "method")}
	default:
		return 0, false, fmt.Errorf("unsupported archived asset type %q", typeName)
	}
	err = queryRowTx(ctx, tx, query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

func remapArchiveAssetReferences(tables map[string]json.RawMessage, mapping map[int64]int64) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage, len(tables))
	for name, raw := range tables {
		out[name] = raw
	}
	for _, table := range []string{"exploration_anchors", "task_asset_links"} {
		remapped, err := remapSingleAssetIDTable(tables[table], mapping)
		if err != nil {
			return nil, err
		}
		out[table] = remapped
	}
	for _, table := range []string{"exploration_nodes", "findings", "task_intelligence"} {
		remapped, err := remapAssetIDListTable(table, tables[table], mapping)
		if err != nil {
			return nil, err
		}
		out[table] = remapped
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func remapSingleAssetIDTable(raw json.RawMessage, mapping map[int64]int64) (json.RawMessage, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if old, ok := jsonInt64(row["asset_id"]); ok {
			if replacement, exists := mapping[old]; exists {
				row["asset_id"] = replacement
			}
		}
	}
	return json.Marshal(rows)
}

func remapAssetIDSlice(values []any, mapping map[int64]int64) {
	for i, value := range values {
		old, idOK := jsonInt64(value)
		if !idOK {
			continue
		}
		if replacement, exists := mapping[old]; exists {
			values[i] = replacement
		}
	}
}

func remapAssetIDListTable(table string, raw json.RawMessage, mapping map[int64]int64) (json.RawMessage, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		container := row
		if table == "exploration_nodes" {
			payload, ok := row["payload"].(map[string]any)
			if !ok {
				continue
			}
			container = payload
		}
		if values, ok := container["asset_ids"].([]any); ok {
			remapAssetIDSlice(values, mapping)
			container["asset_ids"] = values
		}
	}
	if table == "task_intelligence" {
		if fpErr := recomputeArchivedIntelligenceFingerprints(rows); fpErr != nil {
			return nil, fpErr
		}
	}
	return json.Marshal(rows)
}

func recomputeArchivedIntelligenceFingerprints(rows []map[string]any) error {
	for _, row := range rows {
		encoded, err := json.Marshal(row)
		if err != nil {
			return err
		}
		assert.That(len(encoded) > 0, "marshaled JSON must not be empty")
		var input IntelligenceInput
		if err := json.Unmarshal(encoded, &input); err != nil {
			return err
		}
		row["fingerprint"] = intelligenceFingerprint(input)
	}
	return nil
}

func restoreTaskRelations(ctx context.Context, tx *sql.Tx, taskID int64, raw json.RawMessage) ([]string, error) {
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	for _, row := range rows {
		sourceID, ok := jsonInt64(row["source_task_id"])
		if !ok || !liveTaskExists(ctx, tx, sourceID) {
			warnings = append(warnings, fmt.Sprintf("source task %d is unavailable; inheritance link skipped", sourceID))
			continue
		}
		created := archiveRowString(row, "created_at")
		if _, err := execTx(ctx, tx, `INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE($3::timestamptz,now())) ON CONFLICT DO NOTHING`, taskID, sourceID, nilIfEmptyString(created)); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func restoreTaskScopes(ctx context.Context, tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	kept := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(ctx, tx, "companies", companyID) {
			warnings = append(warnings, fmt.Sprintf("company %d was deleted; linked scope skipped", companyID))
			continue
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	assert.That(len(kept) > 0, "kept must not be empty")
	encoded, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	assert.That(len(encoded) > 0, "marshaled JSON must not be empty")
	_, err = execTx(ctx, tx, `INSERT INTO task_scope SELECT * FROM json_populate_recordset(NULL::task_scope,$1::json) ON CONFLICT DO NOTHING`, string(encoded))
	return warnings, err
}

func restoreTaskLLMProfiles(ctx context.Context, tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	position := 0
	for _, row := range rows {
		profileID, ok := jsonInt64(row["profile_id"])
		if !ok || !rowExists(ctx, tx, "llm_profiles", profileID) {
			warnings = append(warnings, fmt.Sprintf("LLM profile %d was deleted; profile chain entry skipped", profileID))
			continue
		}
		taskID, taskOK := jsonInt64(row["task_id"])
		if !taskOK {
			taskID = 0
		}
		if _, err := execTx(ctx, tx, `INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
	VALUES($1,$2,$3,$4,NULLIF($5,''),$6::timestamptz,COALESCE($7::timestamptz,now()),COALESCE($8::timestamptz,now()))
	ON CONFLICT DO NOTHING`, taskID, profileID, position,
			archiveRowString(row, "status"),
			archiveRowString(row, "last_error"),
			nilIfEmptyString(archiveRowString(row, "exhausted_at")),
			nilIfEmptyString(archiveRowString(row, "created_at")),
			nilIfEmptyString(archiveRowString(row, "updated_at")),
		); err != nil {
			return nil, err
		}
		position++
	}
	return warnings, nil
}

func restoreInterceptRows(ctx context.Context, tx *sql.Tx, raw json.RawMessage) error {
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		normalizeArchivedInterceptRow(row)
	}
	if len(rows) == 0 {
		return nil
	}
	assert.That(len(rows) > 0, "rows must not be empty")
	encoded, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	assert.That(len(encoded) > 0, "marshaled JSON must not be empty")
	_, err = execTx(ctx, tx, `INSERT INTO intercept_pending SELECT * FROM json_populate_recordset(NULL::intercept_pending,$1::json)`, string(encoded))
	return err
}

func normalizeArchivedInterceptRow(row map[string]any) {
	assert.That(row != nil, "intercept row must not be nil")
	if archiveRowString(row, "decision_source") == "" {
		row["decision_source"] = inferArchivedDecisionSource(row)
	}
	if archiveRowString(row, "status") == "pending" {
		row["status"] = "timeout"
		row["reason"] = "approval timed out while the task was archived"
		row["decided_at"] = time.Now().UTC()
		if audit, ok := row["audit"].(map[string]any); ok {
			audit["effective_action"] = "deny"
			audit["decision_reason"] = "approval timed out while the task was archived"
			audit["execution_status"] = "not_executed"
		}
		return
	}
	if audit, ok := row["audit"].(map[string]any); ok && audit["execution_status"] == "awaiting_result" {
		audit["execution_status"] = "unknown"
	}
}

func inferArchivedDecisionSource(row map[string]any) string {
	if audit, ok := row["audit"].(map[string]any); ok {
		reason := archiveRowString(audit, "decision_reason")
		if strings.HasPrefix(reason, "manually approved") || strings.HasPrefix(reason, "manually denied") || strings.HasPrefix(reason, "人工允许") || strings.HasPrefix(reason, "人工拒绝") {
			return "manual"
		}
	}
	if row["rule_id"] != nil {
		return "rule"
	}
	reason := archiveRowString(row, "reason")
	if strings.HasPrefix(reason, "[Model]") || strings.HasPrefix(reason, "[模型]") {
		return "model"
	}
	return "unknown"
}

func liveTaskExists(ctx context.Context, tx *sql.Tx, id int64) bool {
	assert.That(tx != nil, "transaction must not be nil")
	var exists bool
	if err := queryRowTx(ctx, tx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists); err != nil {
		return false
	}
	return exists
}

func nilIfEmptyString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// CompleteTaskArchiveRestore deletes archive metadata once the task is live again.
func (d *DB) CompleteTaskArchiveRestore(archiveID int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	res, err := d.execBG(`DELETE FROM task_archives archive USING tasks task
WHERE archive.id=$1 AND archive.task_id=task.id AND task.deleted_at IS NULL AND task.archived_at IS NULL`, archiveID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrTaskArchiveState
	}
	return nil
}

// DeleteTaskArchiveStub deletes the archived task stub when no dependent archive exists.
func (d *DB) DeleteTaskArchiveStub(archiveID int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.beginBG()
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if migErr := coordinateWithSchemaMigration(d.reqCtx, tx); migErr != nil {
		return migErr
	}
	var taskID, expID int64
	var state string
	if scanErr := queryRowTx(d.reqCtx, tx, `SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); scanErr != nil {
		return scanErr
	}
	if state != Deleting {
		return ErrTaskArchiveState
	}
	var dependent int64
	err = queryRowTx(d.reqCtx, tx, `SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) LIMIT 1`, archiveID, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL`, taskID); delErr != nil {
		return delErr
	}
	if _, delErr := execTx(d.reqCtx, tx, `DELETE FROM explorations WHERE id=$1`, expID); delErr != nil {
		return delErr
	}
	return tx.Commit()
}

// ArchivedAggregateStats returns stored aggregate JSON blobs for archived tasks.
func (d *DB) ArchivedAggregateStats() (out []json.RawMessage, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT archive.aggregate_stats
FROM task_archives archive
JOIN tasks task ON task.id=archive.task_id
WHERE task.archived_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var raw json.RawMessage
		if scanErr := rows.Scan(&raw); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, raw)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return out, nil
}
