package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// ErrFindingCaseConflict reports a stale version or state conflict on a finding group.
const ErrFindingCaseConflict = sentinelError("the finding group has changed; re-read the evidence before retrying")

// FindingCase is one merged finding group row and its severity totals.
type FindingCase struct {
	ID             int64     `json:"id,string"`
	TaskID         *int64    `json:"task_id,string"`
	Title          string    `json:"title"`
	Reason         string    `json:"reason"`
	Severity       string    `json:"severity"`
	SeverityReason string    `json:"severity_reason"`
	Report         string    `json:"report,omitempty"`
	Version        int64     `json:"version"`
	ReportVersion  int64     `json:"report_version"`
	Active         bool      `json:"active"`
	Count          int       `json:"count"`
	Critical       int       `json:"critical"`
	High           int       `json:"high"`
	Medium         int       `json:"medium"`
	Low            int       `json:"low"`
	CreatedAt      time.Time `json:"created_at"`
}

// FindingCaseEvent is one audit event recorded on a finding group.
type FindingCaseEvent struct {
	ID         int64           `json:"id,string"`
	Action     string          `json:"action"`
	Actor      string          `json:"actor"`
	Reason     string          `json:"reason"`
	FindingIDs json.RawMessage `json:"finding_ids"`
	CreatedAt  time.Time       `json:"created_at"`
}

// FindingCaseSuggestion is one pending merge proposal card.
type FindingCaseSuggestion struct {
	ID         int64    `json:"id,string"`
	TaskID     int64    `json:"task_id,string"`
	LeftID     int64    `json:"left_id,string"`
	RightID    int64    `json:"right_id,string"`
	Title      string   `json:"title"`
	Reason     string   `json:"reason"`
	State      string   `json:"state"`
	FindingIDs []string `json:"finding_ids"`
}

// FindingCaseRow represents either a finding group or a standalone finding in a page.
type FindingCaseRow struct {
	Case       *FindingCase `json:"case,omitempty"`
	FindingID  int64        `json:"finding_id,string,omitempty"`
	MatchedIDs []int64      `json:"matched_ids"`
}

const caseColumns = `c.id,c.task_id,c.title,c.reason,c.severity,c.severity_reason,c.report,c.version,c.report_version,c.active,c.created_at`

func scanCase(row interface{ Scan(...any) error }) (*FindingCase, error) {
	assert.That(row != nil, "row scanner must not be nil")
	c := new(FindingCase)
	err := row.Scan(&c.ID, &c.TaskID, &c.Title, &c.Reason, &c.Severity, &c.SeverityReason, &c.Report, &c.Version, &c.ReportVersion, &c.Active, &c.CreatedAt)
	return c, err
}

// GetFindingCase returns one finding group and its member severity counts.
func (d *DB) GetFindingCase(id int64) (*FindingCase, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.reqCtx != nil, "DB request context must not be nil")
	return d.getFindingCaseCtx(d.reqCtx, id)
}

func (d *DB) getFindingCaseCtx(ctx context.Context, id int64) (*FindingCase, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	c, err := scanCase(d.QueryRowContext(ctx, `SELECT `+caseColumns+` FROM finding_cases c WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	err = d.loadFindingCaseCountsCtx(ctx, c)
	return c, err
}

func (d *DB) loadFindingCaseCountsCtx(ctx context.Context, c *FindingCase) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(c != nil, "c must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	return d.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE severity='critical'),count(*) FILTER(WHERE severity='high'),count(*) FILTER(WHERE severity='medium'),count(*) FILTER(WHERE severity='low') FROM findings f JOIN finding_case_members m ON m.finding_id=f.id WHERE m.case_id=$1`, c.ID).
		Scan(&c.Count, &c.Critical, &c.High, &c.Medium, &c.Low)
}

// FindingCaseID returns the finding group ID for one finding, or 0 if ungrouped.
func (d *DB) FindingCaseID(id int64) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var cid int64
	err := d.queryRowBG(`SELECT case_id FROM finding_case_members WHERE finding_id=$1`, id).Scan(&cid)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return cid, err
}

// FindingCaseMembers returns one page of member findings for a finding group.
func (d *DB) FindingCaseMembers(id int64, page, size int) (fs []*Finding, count int, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if scanErr := d.queryRowBG(`SELECT count(*) FROM finding_case_members WHERE case_id=$1`, id).Scan(&count); scanErr != nil {
		return nil, 0, scanErr
	}
	rows, err := d.queryBG(`SELECT `+findingSelectCols+` FROM findings f LEFT JOIN tasks t ON t.id=f.task_id JOIN finding_case_members m ON m.finding_id=f.id WHERE m.case_id=$1 ORDER BY f.id LIMIT $2 OFFSET $3`, id, size, (page-1)*size)
	if err != nil {
		return nil, 0, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	fs, err = scanFindings(rows)
	return fs, count, err
}

// FindingCaseEvents returns audit events for one finding group ordered newest first.
func (d *DB) FindingCaseEvents(id int64) (out []FindingCaseEvent, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT id,action,actor,reason,finding_ids,created_at FROM finding_case_events WHERE case_id=$1 ORDER BY id DESC`, id)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []FindingCaseEvent{}
	for rows.Next() {
		var e FindingCaseEvent
		if scanErr := rows.Scan(&e.ID, &e.Action, &e.Actor, &e.Reason, &e.FindingIDs, &e.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, e)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// ListFindingCases returns one page of merged groups and ungrouped findings.
func (d *DB) ListFindingCases(filter FindingFilter, page, size int) ([]FindingCaseRow, int, error) {
	assert.That(d != nil, "DB must not be nil")
	scoped, err := d.applyAssetScope(filter)
	if err != nil {
		return nil, 0, err
	}
	where, args := scoped.where()
	base := `WITH matched AS (SELECT f.id,f.severity,f.created_at,COALESCE(m.case_id,0) cid FROM findings f LEFT JOIN tasks t ON t.id=f.task_id LEFT JOIN finding_case_members m ON m.finding_id=f.id` + where + `), entities AS (SELECT CASE WHEN cid>0 THEN 'c:'||cid ELSE 'f:'||id END key,MAX(cid) cid,MIN(id) fid,jsonb_agg(id ORDER BY id) matched_ids,MAX(created_at) created,MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) severity_rank FROM matched GROUP BY key)`
	var total int
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if countErr := d.queryRowBG(base+` SELECT count(*) FROM entities`, args...).Scan(&total); countErr != nil {
		return nil, 0, countErr
	}
	order := `e.created ` + scoped.timeOrder() + `,e.fid DESC`
	if scoped.Sort == "severity" {
		order = `e.severity_rank DESC,` + order
	}
	out, groups, err := d.queryFindingCaseEntities(base, order, append(args, size, (page-1)*size))
	if err != nil {
		return nil, 0, err
	}
	if hydrateErr := d.hydrateFindingCaseRows(out, groups); hydrateErr != nil {
		return nil, 0, hydrateErr
	}
	return out, total, nil
}

func (d *DB) queryFindingCaseEntities(base, order string, args []any) (out []FindingCaseRow, groups []int64, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(len(args) >= 2, "length invariant failed: len(args) >= 2")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(base+fmt.Sprintf(` SELECT e.cid,e.fid,e.matched_ids FROM entities e ORDER BY %s LIMIT $%d OFFSET $%d`, order, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []FindingCaseRow{}
	groups = []int64{}
	for rows.Next() {
		var cid, fid int64
		var raw []byte
		if scanErr := rows.Scan(&cid, &fid, &raw); scanErr != nil {
			return nil, nil, scanErr
		}
		r := FindingCaseRow{FindingID: fid}
		if unmarshalErr := json.Unmarshal(raw, &r.MatchedIDs); unmarshalErr != nil {
			return nil, nil, unmarshalErr
		}
		out = append(out, r)
		groups = append(groups, cid)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, groups, nil
}

func (d *DB) hydrateFindingCaseRows(out []FindingCaseRow, groups []int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(len(out) == len(groups), "length invariant failed: len(out) == len(groups)")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	cols := strings.Replace(caseColumns, "c.report,", "''::text,", 1)
	for i, cid := range groups {
		if cid <= 0 {
			continue
		}
		c, err := scanCase(d.queryRowBG(`SELECT `+cols+` FROM finding_cases c WHERE id=$1`, cid))
		if err != nil {
			return err
		}
		assert.That(d.reqCtx != nil, "DB request context must not be nil")
		if countErr := d.loadFindingCaseCountsCtx(d.reqCtx, c); countErr != nil {
			return countErr
		}
		out[i].Case = c
		out[i].FindingID = 0
	}
	return nil
}

func sortedFindingIDs(ids []int64) ([]int64, error) {
	set := map[int64]bool{}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, errors.New("invalid finding id")
		}
		if !set[id] {
			set[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) < 2 {
		return nil, errors.New("at least two finding records are required")
	}
	assert.That(len(out) >= 2, "sorted finding IDs must have at least two entries")
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func lockCaseTask(ctx context.Context, tx *sql.Tx, taskID int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if taskID <= 0 {
		return errors.New("merging requires the same task, which must still exist")
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(5100000000000000)+taskID); err != nil {
		return err
	}
	var id int64
	return tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&id)
}

// MergeFindingCase merges two or more same-task findings into one group.
func (d *DB) MergeFindingCase(ctx context.Context, taskID int64, ids []int64, title, reason, actor string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	return d.mergeFindingCase(ctx, taskID, ids, title, reason, actor, 0, nil)
}

func (d *DB) mergeFindingCase(ctx context.Context, taskID int64, ids []int64, title, reason, actor string, suggestionID int64, dropped []int64) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	ids, err := sortedFindingIDs(ids)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(title) == "" || strings.TrimSpace(reason) == "" {
		return 0, errors.New("a finding name and an evidence-based merge reason are required")
	}
	keptIDs := append([]int64(nil), ids...)
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if prepErr := prepareMergeTaskAndSuggestionTx(ctx, tx, taskID, suggestionID); prepErr != nil {
		return 0, prepErr
	}
	groups, all, err := expandMergeGroupsTx(ctx, tx, taskID, ids)
	if err != nil {
		return 0, err
	}
	mergedIDs, raw, err := validateUnblockedMergeSetTx(ctx, tx, all)
	if err != nil {
		return 0, err
	}
	cid, err := applyMergeGroupTx(ctx, tx, taskID, groups, mergedIDs, raw, title, reason, actor)
	if err != nil {
		return 0, err
	}
	if blockErr := recordExcludedMergeBlocksTx(ctx, tx, all, dropped, keptIDs); blockErr != nil {
		return 0, blockErr
	}
	if suggestionID > 0 {
		if _, updErr := tx.ExecContext(ctx, `UPDATE finding_case_suggestions SET state='accepted' WHERE id=$1 AND state='pending'`, suggestionID); updErr != nil {
			return 0, updErr
		}
	}
	if sweepErr := sweepFindingCaseSuggestions(ctx, tx, taskID); sweepErr != nil {
		return 0, sweepErr
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, commitErr
	}
	return cid, nil
}

func prepareMergeTaskAndSuggestionTx(ctx context.Context, tx *sql.Tx, taskID, suggestionID int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if err := lockCaseTask(ctx, tx, taskID); err != nil {
		return err
	}
	if suggestionID <= 0 {
		return nil
	}
	var state string
	if err := tx.QueryRowContext(ctx, `SELECT state FROM finding_case_suggestions WHERE id=$1 FOR UPDATE`, suggestionID).Scan(&state); err != nil {
		return err
	}
	if state != "pending" {
		return ErrFindingCaseConflict
	}
	return nil
}

func expandMergeGroupsTx(ctx context.Context, tx *sql.Tx, taskID int64, ids []int64) (groups []int64, all map[int64]bool, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	groupSet := map[int64]bool{}
	for _, id := range ids {
		var tid sql.NullInt64
		var group int64
		if scanErr := tx.QueryRowContext(ctx, `SELECT f.task_id,COALESCE(m.case_id,0) FROM findings f LEFT JOIN finding_case_members m ON m.finding_id=f.id WHERE f.id=$1`, id).Scan(&tid, &group); scanErr != nil {
			return nil, nil, scanErr
		}
		if !tid.Valid || tid.Int64 != taskID {
			return nil, nil, errors.New("only findings of the same task can be merged")
		}
		if group > 0 {
			groupSet[group] = true
		}
	}
	groups = make([]int64, 0, len(groupSet))
	for g := range groupSet {
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i] < groups[j] })
	all = map[int64]bool{}
	for _, id := range ids {
		all[id] = true
	}
	for _, g := range groups {
		if loadErr := addGroupMembersTx(ctx, tx, g, all); loadErr != nil {
			return nil, nil, loadErr
		}
	}
	return groups, all, nil
}

func addGroupMembersTx(ctx context.Context, tx *sql.Tx, groupID int64, dst map[int64]bool) (err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(dst != nil, "dst must not be nil")
	rows, err := tx.QueryContext(ctx, `SELECT finding_id FROM finding_case_members WHERE case_id=$1`, groupID)
	if err != nil {
		return err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var id int64
		if scanErr := rows.Scan(&id); scanErr != nil {
			return scanErr
		}
		dst[id] = true
	}
	return rows.Err()
}

func validateUnblockedMergeSetTx(ctx context.Context, tx *sql.Tx, all map[int64]bool) (mergedIDs []int64, raw []byte, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(all != nil, "all must not be nil")
	mergedIDs = make([]int64, 0, len(all))
	for id := range all {
		mergedIDs = append(mergedIDs, id)
	}
	sort.Slice(mergedIDs, func(i, j int) bool { return mergedIDs[i] < mergedIDs[j] })
	raw, err = json.Marshal(mergedIDs)
	if err != nil {
		return nil, nil, err
	}
	var blocked bool
	if scanErr := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM finding_case_blocks WHERE left_id IN(SELECT value::bigint FROM jsonb_array_elements_text($1::jsonb)) AND right_id IN(SELECT value::bigint FROM jsonb_array_elements_text($1::jsonb)))`, string(raw)).Scan(&blocked); scanErr != nil {
		return nil, nil, scanErr
	}
	if blocked {
		return nil, nil, errors.New("a human has rejected or revoked merging these records")
	}
	return mergedIDs, raw, nil
}

func applyMergeGroupTx(ctx context.Context, tx *sql.Tx, taskID int64, groups, ids []int64, raw []byte, title, reason, actor string) (int64, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var cid int64
	if len(groups) > 0 {
		cid = groups[0]
	} else if err := tx.QueryRowContext(ctx, `INSERT INTO finding_cases(task_id,origin_task_id,title,reason) VALUES($1,$1,$2,$3) RETURNING id`, taskID, title, reason).Scan(&cid); err != nil {
		return 0, err
	}
	var changed int64
	for _, id := range ids {
		res, err := tx.ExecContext(ctx, `INSERT INTO finding_case_members(finding_id,case_id) VALUES($1,$2) ON CONFLICT(finding_id) DO UPDATE SET case_id=EXCLUDED.case_id WHERE finding_case_members.case_id<>EXCLUDED.case_id`, id, cid)
		if err != nil {
			return 0, err
		}
		assert.That(res != nil, "SQL result must not be nil")
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		changed += n
	}
	for _, g := range groups {
		if g != cid {
			if _, err := tx.ExecContext(ctx, `UPDATE finding_cases SET active=false,version=version+1 WHERE id=$1`, g); err != nil {
				return 0, err
			}
		}
	}
	if changed > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE finding_cases SET version=version+1 WHERE id=$1`, cid); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_case_events(case_id,action,actor,reason,finding_ids) VALUES($1,'merge',$2,$3,$4)`, cid, actor, reason, string(raw)); err != nil {
			return 0, err
		}
	}
	assert.That(cid > 0, "merged case ID must be positive")
	return cid, nil
}

func recordExcludedMergeBlocksTx(ctx context.Context, tx *sql.Tx, all map[int64]bool, dropped, keptIDs []int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(all != nil, "all must not be nil")
	for _, excluded := range dropped {
		if all[excluded] {
			return fmt.Errorf("excluded record #%d is already in the same folder as the selected records; remove it from that folder before confirming", excluded)
		}
		for _, kept := range keptIDs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO finding_case_blocks(left_id,right_id,reason)
                    VALUES(LEAST($1::bigint,$2::bigint),GREATEST($1::bigint,$2::bigint),'excluded during manual group confirmation')
                    ON CONFLICT DO NOTHING`, excluded, kept); err != nil {
				return err
			}
		}
	}
	return nil
}

func sweepFindingCaseSuggestions(ctx context.Context, tx *sql.Tx, taskID int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	if _, err := tx.ExecContext(ctx, `UPDATE finding_case_suggestions s SET state='accepted'
        WHERE s.task_id=$1 AND s.state='pending'
          AND (SELECT count(*) FROM finding_case_suggestion_members sm
               WHERE sm.suggestion_id=s.id
                 AND EXISTS (SELECT 1 FROM findings f WHERE f.id=sm.finding_id AND f.task_id=s.task_id)) >= 2
          AND (SELECT count(*) FROM finding_case_suggestion_members sm
               JOIN findings f ON f.id=sm.finding_id AND f.task_id=s.task_id
               JOIN finding_case_members cm ON cm.finding_id=sm.finding_id
               JOIN finding_cases c ON c.id=cm.case_id AND c.active
               WHERE sm.suggestion_id=s.id) >= 2
          AND (SELECT count(DISTINCT cm.case_id) FROM finding_case_suggestion_members sm
               JOIN findings f ON f.id=sm.finding_id AND f.task_id=s.task_id
               JOIN finding_case_members cm ON cm.finding_id=sm.finding_id
               JOIN finding_cases c ON c.id=cm.case_id AND c.active
               WHERE sm.suggestion_id=s.id) = 1
          AND NOT EXISTS (SELECT 1 FROM finding_case_suggestion_members sm
                          JOIN findings f ON f.id=sm.finding_id AND f.task_id=s.task_id
                          LEFT JOIN finding_case_members cm ON cm.finding_id=sm.finding_id
                          LEFT JOIN finding_cases c ON c.id=cm.case_id AND c.active
                          WHERE sm.suggestion_id=s.id AND c.id IS NULL)`, taskID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE finding_case_suggestions s SET state='obsolete'
        WHERE s.task_id=$1 AND s.state='pending' AND (
          (SELECT count(*) FROM finding_case_suggestion_members sm
           JOIN findings f ON f.id=sm.finding_id AND f.task_id=s.task_id
           WHERE sm.suggestion_id=s.id) < 2
          OR EXISTS (SELECT 1
                    FROM finding_case_suggestion_members a
                    JOIN finding_case_suggestion_members b
                      ON b.suggestion_id=a.suggestion_id AND a.finding_id < b.finding_id
                    JOIN findings fa ON fa.id=a.finding_id AND fa.task_id=s.task_id
                    JOIN findings fb ON fb.id=b.finding_id AND fb.task_id=s.task_id
                    JOIN finding_case_blocks bl ON bl.left_id=a.finding_id AND bl.right_id=b.finding_id
                    WHERE a.suggestion_id=s.id))`, taskID)
	return err
}

// RemoveFindingCaseMember detaches one finding from a group and blocks future merges with its peers.
func (d *DB) RemoveFindingCaseMember(ctx context.Context, cid, fid int64, reason string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	c, err := d.getFindingCaseCtx(ctx, cid)
	if err != nil {
		return err
	}
	if c == nil {
		return errors.New("merge group does not exist")
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	origin, err := lockCaseOriginTx(ctx, tx, cid)
	if err != nil {
		return err
	}
	alreadyDetached, err := verifyMemberInCaseTx(ctx, tx, cid, fid)
	if err != nil {
		return err
	}
	if alreadyDetached {
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO finding_case_blocks(left_id,right_id,reason) SELECT LEAST($1,finding_id),GREATEST($1,finding_id),$3 FROM finding_case_members WHERE case_id=$2 AND finding_id<>$1 ON CONFLICT DO NOTHING`, fid, cid, reason); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO finding_case_events(case_id,action,actor,reason,finding_ids) VALUES($1,'detach','human',$2,jsonb_build_array($3::bigint))`, cid, reason, fid); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM finding_case_members WHERE case_id=$1 AND finding_id=$2`, cid, fid); err != nil {
		return err
	}
	if sweepErr := sweepFindingCaseSuggestions(ctx, tx, origin); sweepErr != nil {
		return sweepErr
	}
	return tx.Commit()
}

func lockCaseOriginTx(ctx context.Context, tx *sql.Tx, cid int64) (int64, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var origin int64
	if err := tx.QueryRowContext(ctx, `SELECT origin_task_id FROM finding_cases WHERE id=$1`, cid).Scan(&origin); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(5100000000000000)+origin); err != nil {
		return 0, err
	}
	var live int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, origin).Scan(&live); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	return origin, nil
}

func verifyMemberInCaseTx(ctx context.Context, tx *sql.Tx, cid, fid int64) (bool, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	var current int64
	err := tx.QueryRowContext(ctx, `SELECT case_id FROM finding_case_members WHERE finding_id=$1`, fid).Scan(&current)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			var removed bool
			checkErr := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM finding_case_events WHERE case_id=$1 AND finding_ids @> jsonb_build_array($2::bigint))`, cid, fid).Scan(&removed)
			if checkErr == nil && removed {
				return true, nil
			}
		}
		return false, err
	}
	if current != cid {
		return false, ErrFindingCaseConflict
	}
	return false, nil
}

// UpdateFindingCaseReport saves a unified report, title, and severity on an active group.
func (d *DB) UpdateFindingCaseReport(ctx context.Context, cid, version int64, title, report, severity, reason string) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if !ValidSeverity(severity) || strings.TrimSpace(report) == "" || strings.TrimSpace(reason) == "" || strings.TrimSpace(title) == "" {
		return errors.New("the full report, name, a valid severity and the severity rationale are required")
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	c, err := scanCase(tx.QueryRowContext(ctx, `SELECT `+caseColumns+` FROM finding_cases c WHERE id=$1 FOR UPDATE`, cid))
	if err != nil {
		return err
	}
	if !c.Active || c.Version != version {
		return ErrFindingCaseConflict
	}
	if c.Title == title && c.Report == report && c.Severity == severity && c.SeverityReason == reason && c.ReportVersion == version {
		return tx.Commit()
	}
	if _, err = tx.ExecContext(ctx, `UPDATE finding_cases SET title=$2,report=$3,severity=$4,severity_reason=$5,report_version=$6 WHERE id=$1`, cid, title, report, severity, reason, version); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO finding_case_events(case_id,action,actor,reason) VALUES($1,'report_updated','reporter',$2)`, cid, "Unified report updated; severity rationale: "+reason); err != nil {
		return err
	}
	return tx.Commit()
}

type suggestionQuery interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func scanInt64Column(rows *sql.Rows) (ids []int64, err error) {
	assert.That(rows != nil, "rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	ids = []int64{}
	for rows.Next() {
		var id int64
		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, scanErr
		}
		ids = append(ids, id)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return ids, nil
}

func suggestionMembers(ctx context.Context, q suggestionQuery, suggestionID, taskID int64) ([]int64, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(q != nil, "q must not be nil")
	rows, err := q.QueryContext(ctx, `SELECT sm.finding_id
        FROM finding_case_suggestion_members sm
        JOIN findings f ON f.id=sm.finding_id AND f.task_id=$2
        WHERE sm.suggestion_id=$1 ORDER BY sm.finding_id`, suggestionID, taskID)
	if err != nil {
		return nil, err
	}
	ids, err := scanInt64Column(rows)
	if err != nil || len(ids) > 0 {
		return ids, err
	}
	fallbackRows, err := q.QueryContext(ctx, `SELECT x.finding_id FROM (
            SELECT s.left_id AS finding_id FROM finding_case_suggestions s WHERE s.id=$1
            UNION SELECT s.right_id FROM finding_case_suggestions s WHERE s.id=$1
        ) x JOIN findings f ON f.id=x.finding_id AND f.task_id=$2 ORDER BY x.finding_id`, suggestionID, taskID)
	if err != nil {
		return nil, err
	}
	return scanInt64Column(fallbackRows)
}

// SuggestFindingCase stores or updates a pending merge proposal for 2 to 20 same-task findings.
func (d *DB) SuggestFindingCase(ctx context.Context, taskID int64, findingIDs []int64, title, reason string) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	ids, err := validateSuggestFindingCaseInput(findingIDs, title, reason)
	if err != nil {
		return 0, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return 0, err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := lockCaseTask(ctx, tx, taskID); lockErr != nil {
		return 0, lockErr
	}
	if checkErr := verifySuggestableFindingsTx(ctx, tx, taskID, ids); checkErr != nil {
		return 0, checkErr
	}
	if blockErr := checkBlockedSuggestionPairsTx(ctx, tx, ids); blockErr != nil {
		return 0, blockErr
	}
	suggestionID, err := upsertPendingSuggestionTx(ctx, tx, taskID, ids, title, reason)
	if err != nil {
		return 0, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return 0, commitErr
	}
	return suggestionID, nil
}

func validateSuggestFindingCaseInput(findingIDs []int64, title, reason string) ([]int64, error) {
	if strings.TrimSpace(title) == "" || strings.TrimSpace(reason) == "" {
		return nil, errors.New("a suggestion requires a name and a specific evidence-based reason")
	}
	if len(findingIDs) > 20 {
		return nil, errors.New("a suspected-duplicate group can hold at most 20 records")
	}
	seen := make(map[int64]bool, len(findingIDs))
	for _, fid := range findingIDs {
		if seen[fid] {
			return nil, errors.New("record ids in a suspected-duplicate group must be unique")
		}
		seen[fid] = true
	}
	return sortedFindingIDs(findingIDs)
}

func verifySuggestableFindingsTx(ctx context.Context, tx *sql.Tx, taskID int64, ids []int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	caseIDs := map[int64]bool{}
	sameActiveCase := true
	var firstCase int64
	for _, fid := range ids {
		var tid sql.NullInt64
		var cid int64
		if err := tx.QueryRowContext(ctx, `SELECT f.task_id,COALESCE(CASE WHEN c.active THEN m.case_id ELSE 0 END,0)
				FROM findings f LEFT JOIN finding_case_members m ON m.finding_id=f.id
                LEFT JOIN finding_cases c ON c.id=m.case_id WHERE f.id=$1`, fid).Scan(&tid, &cid); err != nil {
			return err
		}
		if !tid.Valid || tid.Int64 != taskID {
			return errors.New("merges can only be suggested within the same task")
		}
		switch {
		case cid == 0:
			sameActiveCase = false
		case firstCase == 0:
			firstCase = cid
			caseIDs[cid] = true
		case firstCase != cid:
			sameActiveCase = false
		}
	}
	if sameActiveCase && firstCase > 0 && len(caseIDs) == 1 {
		return errors.New("already in the same folder")
	}
	return nil
}

func checkBlockedSuggestionPairsTx(ctx context.Context, tx *sql.Tx, ids []int64) (err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	rows, err := tx.QueryContext(ctx, `SELECT left_id,right_id FROM finding_case_blocks
            WHERE left_id IN (SELECT value::bigint FROM jsonb_array_elements_text($1::jsonb))
              AND right_id IN (SELECT value::bigint FROM jsonb_array_elements_text($1::jsonb))
            ORDER BY left_id,right_id`, string(raw))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	blocked := []string{}
	for rows.Next() {
		var left, right int64
		if scanErr := rows.Scan(&left, &right); scanErr != nil {
			return scanErr
		}
		blocked = append(blocked, fmt.Sprintf("#%d/#%d", left, right))
	}
	if rowErr := rows.Err(); rowErr != nil {
		return rowErr
	}
	if len(blocked) > 0 {
		return fmt.Errorf("a human has rejected merging these records: %s; remove one side and resubmit", strings.Join(blocked, ", "))
	}
	return nil
}

type pendingSuggestionGroup struct {
	id      int64
	members []int64
	title   string
	reason  string
}

func loadPendingSuggestionGroupsTx(ctx context.Context, tx *sql.Tx, taskID int64) (groups []pendingSuggestionGroup, err error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	rows, err := tx.QueryContext(ctx, `SELECT id,title,reason FROM finding_case_suggestions
            WHERE task_id=$1 AND state='pending' ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	groups = []pendingSuggestionGroup{}
	for rows.Next() {
		var g pendingSuggestionGroup
		if scanErr := rows.Scan(&g.id, &g.title, &g.reason); scanErr != nil {
			return nil, scanErr
		}
		groups = append(groups, g)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	for i := range groups {
		groups[i].members, err = suggestionMembers(ctx, tx, groups[i].id, taskID)
		if err != nil {
			return nil, err
		}
	}
	return groups, nil
}

func containsAllInt64(group []int64, set map[int64]bool) bool {
	for _, fid := range group {
		if !set[fid] {
			return false
		}
	}
	return true
}

func classifyPendingSuggestions(groups []pendingSuggestionGroup, ids []int64) (exact, superset int64, supersede []int64) {
	want := make(map[int64]bool, len(ids))
	for _, fid := range ids {
		want[fid] = true
	}
	for _, g := range groups {
		gm := make(map[int64]bool, len(g.members))
		for _, fid := range g.members {
			gm[fid] = true
		}
		switch {
		case len(g.members) == len(ids) && containsAllInt64(ids, gm) && containsAllInt64(g.members, want):
			if exact == 0 {
				exact = g.id
			} else {
				supersede = append(supersede, g.id)
			}
		case len(g.members) > len(ids) && containsAllInt64(ids, gm):
			if superset == 0 {
				superset = g.id
			}
		case len(g.members) < len(ids) && containsAllInt64(g.members, want):
			supersede = append(supersede, g.id)
		}
	}
	return exact, superset, supersede
}

func upsertPendingSuggestionTx(ctx context.Context, tx *sql.Tx, taskID int64, ids []int64, title, reason string) (int64, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	assert.That(len(ids) >= 2, "length invariant failed: len(ids) >= 2")
	groups, err := loadPendingSuggestionGroupsTx(ctx, tx, taskID)
	if err != nil {
		return 0, err
	}
	exact, superset, supersede := classifyPendingSuggestions(groups, ids)
	for _, sid := range supersede {
		if _, updErr := tx.ExecContext(ctx, `UPDATE finding_case_suggestions SET state='superseded' WHERE id=$1 AND state='pending'`, sid); updErr != nil {
			return 0, updErr
		}
	}
	if exact > 0 {
		_, err = tx.ExecContext(ctx, `UPDATE finding_case_suggestions SET title=$2,reason=$3 WHERE id=$1`, exact, title, reason)
		return exact, err
	}
	if superset > 0 {
		return superset, nil
	}
	var suggestionID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO finding_case_suggestions(task_id,left_id,right_id,title,reason)
            VALUES($1,$2,$3,$4,$5) RETURNING id`, taskID, ids[0], ids[1], title, reason).Scan(&suggestionID); err != nil {
		return 0, err
	}
	for _, fid := range ids {
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_case_suggestion_members(suggestion_id,finding_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, suggestionID, fid); err != nil {
			return 0, err
		}
	}
	assert.That(suggestionID > 0, "inserted suggestion ID must be positive")
	return suggestionID, nil
}

// FindingCaseSuggestions returns pending merge suggestions for one task or all tasks.
func (d *DB) FindingCaseSuggestions(taskID int64) ([]FindingCaseSuggestion, error) {
	assert.That(d != nil, "DB must not be nil")
	items, err := d.queryPendingSuggestionCards(taskID)
	if err != nil {
		return nil, err
	}
	out := make([]FindingCaseSuggestion, 0, len(items))
	for _, s := range items {
		assert.That(d.reqCtx != nil, "DB request context must not be nil")
		ids, memberErr := suggestionMembers(d.reqCtx, d, s.ID, s.TaskID)
		if memberErr != nil {
			return nil, memberErr
		}
		if len(ids) < 2 {
			continue
		}
		s.LeftID, s.RightID = ids[0], ids[1]
		for _, fid := range ids {
			s.FindingIDs = append(s.FindingIDs, strconv.FormatInt(fid, 10))
		}
		out = append(out, s)
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

func (d *DB) queryPendingSuggestionCards(taskID int64) (items []FindingCaseSuggestion, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT id,task_id,left_id,right_id,title,reason,state
        FROM finding_case_suggestions WHERE state='pending' AND ($1::bigint=0 OR task_id=$1) ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	items = []FindingCaseSuggestion{}
	for rows.Next() {
		var s FindingCaseSuggestion
		if scanErr := rows.Scan(&s.ID, &s.TaskID, &s.LeftID, &s.RightID, &s.Title, &s.Reason, &s.State); scanErr != nil {
			return nil, scanErr
		}
		items = append(items, s)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(items != nil, "result items must not be nil")
	return items, nil
}

// ResolveFindingCaseSuggestion accepts or rejects one pending merge proposal.
func (d *DB) ResolveFindingCaseSuggestion(ctx context.Context, id int64, accept bool, exclude []int64) (int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	var s FindingCaseSuggestion
	if err := d.QueryRowContext(ctx, `SELECT task_id,title,reason,state FROM finding_case_suggestions WHERE id=$1`, id).Scan(&s.TaskID, &s.Title, &s.Reason, &s.State); err != nil {
		return 0, err
	}
	if s.State != "pending" {
		return 0, ErrFindingCaseConflict
	}
	kept, err := d.filterSuggestionMembers(ctx, id, s.TaskID, exclude)
	if err != nil {
		return 0, err
	}
	if accept {
		if len(kept) < 2 {
			return 0, errors.New("at least two records must be kept")
		}
		return d.mergeFindingCase(ctx, s.TaskID, kept, s.Title, s.Reason, "human", id, exclude)
	}
	if len(exclude) > 0 {
		return 0, errors.New("records cannot be excluded when rejecting a group")
	}
	return 0, d.rejectFindingCaseSuggestion(ctx, id, s.TaskID)
}

func (d *DB) filterSuggestionMembers(ctx context.Context, id, taskID int64, exclude []int64) ([]int64, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	members, err := suggestionMembers(ctx, d, id, taskID)
	if err != nil {
		return nil, err
	}
	if len(members) < 2 {
		return nil, errors.New("the suspected-duplicate group does not have enough members")
	}
	memberSet := make(map[int64]bool, len(members))
	for _, fid := range members {
		memberSet[fid] = true
	}
	excludeSet := make(map[int64]bool, len(exclude))
	for _, fid := range exclude {
		if !memberSet[fid] {
			return nil, fmt.Errorf("excluded record #%d does not belong to this group", fid)
		}
		excludeSet[fid] = true
	}
	kept := make([]int64, 0, len(members))
	for _, fid := range members {
		if !excludeSet[fid] {
			kept = append(kept, fid)
		}
	}
	return kept, nil
}

func (d *DB) rejectFindingCaseSuggestion(ctx context.Context, id, taskID int64) error {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	tx, err := d.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	assert.That(tx != nil, "transaction must not be nil")
	defer rollbackTx(tx)
	if lockErr := prepareMergeTaskAndSuggestionTx(ctx, tx, taskID, id); lockErr != nil {
		return lockErr
	}
	members, err := suggestionMembers(ctx, tx, id, taskID)
	if err != nil {
		return err
	}
	if blockErr := blockRejectedSuggestionPairsTx(ctx, tx, members); blockErr != nil {
		return blockErr
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_case_suggestions SET state='rejected' WHERE id=$1`, id); err != nil {
		return err
	}
	if sweepErr := sweepFindingCaseSuggestions(ctx, tx, taskID); sweepErr != nil {
		return sweepErr
	}
	return tx.Commit()
}

func blockRejectedSuggestionPairsTx(ctx context.Context, tx *sql.Tx, members []int64) error {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(tx != nil, "transaction must not be nil")
	for i := 0; i < len(members); i++ {
		for j := i + 1; j < len(members); j++ {
			var leftCase, rightCase sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT m.case_id FROM finding_case_members m JOIN finding_cases c ON c.id=m.case_id AND c.active WHERE m.finding_id=$1`, members[i]).Scan(&leftCase); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err := tx.QueryRowContext(ctx, `SELECT m.case_id FROM finding_case_members m JOIN finding_cases c ON c.id=m.case_id AND c.active WHERE m.finding_id=$1`, members[j]).Scan(&rightCase); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if leftCase.Valid && rightCase.Valid && leftCase.Int64 == rightCase.Int64 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO finding_case_blocks(left_id,right_id,reason)
                    VALUES(LEAST($1::bigint,$2::bigint),GREATEST($1::bigint,$2::bigint),'manually rejected') ON CONFLICT DO NOTHING`, members[i], members[j]); err != nil {
				return err
			}
		}
	}
	return nil
}

// FindingDistinctStats holds deduplicated finding and severity counts.
type FindingDistinctStats struct {
	Total      int `json:"total"`
	Reports    int `json:"reports"`
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Unassessed int `json:"unassessed"`
}

// DistinctFindingStats returns deduplicated finding counts for one task filter.
func (d *DB) DistinctFindingStats(taskID string) (*FindingDistinctStats, error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	filter := FindingFilter{TaskID: taskID}
	where, args := filter.where()
	s := new(FindingDistinctStats)
	err := d.queryRowBG(`WITH observations AS (SELECT f.id,f.severity,COALESCE(m.case_id,0) cid FROM findings f LEFT JOIN tasks t ON t.id=f.task_id LEFT JOIN finding_case_members m ON m.finding_id=f.id`+where+`), defects AS (SELECT severity FROM observations WHERE cid=0 UNION ALL SELECT c.severity FROM finding_cases c WHERE c.id IN(SELECT cid FROM observations WHERE cid>0)) SELECT count(*),(SELECT count(*) FROM observations),count(*) FILTER(WHERE severity='critical'),count(*) FILTER(WHERE severity='high'),count(*) FILTER(WHERE severity='medium'),count(*) FILTER(WHERE severity='low'),count(*) FILTER(WHERE severity='') FROM defects`, args...).
		Scan(&s.Total, &s.Reports, &s.Critical, &s.High, &s.Medium, &s.Low, &s.Unassessed)
	return s, err
}

// FindingCaseCandidates returns ranked duplicate candidates for one finding.
func (d *DB) FindingCaseCandidates(fid int64, page, size int, scope ...[]int64) (out []map[string]any, total, strongTotal int, err error) {
	assert.That(d != nil, "DB must not be nil")
	f, err := d.FindingCaseSummary(fid)
	if err != nil {
		return nil, 0, 0, err
	}
	if f == nil || f.TaskID == nil {
		return nil, 0, 0, errors.New("the finding's task is unavailable")
	}
	if page < 1 {
		page = 1
	}
	assert.That(page >= 1, "page number must be at least 1")
	if size < 1 || size > 100 {
		size = 20
	}
	base, args, err := buildFindingCaseCandidatesQuery(fid, f, scope)
	if err != nil {
		return nil, 0, 0, err
	}
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if countErr := d.queryRowBG(base+` SELECT count(*),count(*) FILTER(WHERE strong) FROM candidates`, args...).Scan(&total, &strongTotal); countErr != nil {
		return nil, 0, 0, countErr
	}
	out, err = d.scanFindingCaseCandidates(base, append(args, size, (page-1)*size))
	return out, total, strongTotal, err
}

func buildFindingCaseCandidatesQuery(fid int64, f *Finding, scope [][]int64) (base string, args []any, err error) {
	assert.That(f != nil, "f must not be nil")
	assert.That(f.TaskID != nil, "f.TaskID must not be nil")
	assets := []byte("[]")
	if f.AssetIDs != nil {
		assets, err = json.Marshal(f.AssetIDs)
		if err != nil {
			return "", nil, err
		}
		assert.That(len(assets) > 0, "marshaled JSON must not be empty")
	}
	where := ` WHERE f.task_id=$1 AND f.id<>$2 AND NOT EXISTS(SELECT 1 FROM finding_case_blocks b WHERE b.left_id=LEAST(f.id,$2::bigint) AND b.right_id=GREATEST(f.id,$2::bigint))
      AND ((trim($3::text)<>'' AND lower(f.vulnclass)=lower($3)) OR (trim($4::text)<>'' AND lower(f.name)=lower($4))
        OR EXISTS(SELECT 1 FROM jsonb_array_elements(COALESCE(NULLIF(f.asset_ids,'null'::jsonb),'[]'::jsonb)) a WHERE a.value IN(SELECT value FROM jsonb_array_elements($5::jsonb))))`
	args = []any{*f.TaskID, fid, f.VulnClass, f.Name, string(assets)}
	if len(scope) > 0 {
		raw, marshalErr := json.Marshal(scope[0])
		if marshalErr != nil {
			return "", nil, marshalErr
		}
		where += ` AND f.id IN (SELECT jsonb_array_elements_text($6::jsonb)::bigint)`
		args = append(args, string(raw))
	}
	classHit := `(trim(f.vulnclass)<>'' AND lower(f.vulnclass)=lower($3))`
	assetHit := `EXISTS(SELECT 1 FROM jsonb_array_elements(COALESCE(NULLIF(f.asset_ids,'null'::jsonb),'[]'::jsonb)) a WHERE a.value IN (SELECT value FROM jsonb_array_elements($5::jsonb)))`
	nameHit := `(trim(f.name)<>'' AND lower(f.name)=lower($4))`
	scoreExpr := fmt.Sprintf(`(CASE WHEN %s THEN 2 ELSE 0 END + CASE WHEN %s THEN 2 ELSE 0 END + CASE WHEN %s THEN 1 ELSE 0 END + CASE WHEN (%s AND %s) THEN 3 ELSE 0 END)`, classHit, assetHit, nameHit, classHit, assetHit)
	strongExpr := fmt.Sprintf(`(%s AND %s)`, classHit, assetHit)
	base = `WITH candidates AS (SELECT f.id,f.name,f.vulnclass,f.severity,left(f.summary,400) AS summary,f.asset_ids,
        COALESCE(m.case_id,0) AS case_id,
        ` + scoreExpr + ` AS score,
        ` + strongExpr + ` AS strong,
        ARRAY_REMOVE(ARRAY[
            CASE WHEN ` + classHit + ` THEN 'same vulnerability class' END,
            CASE WHEN ` + assetHit + ` THEN 'asset overlap' END,
            CASE WHEN ` + nameHit + ` THEN 'same name' END
        ]::text[], NULL) AS hit_reasons
        FROM findings f LEFT JOIN finding_case_members m ON m.finding_id=f.id` + where + `)`
	return base, args, nil
}

func (d *DB) scanFindingCaseCandidates(base string, args []any) (out []map[string]any, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(len(args) >= 2, "length invariant failed: len(args) >= 2")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(base+fmt.Sprintf(` SELECT id,name,vulnclass,severity,summary,asset_ids,case_id,score,strong,to_json(hit_reasons)
        FROM candidates ORDER BY score DESC,id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = []map[string]any{}
	for rows.Next() {
		var id, cid, score int64
		var name, class, severity, summary string
		var assetIDs, hitReasonsRaw json.RawMessage
		var strong bool
		if scanErr := rows.Scan(&id, &name, &class, &severity, &summary, &assetIDs, &cid, &score, &strong, &hitReasonsRaw); scanErr != nil {
			return nil, scanErr
		}
		var hitReasons []string
		if unmarshalErr := json.Unmarshal(hitReasonsRaw, &hitReasons); unmarshalErr != nil {
			return nil, unmarshalErr
		}
		tier := "weak"
		if strong {
			tier = "strong"
		}
		out = append(out, map[string]any{
			"finding_id":  strconv.FormatInt(id, 10),
			"name":        name,
			"vulnclass":   class,
			"severity":    severity,
			"summary":     summary,
			"asset_ids":   assetIDs,
			"case_id":     strconv.FormatInt(cid, 10),
			"score":       int(score),
			"hit_reasons": hitReasons,
			"tier":        tier,
		})
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// DistinctFindingStatsByTask returns deduplicated finding stats keyed by task ID string.
func (d *DB) DistinctFindingStatsByTask() (out map[string]*FindingDistinctStats, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`WITH observations AS (
        SELECT f.task_id,CASE WHEN m.case_id IS NULL THEN 'f:'||f.id ELSE 'c:'||m.case_id END entity,
        CASE WHEN m.case_id IS NULL THEN f.severity ELSE c.severity END severity
        FROM findings f LEFT JOIN finding_case_members m ON m.finding_id=f.id LEFT JOIN finding_cases c ON c.id=m.case_id WHERE f.task_id IS NOT NULL)
        SELECT task_id,count(DISTINCT entity),count(*),
          count(DISTINCT entity) FILTER(WHERE severity='critical'),count(DISTINCT entity) FILTER(WHERE severity='high'),
          count(DISTINCT entity) FILTER(WHERE severity='medium'),count(DISTINCT entity) FILTER(WHERE severity='low'),
          count(DISTINCT entity) FILTER(WHERE severity='') FROM observations GROUP BY task_id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out = map[string]*FindingDistinctStats{}
	for rows.Next() {
		var id int64
		s := new(FindingDistinctStats)
		if scanErr := rows.Scan(&id, &s.Total, &s.Reports, &s.Critical, &s.High, &s.Medium, &s.Low, &s.Unassessed); scanErr != nil {
			return nil, scanErr
		}
		out[strconv.FormatInt(id, 10)] = s
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	assert.That(out != nil, "result collection must not be nil")
	return out, nil
}

// FindingCaseSummary returns one finding row, optionally with evidence text omitted.
func (d *DB) FindingCaseSummary(id int64, originalRow ...bool) (out *Finding, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	cols := strings.Replace(findingSelectCols, "f.evidence,", "''::text,", 1)
	if len(originalRow) > 0 && originalRow[0] {
		cols = findingSelectCols
	}
	rows, err := d.queryBG(`SELECT `+cols+` FROM findings f LEFT JOIN tasks t ON t.id=f.task_id WHERE f.id=$1`, id)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	fs, err := scanFindings(rows)
	if err != nil || len(fs) == 0 {
		return nil, err
	}
	return fs[0], nil
}

// FindingCaseListContext holds bounded display metadata for collapsed finding groups.
type FindingCaseListContext struct {
	TaskName        string
	TaskDescription string
	AssetIDs        []int64
	AssetCount      int
	LastFoundAt     time.Time
}

// FindingCaseListContexts returns display metadata for the given finding group IDs.
func (d *DB) FindingCaseListContexts(ids []int64) (result map[int64]FindingCaseListContext, err error) {
	assert.That(d != nil, "DB must not be nil")
	result = map[int64]FindingCaseListContext{}
	if len(ids) == 0 {
		return result, nil
	}
	assert.That(len(ids) > 0, "ids must not be empty")
	raw, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(`SELECT c.id,COALESCE(t.name,''),COALESCE(t.description,''),
    COALESCE((SELECT MAX(f.created_at) FROM finding_case_members m JOIN findings f ON f.id=m.finding_id WHERE m.case_id=c.id),c.created_at),
    COALESCE((SELECT jsonb_agg(v.id ORDER BY v.id) FROM (
        SELECT DISTINCT a.id FROM finding_case_members m JOIN findings f ON f.id=m.finding_id
        CROSS JOIN LATERAL jsonb_array_elements_text(f.asset_ids) e(v) JOIN assets a ON a.id=e.v::bigint
        WHERE m.case_id=c.id ORDER BY a.id LIMIT 4) v),'[]'::jsonb),
    (SELECT COUNT(DISTINCT a.id) FROM finding_case_members m JOIN findings f ON f.id=m.finding_id
        CROSS JOIN LATERAL jsonb_array_elements_text(f.asset_ids) e(v) JOIN assets a ON a.id=e.v::bigint WHERE m.case_id=c.id)
    FROM finding_cases c LEFT JOIN tasks t ON t.id=c.task_id
    WHERE c.id IN (SELECT jsonb_array_elements_text($1::jsonb)::bigint)`, string(raw))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var id int64
		var c FindingCaseListContext
		var assets []byte
		if scanErr := rows.Scan(&id, &c.TaskName, &c.TaskDescription, &c.LastFoundAt, &assets, &c.AssetCount); scanErr != nil {
			return nil, scanErr
		}
		if unmarshalErr := json.Unmarshal(assets, &c.AssetIDs); unmarshalErr != nil {
			return nil, unmarshalErr
		}
		result[id] = c
	}
	if rowErr := rows.Err(); rowErr != nil {
		return nil, rowErr
	}
	return result, nil
}

// MatchingFindingReportCount returns the count of findings that match filter.
func (d *DB) MatchingFindingReportCount(filter FindingFilter) (int, error) {
	assert.That(d != nil, "DB must not be nil")
	scoped, err := d.applyAssetScope(filter)
	if err != nil {
		return 0, err
	}
	where, args := scoped.where()
	var n int
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	err = d.queryRowBG(`SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON t.id=f.task_id`+where, args...).Scan(&n)
	return n, err
}
