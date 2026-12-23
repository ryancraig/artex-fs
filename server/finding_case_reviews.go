package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/intercept"
	"github.com/infrashift/lantern/internal/assert"
)

type findingReviewDecision struct {
	FindingID         int64  `json:"finding_id"`
	Verdict           string `json:"verdict"`
	Reason            string `json:"reason"`
	RootCauseEvidence string `json:"root_cause_evidence"`
}
type findingReviewConclusion struct {
	Summary   string                  `json:"summary"`
	Decisions []findingReviewDecision `json:"decisions"`
}

func (s *Server) isHistoricalFindingReview(ctx context.Context, conv int64) (bool, error) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	var exists bool
	err := s.m.pg.QueryRowContext(context.WithoutCancel(ctx), `SELECT EXISTS(SELECT 1 FROM finding_case_review_runs WHERE conversation_id=$1)`, conv).Scan(&exists)
	return exists, err
}

func (s *Server) toolCompleteFindingCaseReview() actool.CoreTool {
	assert.That(s != nil, "server must not be nil")
	return wrTool("complete_finding_case_review", "Before a historical/automatic merge review ends, submit the root-cause verdict for every record awaiting one and run acceptance: all records must have been read; a merged record only needs to be in an active case already, and the unified report can be completed later. Do not declare completion if acceptance fails.", func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var a findingReviewConclusion
		if err := json.Unmarshal(raw, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		conv := intercept.ConvIDFromContext(ctx)
		if err := s.saveFindingReviewConclusion(ctx, conv, a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text("Historical review accepted; the original records and reports are kept and the per-record root-cause verdicts are saved."), nil
	})
}

func rollbackReviewTx(tx *sql.Tx) {
	assert.That(tx != nil, "transaction must not be nil")
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		log.Printf("[review] rollback tx: %v", err)
	}
	assert.That(tx != nil, "rollback completed")
}

func validateFindingReviewRecord(ctx context.Context, tx *sql.Tx, id int64, d findingReviewDecision, hasRead bool) error {
	assert.That(ctx != nil && tx != nil && id > 0, "review validation inputs must be valid")
	if !hasRead {
		return fmt.Errorf("read selected record #%d with get_finding_record and give it a verdict first", id)
	}
	if strings.TrimSpace(d.Reason) == "" || strings.TrimSpace(d.RootCauseEvidence) == "" {
		return fmt.Errorf("record #%d is missing a reason or root-cause evidence", id)
	}
	var cid sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT m.case_id FROM findings f LEFT JOIN finding_case_members m ON m.finding_id=f.id WHERE f.id=$1`, id).Scan(&cid); err != nil {
		return err
	}
	switch d.Verdict {
	case "merged":
		if !cid.Valid {
			return fmt.Errorf("record #%d has not been merged yet", id)
		}
	case "independent":
		if cid.Valid {
			return fmt.Errorf("record #%d is already in a case and cannot be declared independent", id)
		}
	default:
		return errors.New("invalid verdict")
	}
	if !cid.Valid {
		return nil
	}
	var active bool
	if err := tx.QueryRowContext(ctx, `SELECT active FROM finding_cases WHERE id=$1 FOR SHARE`, cid.Int64).Scan(&active); err != nil {
		return err
	}
	if !active {
		return fmt.Errorf("case #%d is closed", cid.Int64)
	}
	assert.That(active, "merged case must be active")
	return nil
}

func (s *Server) saveFindingReviewConclusion(ctx context.Context, conv int64, a findingReviewConclusion) error {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	if conv <= 0 {
		return errors.New("only available in a historical review conversation with context")
	}
	tx, err := s.m.pg.BeginEvidenceTx(ctx)
	if err != nil {
		return err
	}
	defer rollbackReviewTx(tx)
	var idsRaw, readsRaw json.RawMessage
	var state string
	if scanErr := tx.QueryRowContext(ctx, `SELECT finding_ids,reviewed_ids,state FROM finding_case_review_runs WHERE conversation_id=$1 FOR UPDATE`, conv).Scan(&idsRaw, &readsRaw, &state); scanErr != nil {
		return scanErr
	}
	if state != "running" {
		return errors.New("the review conversation is not running; acceptance cannot be submitted")
	}
	var ids, reads []int64
	if unmarshalErr := json.Unmarshal(idsRaw, &ids); unmarshalErr != nil {
		return unmarshalErr
	}
	if unmarshalErr := json.Unmarshal(readsRaw, &reads); unmarshalErr != nil {
		return unmarshalErr
	}
	read := map[int64]bool{}
	for _, id := range reads {
		read[id] = true
	}
	decisions := map[int64]findingReviewDecision{}
	for _, d := range a.Decisions {
		if _, ok := decisions[d.FindingID]; ok {
			return errors.New("duplicate finding id in decisions")
		}
		decisions[d.FindingID] = d
	}
	if strings.TrimSpace(a.Summary) == "" || len(ids) != len(decisions) {
		return errors.New("a summary and a verdict for every selected record are required")
	}
	for _, id := range ids {
		d, ok := decisions[id]
		if !ok {
			return fmt.Errorf("read selected record #%d with get_finding_record and give it a verdict first", id)
		}
		if checkErr := validateFindingReviewRecord(ctx, tx, id, d, read[id]); checkErr != nil {
			return checkErr
		}
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE finding_case_review_runs SET conclusion=$2 WHERE conversation_id=$1`, conv, string(raw)); err != nil {
		return err
	}
	assert.That(len(raw) > 0, "review conclusion payload must not be empty")
	return tx.Commit()
}

func (s *Server) validateFindingReviewCompletion(ctx context.Context, conv int64) error {
	assert.That(s != nil && conv > 0, "server and conversation id must be valid")
	var raw json.RawMessage
	if err := s.m.pg.QueryRowContext(context.WithoutCancel(ctx), `SELECT conclusion FROM finding_case_review_runs WHERE conversation_id=$1`, conv).Scan(&raw); err != nil {
		return err
	}
	var a findingReviewConclusion
	if err := json.Unmarshal(raw, &a); err != nil {
		return err
	}
	if len(a.Decisions) == 0 {
		return errors.New("the review did not pass acceptance: no per-record root-cause verdicts were submitted through complete_finding_case_review; check the execution records")
	}
	assert.That(len(a.Decisions) > 0, "review decisions must not be empty")
	return s.saveFindingReviewConclusion(context.WithoutCancel(ctx), conv, a)
}

func matchUnifiedReportSection(t string, aliases [][]string) int {
	assert.That(len(aliases) > 0, "report section aliases must not be empty")
	if !strings.HasPrefix(t, "#") {
		return -1
	}
	heading := strings.TrimLeft(t, "#")
	if len(heading) == len(t) || !strings.HasPrefix(heading, " ") {
		return -1
	}
	lower := strings.ToLower(heading)
	for i, words := range aliases {
		for _, word := range words {
			if strings.Contains(lower, word) {
				return i
			}
		}
	}
	return -1
}

// unifiedReportScan holds the state of one pass over the lines of a unified
// report.
type unifiedReportScan struct {
	aliases    [][]string
	found      []bool
	current    int
	hasContent bool
	fence      string
}

// finish marks the current section as found when it has content.
func (sc *unifiedReportScan) finish() {
	assert.That(sc != nil && len(sc.found) == len(sc.aliases), "report scan must be initialized")
	if sc.current >= 0 && sc.hasContent {
		sc.found[sc.current] = true
	}
}

// line reads one trimmed line of the report.
func (sc *unifiedReportScan) line(t string) {
	assert.That(sc != nil, "report scan must not be nil")
	if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
		marker := t[:3]
		switch sc.fence {
		case "":
			sc.fence = marker
		case marker:
			sc.fence = ""
		}
		return
	}
	if sc.fence != "" {
		if t != "" {
			sc.hasContent = true
		}
		return
	}
	if next := matchUnifiedReportSection(t, sc.aliases); next >= 0 {
		sc.finish()
		sc.current = next
		sc.hasContent = false
		return
	}
	if strings.HasPrefix(t, "#") {
		return
	}
	if t != "" && t != "---" && t != "***" && t != ">" {
		sc.hasContent = true
	}
}

// validateUnifiedFindingReport checks required report sections and balanced code
// blocks.
func validateUnifiedFindingReport(report string) error {
	aliases := [][]string{{"overview", "summary"}, {"impact"}, {"prerequisite", "precondition"}, {"reproduction", "reproduce"}, {"evidence"}, {"poc", "full script", "verification script", "proof of concept"}, {"root cause"}, {"remediation", "recommendation", "fix"}}
	names := []string{"Overview", "Impact", "Prerequisites", "Reproduction steps", "Evidence", "PoC", "Root cause analysis", "Remediation"}
	assert.That(len(aliases) == len(names), "report section aliases and names must align")
	sc := &unifiedReportScan{aliases: aliases, found: make([]bool, len(aliases)), current: -1}
	for _, line := range strings.Split(report, "\n") {
		sc.line(strings.TrimSpace(line))
	}
	sc.finish()
	if sc.fence != "" {
		return errors.New("the unified report has an unclosed code block and may be truncated; complete it before saving")
	}
	missing := []string{}
	for i, ok := range sc.found {
		if !ok {
			missing = append(missing, names[i])
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the unified report is missing sections with content: %s; complete them before saving", strings.Join(missing, ", "))
	}
	assert.That(len(missing) == 0, "all required report sections must be present")
	return nil
}

func (s *Server) historicalFindingReviewSelection(ctx context.Context) ([]int64, error) {
	assert.That(s != nil && ctx != nil, "server and context must not be nil")
	conv := intercept.ConvIDFromContext(ctx)
	if conv == 0 {
		return nil, nil
	}
	var raw json.RawMessage
	err := s.m.pg.QueryRowContext(ctx, `SELECT finding_ids FROM finding_case_review_runs WHERE conversation_id=$1`, conv).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ids := []int64{}
	err = json.Unmarshal(raw, &ids)
	assert.That(ids != nil, "selection ids slice must not be nil")
	return ids, err
}
