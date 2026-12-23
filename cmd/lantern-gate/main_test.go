package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/report"
)

func TestLanternGateExitCodesForSARIFAndEnvelope(t *testing.T) {
	dir := t.TempDir()
	f := &db.Finding{
		ID:        1,
		VulnClass: "bola",
		Name:      "Cross-user access",
		Severity:  db.SeverityHigh,
		Status:    db.FindingConfirmed,
		Summary:   "Identity B accessed https://sfd-gateway:8443/v1/repos/1",
		Evidence:  "HTTP 200 returned",
	}

	sarifBytes, err := report.FindingsSARIF([]*db.Finding{f}, report.SARIFOptions{ToolVersion: "dev"})
	if err != nil {
		t.Fatalf("FindingsSARIF: %v", err)
	}
	sarifPath := filepath.Join(dir, "findings.sarif.json")
	if err := os.WriteFile(sarifPath, sarifBytes, 0o600); err != nil {
		t.Fatalf("write sarif: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"-input", sarifPath}, &out, &errBuf)
	if code != exitBlocked {
		t.Fatalf("expected exitBlocked (%d), got %d stderr=%s", exitBlocked, code, errBuf.String())
	}

	suppPath := filepath.Join(dir, "suppressions.json")
	if err := os.WriteFile(suppPath, []byte(`{"suppressions":[{"id":"allow-1","reason":"accepted in lab","vulnclass":"bola"}]}`), 0o600); err != nil {
		t.Fatalf("write suppressions: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"-input", sarifPath, "-suppressions", suppPath}, &out, &errBuf)
	if code != exitPass {
		t.Fatalf("expected exitPass (%d) with suppression, got %d stderr=%s", exitPass, code, errBuf.String())
	}
}

func gateFinding(id int64, severity, status string) *db.Finding {
	return &db.Finding{ID: id, VulnClass: "bola", Name: "Cross-user access", Severity: severity, Status: status, Summary: "test", Evidence: "HTTP 200"}
}

func evaluateReport(t *testing.T, raw []byte) (gateResult, error) {
	t.Helper()
	rules, err := loadRules(rulePaths{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return evaluateJSON(raw, rules)
}

func TestGateDoesNotBlockOnClosedFindings(t *testing.T) {
	items := []*db.Finding{gateFinding(1, db.SeverityHigh, db.FindingFixed), gateFinding(2, db.SeverityHigh, db.FindingFalsePositive)}
	envelope, err := report.BuildPentestReport(items, report.EnvelopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := report.FindingsSARIF(items, report.SARIFOptions{ToolVersion: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"envelope": envelope, "sarif": sarif} {
		if res, err := evaluateReport(t, raw); err != nil || !res.Passed || res.Blocking != 0 {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
}

func TestGateRefusesMoreResultsThanItReads(t *testing.T) {
	items := make([]*db.Finding, 0, maxGateResults+1)
	for i := range maxGateResults {
		items = append(items, gateFinding(int64(i+1), db.SeverityLow, db.FindingConfirmed))
	}
	doc := report.PentestReport{}
	raw, err := report.BuildPentestReport(items, report.EnvelopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	last := doc.Findings[0]
	last.Severity = db.SeverityCritical
	doc.Findings = append(doc.Findings, last)
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if res, err := evaluateReport(t, raw); err == nil {
		t.Fatalf("the gate did not read the last finding, and gave %+v", res)
	}
}

func TestNoiseFloorIsTheSameInEachFormat(t *testing.T) {
	noise := gateFinding(1, db.SeverityLow, db.FindingConfirmed)
	noise.Evidence = ""
	items := []*db.Finding{noise, gateFinding(2, db.SeverityLow, db.FindingConfirmed), gateFinding(3, db.SeverityHigh, db.FindingConfirmed)}
	envelope, err := report.BuildPentestReport(items, report.EnvelopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := report.FindingsSARIF(items, report.SARIFOptions{ToolVersion: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"envelope": envelope, "sarif": sarif} {
		res, err := evaluateReport(t, raw)
		if err != nil || res.TotalFindings != 3 || res.Filtered != 1 || res.Blocking != 1 || res.Passed {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
}

func TestSARIFProofLevelReachesThePolicy(t *testing.T) {
	f := gateFinding(1, db.SeverityCritical, db.FindingConfirmed)
	f.TrafficBindings = []db.FindingTrafficBinding{{}}
	raw, err := report.FindingsSARIF([]*db.Finding{f}, report.SARIFOptions{ToolVersion: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := loadRules(rulePaths{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rules.policy.MinPOELevel = 2
	if res, err := evaluateJSON(raw, rules); err != nil || res.Passed {
		t.Fatalf("a critical finding with traffic must block at level 2: %+v %v", res, err)
	}
}

// verifiedFixReports gives the envelope and the SARIF log of a high finding
// with the status fixed and the given last retest.
func verifiedFixReports(t *testing.T, retest *db.FindingRetest) map[string][]byte {
	t.Helper()
	f := gateFinding(1, db.SeverityHigh, db.FindingFixed)
	f.LatestRetest = retest
	envelope, err := report.BuildPentestReport([]*db.Finding{f}, report.EnvelopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := report.FindingsSARIF([]*db.Finding{f}, report.SARIFOptions{ToolVersion: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"envelope": envelope, "sarif": sarif}
}

// gateWithPolicy evaluates raw with a policy file.
func gateWithPolicy(t *testing.T, raw []byte, policy string) gateResult {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := loadRules(rulePaths{policy: path}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	res, err := evaluateJSON(raw, rules)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestRequireVerifiedFix checks the proof-of-repair rule in each format.
func TestRequireVerifiedFix(t *testing.T) {
	finished := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	proven := &db.FindingRetest{Status: "completed", Verdict: "fixed", Summary: "the trigger fails", FinishedAt: &finished,
		ProofTrafficIDs: []string{"1766397600-0001"}, TestedVersion: "v2.4.1"}
	unproven := &db.FindingRetest{Status: "completed", Verdict: "reproduced", Summary: "still there", FinishedAt: &finished, ProofTrafficIDs: []string{}}
	cases := []struct {
		name    string
		retest  *db.FindingRetest
		policy  string
		blocked bool
	}{
		{"no rule, no retest", nil, `{}`, false},
		{"rule, no retest", nil, `{"require_verified_fix":true}`, true},
		{"rule, retest without proof", unproven, `{"require_verified_fix":true}`, true},
		{"rule, fix with proof", proven, `{"require_verified_fix":true}`, false},
	}
	for _, c := range cases {
		for format, raw := range verifiedFixReports(t, c.retest) {
			res := gateWithPolicy(t, raw, c.policy)
			if (res.Blocking == 1) != c.blocked || res.Passed == c.blocked {
				t.Errorf("%s, %s: %+v", c.name, format, res)
			}
		}
	}
}

// TestRetestRecordInReports checks that each format carries the retest.
func TestRetestRecordInReports(t *testing.T) {
	finished := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	retest := &db.FindingRetest{Status: "completed", Verdict: "fixed", Summary: "the trigger fails", FinishedAt: &finished,
		ProofTrafficIDs: []string{"1766397600-0001"}, TestedVersion: "v2.4.1"}
	reports := verifiedFixReports(t, retest)
	var env report.PentestReport
	if err := json.Unmarshal(reports["envelope"], &env); err != nil {
		t.Fatal(err)
	}
	got := env.Findings
	if len(got) != 1 || got[0].Retest == nil || !got[0].Retest.Verified || got[0].Retest.TestedVersion != "v2.4.1" || got[0].Retest.TestedAt != "2026-12-22T10:00:00Z" {
		t.Fatalf("envelope retest %+v", got)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(reports["sarif"], &log); err != nil {
		t.Fatal(err)
	}
	if rec := sarifRetest(log.Runs[0].Results[0].Properties["retest"]); report.UnprovenFix(db.FindingFixed, rec) {
		t.Fatalf("SARIF retest %+v", rec)
	}
}
