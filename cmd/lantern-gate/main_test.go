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
