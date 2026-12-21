package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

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
