package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
)

func TestFindingsSARIFValidatesAndRedactsSecrets(t *testing.T) {
	taskID := int64(42)
	findings := []*db.Finding{
		{
			ID:        101,
			TaskID:    &taskID,
			VulnClass: "BOLA",
			Name:      "Cross-principal query access",
			Severity:  db.SeverityHigh,
			Status:    db.FindingConfirmed,
			Summary:   "Identity B read Identity A PR metadata at https://sfd-gateway:8443/v1/prs/7",
			Evidence:  "diff_identity returned candidate_bola",
			CreatedAt: time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC),
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:   9,
					Role: "proof",
					Snapshot: db.TrafficEvidenceSnapshot{
						Method:   "GET",
						URL:      "https://sfd-gateway:8443/v1/prs/7",
						Status:   200,
						ReqHead:  "GET /v1/prs/7 HTTP/1.1\r\nHost: sfd-gateway:8443\r\nAuthorization: Bearer super-secret-jwt\r\nCookie: sid=topsecret\r\nX-Trace: ok\r\n",
						RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: session=leak\r\n",
					},
				},
			},
		},
		{
			ID:        102,
			TaskID:    &taskID,
			VulnClass: "SSH Banner",
			Name:      "SSH version disclosed",
			Severity:  db.SeverityLow,
			Status:    db.FindingFalsePositive,
			Summary:   "ssh://sfd-gitd:2222 disclosed banner",
			CreatedAt: time.Date(2026, 12, 19, 1, 5, 0, 0, time.UTC),
		},
	}

	raw, err := FindingsSARIF(findings, SARIFOptions{
		HTTPIdentity: CurrentHTTPIdentity(),
		ToolVersion:  "v0.1.0",
		TaskID:       "42",
		GeneratedAt:  time.Date(2026, 12, 19, 2, 0, 0, 0, time.UTC),
		Delegator:    "alice",
		Actor:        "posture-bot",
		SessionID:    "acp-sess-1",
	})
	if err != nil {
		t.Fatalf("FindingsSARIF failed: %v", err)
	}
	text := string(raw)
	for _, secret := range []string{"super-secret-jwt", "topsecret", "session=leak"} {
		if strings.Contains(text, secret) {
			t.Fatalf("SARIF output leaked secret %q", secret)
		}
	}
	if !strings.Contains(text, `"Authorization": "[REDACTED]"`) {
		t.Fatalf("expected redacted Authorization header in SARIF webRequest")
	}

	var parsed sarifLog
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF structure: %+v", parsed)
	}
	if len(parsed.Runs[0].Results[1].Suppressions) == 0 {
		t.Fatalf("expected false_positive finding to emit SARIF suppression")
	}
}

func TestFindingsSARIFEmptyListStillValid(t *testing.T) {
	raw, err := FindingsSARIF(nil, SARIFOptions{ToolVersion: "dev"})
	if err != nil {
		t.Fatalf("empty FindingsSARIF failed: %v", err)
	}
	if !strings.Contains(string(raw), `"results": []`) {
		t.Fatalf("expected empty results array: %s", raw)
	}
}

func TestBuildPentestReportPolicyGateAndSuppressions(t *testing.T) {
	f := &db.Finding{
		ID:        5,
		VulnClass: "mtls_missing",
		Name:      "Metrics door missing mTLS",
		Severity:  db.SeverityCritical,
		Status:    db.FindingConfirmed,
		Summary:   "sfd-gateway:9464 accepted TLS without client cert",
		Evidence:  "openssl s_client connected with HTTP 200",
	}
	now := time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)

	rawFail, err := BuildPentestReport([]*db.Finding{f}, EnvelopeOptions{
		HTTPIdentity: CurrentHTTPIdentity(),
		TaskID:       "7",
		Goal:         "Verify SSHadowForge mTLS",
		GeneratedAt:  now,
		Attribution:  &ActorAttribution{Delegator: "alice", Actor: "posture-bot"},
	})
	if err != nil {
		t.Fatalf("BuildPentestReport failed: %v", err)
	}
	var failDoc PentestReport
	if err = json.Unmarshal(rawFail, &failDoc); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if failDoc.Gate.Passed || failDoc.Gate.BlockingCount != 1 {
		t.Fatalf("expected blocking gate failure, got %+v", failDoc.Gate)
	}

	supps, err := ParseSuppressions([]byte(`{"suppressions":[{"id":"mtls-lab-1","reason":"temporary lab exception","vulnclass":"mtls_missing","expires":"2027-01-01"}]}`))
	if err != nil {
		t.Fatalf("ParseSuppressions failed: %v", err)
	}
	rawPass, err := BuildPentestReport([]*db.Finding{f}, EnvelopeOptions{
		HTTPIdentity: CurrentHTTPIdentity(),
		TaskID:       "7",
		Goal:         "Verify SSHadowForge mTLS",
		GeneratedAt:  now,
		Suppressions: supps,
	})
	if err != nil {
		t.Fatalf("BuildPentestReport suppressed failed: %v", err)
	}
	var passDoc PentestReport
	if err := json.Unmarshal(rawPass, &passDoc); err != nil {
		t.Fatalf("unmarshal suppressed report: %v", err)
	}
	if !passDoc.Gate.Passed || len(passDoc.Suppressed) != 1 || len(passDoc.Findings) != 0 {
		t.Fatalf("expected suppressed pass, got gate=%+v suppressed=%d active=%d", passDoc.Gate, len(passDoc.Suppressed), len(passDoc.Findings))
	}
}
