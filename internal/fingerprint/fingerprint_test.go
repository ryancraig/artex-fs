package fingerprint

import "testing"

func TestComputeDeterministicHTTPAndSSH(t *testing.T) {
	a := Compute(Input{
		VulnClass: "SQL Injection",
		Name:      "Login SQLi",
		Summary:   "SQLi on https://api.example.com/v1/login?user=a&pass=b",
		AssetIDs:  []int64{9, 3, 9},
	})
	b := Compute(Input{
		VulnClass: "sql-injection",
		Name:      "Different wording",
		Summary:   "Issue on https://api.example.com/v1/login?pass=x&user=y",
		AssetIDs:  []int64{3, 9},
	})
	if a == "" || a != b {
		t.Fatalf("expected identical fingerprints, got a=%q b=%q", a, b)
	}

	sshFP := Compute(Input{
		VulnClass: "ssh_cert_bypass",
		Summary:   "Expired ACP agent certificate accepted on ssh://sfd-gitd:2222",
	})
	if len(sshFP) != 32 {
		t.Fatalf("expected 32-char SSH fingerprint, got %q", sshFP)
	}

	mtlsFP := Compute(Input{
		VulnClass: "mtls_missing",
		Summary:   "Metrics door sfd-gateway:9464 accepted request without client cert",
	})
	if len(mtlsFP) != 32 || mtlsFP == sshFP {
		t.Fatalf("expected distinct 32-char mTLS fingerprint, got %q", mtlsFP)
	}
}

func TestFallbackAlwaysReturnsHex(t *testing.T) {
	fp := Fallback(Input{VulnClass: "info_leak", Name: "Verbose banner"})
	if len(fp) != 32 {
		t.Fatalf("expected 32-char fallback fingerprint, got %q", fp)
	}
}
