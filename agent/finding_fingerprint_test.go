package agent

import (
	"testing"

	"github.com/infrashift/lantern/db"
)

func TestFindingFingerprintDeterministicAndCollisionSafe(t *testing.T) {
	t.Parallel()

	a := db.RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "SQLi on /api/v1/orders",
		Summary:   "Time-based SQLi in GET /api/v1/orders?id=1",
		AssetIDs:  []int64{42, 7},
	}
	b := db.RecordFindingInput{
		VulnClass: "sql-injection",
		Name:      "Different wording for same SQLi",
		Summary:   "Confirmed via https://shop.example.com/api/v1/orders/?id=999",
		AssetIDs:  []int64{7, 42, 7},
	}
	fpA := FindingFingerprint(a)
	fpB := FindingFingerprint(b)
	if fpA == "" || fpA != fpB {
		t.Fatalf("expected identical non-empty fingerprints, got %q vs %q", fpA, fpB)
	}

	// Different parameter must produce a different fingerprint.
	diffParam := a
	diffParam.Summary = "Time-based SQLi in GET /api/v1/orders?sort=asc"
	if fpDiff := FindingFingerprint(diffParam); fpDiff == "" || fpDiff == fpA {
		t.Fatalf("expected distinct fingerprint for different param, got %q vs %q", fpDiff, fpA)
	}

	// Different vulnerability class on the same endpoint must produce a different fingerprint.
	diffClass := a
	diffClass.VulnClass = "IDOR"
	if fpClass := FindingFingerprint(diffClass); fpClass == "" || fpClass == fpA {
		t.Fatalf("expected distinct fingerprint for different class, got %q vs %q", fpClass, fpA)
	}

	// An empty location axis must return an empty string.
	ambiguous := db.RecordFindingInput{
		VulnClass: "Weak Password Policy",
		Name:      "Weak password accepted",
		Summary:   "User registration allows 4-char passwords",
		AssetIDs:  []int64{42},
	}
	if fp := FindingFingerprint(ambiguous); fp != "" {
		t.Fatalf("expected empty fingerprint when endpoint/param is absent, got %q", fp)
	}
}
