package agent

import (
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/fingerprint"
)

// FindingFingerprint computes a SHA-256 fingerprint for a finding from its
// location, or from its text when it has no location.
func FindingFingerprint(in db.RecordFindingInput) string {
	fp := fingerprint.Compute(fingerprint.Input{
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Summary:   in.Summary,
		Evidence:  in.Evidence,
		AssetIDs:  in.AssetIDs,
		Location:  in.Location,
	})
	assert.That(fp == "" || len(fp) == 32, "finding fingerprint must be empty or 32 hex chars")
	return fp
}
