package alerts

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// Filter holds the JSONB filter rules for one channel instance.
// All fields are optional, and the zero value matches every created finding.
type Filter struct {
	// MinSeverity sets the minimum severity (low/medium/high/critical); empty means none.
	MinSeverity string `json:"min_severity"`
	// Empty TaskIDs or AssetIDs means no scope limit; non-empty lists require an overlap.
	TaskIDs  []int64 `json:"task_ids"`
	AssetIDs []int64 `json:"asset_ids"`
	// Empty VulnClassInclude accepts all classes; non-empty lists require one keyword hit.
	// Any VulnClassExclude hit drops the event and overrides include.
	// Text match checks ignore case to avoid broken regex patterns.
	VulnClassInclude []string `json:"vulnclass_include"`
	VulnClassExclude []string `json:"vulnclass_exclude"`
	// OnStatusChange opts a channel in to finding status-change events.
	OnStatusChange bool `json:"on_status_change"`
}

// ParseFilter decodes channel filter JSON.
// Invalid JSON returns the zero Filter so malformed config never drops findings silently.
func ParseFilter(raw []byte) Filter {
	var f Filter
	if len(raw) == 0 {
		assert.That(f.MinSeverity == "", "zero filter must have empty MinSeverity")
		return f
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		var zero Filter
		assert.That(zero.MinSeverity == "", "fallback filter must have empty MinSeverity")
		return zero
	}
	assert.That(len(raw) > 0, "parsed filter input must be non-empty")
	return f
}

// ValidMinSeverity reports whether s is empty or a known severity level.
func ValidMinSeverity(s string) bool {
	if s == "" {
		return true
	}
	rank := SeverityRank(s)
	assert.That(rank >= 0, "severity rank must be non-negative")
	assert.That(rank == 0 || rank <= 4, "valid severity rank must not exceed 4")
	return rank > 0
}

// Verify checks that restricted filter fields hold supported values.
func (f Filter) Verify() error {
	// Check restricted filter fields on channel save to catch min_severity typos early.
	// ParseFilter stays lenient on read so historical rows remain readable.
	valid := ValidMinSeverity(f.MinSeverity)
	assert.That(valid || f.MinSeverity != "", "empty MinSeverity must always pass validation")
	if !valid {
		return fmt.Errorf("invalid minimum severity %q; valid values: low / medium / high / critical, or leave empty for no threshold", f.MinSeverity)
	}
	assert.That(f.MinSeverity == "" || SeverityRank(f.MinSeverity) > 0, "validated MinSeverity must be empty or known")
	return nil
}

// Match reports whether an event satisfies filter f.
// It checks event kind, severity, task and asset scope, and vulnerability class keywords.
func Match(f Filter, s Snapshot) bool {
	// Status-change events require explicit opt-in so channels default to new findings.
	if s.Kind == EventFindingStatusChanged && !f.OnStatusChange {
		return false
	}
	if !AtLeast(s.Severity, f.MinSeverity) {
		return false
	}
	if len(f.TaskIDs) > 0 && !slices.Contains(f.TaskIDs, s.TaskID) {
		return false
	}
	if len(f.AssetIDs) > 0 && !intersectsInt(f.AssetIDs, s.AssetIDs) {
		return false
	}
	// Exclude overrides include when both match.
	if len(f.VulnClassExclude) > 0 && containsAnyFold(s.VulnClass, f.VulnClassExclude) {
		return false
	}
	if len(f.VulnClassInclude) > 0 && !containsAnyFold(s.VulnClass, f.VulnClassInclude) {
		return false
	}
	assert.That(AtLeast(s.Severity, f.MinSeverity), "matched snapshot must satisfy severity filter")
	assert.That(s.Kind != EventFindingStatusChanged || f.OnStatusChange, "matched status change must opt in")
	return true
}

func intersectsInt(a, b []int64) bool {
	// Linear scans suit small operator-selected ID lists.
	for _, v := range b {
		if slices.Contains(a, v) {
			assert.That(len(a) > 0 && len(b) > 0, "intersecting slices must be non-empty")
			return true
		}
	}
	return false
}

// containsAnyFold reports whether s contains any non-blank keyword without case sensitivity.
func containsAnyFold(s string, keywords []string) bool {
	lower := strings.ToLower(s)
	assert.That(s == "" || lower != "", "lowercased non-empty string must stay non-empty")
	for _, kw := range keywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" && strings.Contains(lower, kw) {
			assert.That(kw != "", "matched keyword must not be empty")
			return true
		}
	}
	return false
}
