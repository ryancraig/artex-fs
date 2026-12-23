package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/fingerprint"
	"github.com/infrashift/lantern/internal/httpidentity"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

const (
	// EnvelopeAPIVersion is the canonical Infrashift API version for Lantern reports.
	EnvelopeAPIVersion = "lantern.infrashift.io/v1"
	// EnvelopeKind is the canonical kind for Lantern pentest reports.
	EnvelopeKind = "PentestReport"
)

// PolicyGate mirrors CUE #PolicyGate.
type PolicyGate struct {
	FailOn      []string `json:"fail_on"`
	MinPOELevel int      `json:"min_poe_level"`
	// RequireVerifiedFix makes a fixed or resolved finding count as open,
	// unless its last retest has the verdict fixed with proof traffic.
	RequireVerifiedFix bool `json:"require_verified_fix"`
}

// RetestRecord mirrors CUE #RetestRecord: the last completed retest of a
// finding.
type RetestRecord struct {
	Verdict         string   `json:"verdict"`
	TestedAt        string   `json:"tested_at"`
	TestedVersion   string   `json:"tested_version,omitempty"`
	Summary         string   `json:"summary"`
	ProofTrafficIDs []string `json:"proof_traffic_ids"`
	Verified        bool     `json:"verified"`
}

// NewRetestRecord gives the report record of a retest. It returns nil when the
// retest has no verdict.
func NewRetestRecord(r *db.FindingRetest) *RetestRecord {
	if r == nil || r.Verdict == "" {
		return nil
	}
	rec := &RetestRecord{Verdict: r.Verdict, TestedVersion: strings.TrimSpace(r.TestedVersion),
		Summary: nz(strings.TrimSpace(r.Summary), r.Verdict), ProofTrafficIDs: r.ProofTrafficIDs, Verified: r.Verified()}
	if rec.ProofTrafficIDs == nil {
		rec.ProofTrafficIDs = []string{}
	}
	at := r.CreatedAt
	if r.FinishedAt != nil {
		at = *r.FinishedAt
	}
	rec.TestedAt = normalizeUTC(at).Format(time.RFC3339)
	assert.That(rec.TestedAt != "", "a retest record has a time")
	assert.That(!rec.Verified || len(rec.ProofTrafficIDs) > 0, "a verified retest has proof traffic")
	return rec
}

// Suppression mirrors CUE #Suppression.
type Suppression struct {
	ID          string `json:"id"`
	Reason      string `json:"reason"`
	Fingerprint string `json:"fingerprint,omitempty"`
	VulnClass   string `json:"vulnclass,omitempty"`
	Title       string `json:"title,omitempty"`
	Expires     string `json:"expires,omitempty"`
}

// Suppressions mirrors CUE #Suppressions.
type Suppressions struct {
	Suppressions []Suppression `json:"suppressions"`
}

// ActorAttribution mirrors CUE #ActorAttribution. With ACP, the Delegator is
// the person who started the task and the Actor is the Agent that acted.
type ActorAttribution struct {
	Delegator string `json:"delegator,omitempty"`
	Actor     string `json:"actor,omitempty"`
}

// EnvelopeFinding mirrors CUE #ReportFinding.
type EnvelopeFinding struct {
	ID           int64                `json:"id"`
	Fingerprint  string               `json:"fingerprint"`
	VulnClass    string               `json:"vulnclass"`
	Name         string               `json:"name"`
	Severity     string               `json:"severity"`
	Status       string               `json:"status"`
	POELevel     int                  `json:"poe_level"`
	Summary      string               `json:"summary"`
	Evidence     string               `json:"evidence,omitempty"`
	TrafficCount int                  `json:"traffic_count"`
	Retest       *RetestRecord        `json:"retest,omitempty"`
	Assets       []string             `json:"assets,omitempty"`
	Location     fingerprint.Location `json:"location,omitzero"`
}

// SuppressedEnvelopeFinding mirrors CUE #SuppressedFinding.
type SuppressedEnvelopeFinding struct {
	Rule    string          `json:"rule"`
	Reason  string          `json:"reason"`
	Finding EnvelopeFinding `json:"finding"`
}

// GateSummary records the policy gate result in a PentestReport.
type GateSummary struct {
	Passed             bool     `json:"passed"`
	BlockingCount      int      `json:"blocking_count"`
	FailOn             []string `json:"fail_on"`
	MinPOELevel        int      `json:"min_poe_level"`
	RequireVerifiedFix bool     `json:"require_verified_fix,omitempty"`
}

// HTTPIdentity mirrors CUE #HTTPIdentity. UserAgent is empty in browser-pool mode.
type HTTPIdentity struct {
	Mode      string `json:"mode"`
	UserAgent string `json:"user_agent,omitempty"`
}

// CurrentHTTPIdentity returns the identity that outbound requests use now.
func CurrentHTTPIdentity() *HTTPIdentity {
	id := &HTTPIdentity{Mode: httpidentity.Mode()}
	assert.That(id.Mode != "", "HTTP identity mode must not be empty")
	if id.Mode != httpidentity.ModeBrowserPool {
		id.UserAgent = httpidentity.UserAgent()
	}
	return id
}

// PentestReport mirrors CUE #PentestReport.
type PentestReport struct {
	APIVersion   string                      `json:"apiVersion"`
	Kind         string                      `json:"kind"`
	TaskID       string                      `json:"task_id"`
	Name         string                      `json:"name,omitempty"`
	Goal         string                      `json:"goal"`
	Status       string                      `json:"status"`
	GeneratedAt  string                      `json:"generated_at"`
	Attribution  *ActorAttribution           `json:"attribution,omitempty"`
	HTTPIdentity *HTTPIdentity               `json:"http_identity,omitempty"`
	Findings     []EnvelopeFinding           `json:"findings"`
	Suppressed   []SuppressedEnvelopeFinding `json:"suppressed,omitempty"`
	Filtered     []EnvelopeFinding           `json:"filtered,omitempty"`
	Gate         GateSummary                 `json:"gate"`
}

// EnvelopeOptions configures how BuildPentestReport builds a PentestReport.
type EnvelopeOptions struct {
	TaskID       string
	TaskName     string
	Goal         string
	TaskStatus   string
	GeneratedAt  time.Time
	Attribution  *ActorAttribution
	HTTPIdentity *HTTPIdentity
	Policy       *PolicyGate
	Suppressions *Suppressions
	NoiseFloor   *NoiseFloor // nil selects the default rules of the contract
}

// ParsePolicyGate validates raw JSON against CUE #PolicyGate and applies schema defaults.
func ParsePolicyGate(raw []byte) (*PolicyGate, error) {
	if strings.TrimSpace(string(raw)) == "" {
		raw = []byte("{}")
	}
	v, err := cueschema.Shared()
	if err != nil {
		return nil, err
	}
	var p PolicyGate
	if err := v.Verify("#PolicyGate", raw, &p); err != nil {
		return nil, err
	}
	if p.FailOn == nil {
		p.FailOn = []string{}
	}
	assert.That(p.FailOn != nil, "policy gate fail_on must be non-nil")
	assert.That(p.MinPOELevel >= 0, "policy gate min_poe_level must be non-negative")
	return &p, nil
}

// ParseSuppressions validates raw JSON against CUE #Suppressions.
func ParseSuppressions(raw []byte) (*Suppressions, error) {
	if strings.TrimSpace(string(raw)) == "" {
		return &Suppressions{}, nil
	}
	v, err := cueschema.Shared()
	if err != nil {
		return nil, err
	}
	assert.That(v != nil, "CUE schema validator must not be nil")
	var s Suppressions
	if err := v.Verify("#Suppressions", raw, &s); err != nil {
		return nil, err
	}
	out := &s
	return out, nil
}

// Match returns the first active suppression rule that matches the finding at now.
func (s *Suppressions) Match(fp, vulnClass, title string, now time.Time) (Suppression, bool) {
	if s == nil {
		return Suppression{}, false
	}
	today := now.UTC().Format("2006-01-02")
	assert.That(len(today) == 10, "formatted UTC date must be YYYY-MM-DD")
	for i := 0; i < len(s.Suppressions); i++ {
		r := s.Suppressions[i]
		if r.Expires != "" && today > r.Expires {
			continue
		}
		if r.Fingerprint != "" && !strings.EqualFold(r.Fingerprint, fp) {
			continue
		}
		if r.VulnClass != "" && !strings.EqualFold(r.VulnClass, vulnClass) {
			continue
		}
		if r.Title != "" && !strings.Contains(strings.ToLower(title), strings.ToLower(r.Title)) {
			continue
		}
		assert.That(i >= 0 && i < len(s.Suppressions), "matched suppression index must be in range")
		return r, true
	}
	return Suppression{}, false
}

// Blocks reports whether a finding with sev and poeLevel blocks the policy gate.
func (p *PolicyGate) Blocks(sev string, poeLevel int) bool {
	if p == nil {
		return false
	}
	if poeLevel < p.MinPOELevel {
		return false
	}
	assert.That(poeLevel >= p.MinPOELevel, "severity check runs only when PoE meets threshold")
	normalized := strings.ToLower(strings.TrimSpace(sev))
	assert.That(normalized == strings.ToLower(normalized), "normalized severity must be lowercase")
	return slices.Contains(p.FailOn, normalized)
}

// BuildPentestReport constructs and validates an lantern.infrashift.io/v1 PentestReport.
func BuildPentestReport(fs []*db.Finding, opts EnvelopeOptions) ([]byte, error) {
	items := append([]*db.Finding(nil), fs...)
	sortFindingsForExport(items)

	now := normalizeUTC(opts.GeneratedAt)
	policy, err := resolvePolicyGate(opts.Policy)
	if err != nil {
		return nil, err
	}
	assert.That(policy != nil, "resolved policy gate must not be nil")

	if opts.NoiseFloor == nil {
		if opts.NoiseFloor, err = ParseNoiseFloor(nil); err != nil {
			return nil, err
		}
	}
	parts := partitionEnvelopeFindings(items, opts, policy, now)
	doc := assemblePentestReport(opts, policy, now, parts)

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal PentestReport: %w", err)
	}
	v, verr := cueschema.Shared()
	if verr != nil {
		return nil, fmt.Errorf("init report schema validator: %w", verr)
	}
	if err := v.Verify("#PentestReport", raw, nil); err != nil {
		return nil, fmt.Errorf("PentestReport schema check failed: %w", err)
	}
	assert.That(len(raw) > 0, "marshaled PentestReport must not be empty")
	return raw, nil
}

func normalizeUTC(t time.Time) time.Time {
	out := t.UTC()
	if t.IsZero() {
		out = time.Now().UTC()
	}
	assert.That(!out.IsZero(), "normalized timestamp must not be zero")
	assert.That(out.Location() == time.UTC, "normalized timestamp must be in UTC")
	return out
}

func resolvePolicyGate(policy *PolicyGate) (*PolicyGate, error) {
	if policy != nil {
		assert.That(policy != nil, "explicit policy gate must not be nil")
		return policy, nil
	}
	parsed, err := ParsePolicyGate(nil)
	if err != nil {
		return nil, err
	}
	assert.That(parsed != nil, "default policy gate must not be nil")
	return parsed, nil
}

func buildEnvelopeFinding(f *db.Finding, index int) EnvelopeFinding {
	assert.That(f != nil, "finding must not be nil")
	assert.That(index >= 0, "finding index must be non-negative")
	sev := strings.ToLower(strings.TrimSpace(f.Severity))
	if !db.ValidSeverity(sev) {
		sev = db.SeverityLow
	}
	ef := EnvelopeFinding{
		ID:           f.ID,
		Fingerprint:  findingFingerprint(f),
		VulnClass:    nz(f.VulnClass, "uncategorized"),
		Name:         findingTitle(f),
		Severity:     sev,
		Status:       nz(f.Status, db.FindingPending),
		POELevel:     computePOELevel(f),
		Summary:      nz(strings.TrimSpace(f.Summary), findingTitle(f)),
		Evidence:     strings.TrimSpace(f.Evidence),
		TrafficCount: len(f.TrafficBindings),
		Retest:       NewRetestRecord(f.LatestRetest),
		Location:     f.Location,
	}
	if ef.ID <= 0 {
		ef.ID = int64(index + 1)
	}
	assert.That(ef.Retest == nil || ef.Retest.ProofTrafficIDs != nil, "the contract needs a proof list, not null")
	assert.That(ef.ID > 0, "envelope finding ID must be positive")
	return ef
}

// envelopeParts holds each finding of a report in one group.
type envelopeParts struct {
	active     []EnvelopeFinding
	suppressed []SuppressedEnvelopeFinding
	filtered   []EnvelopeFinding
	blocking   int
}

func partitionEnvelopeFindings(items []*db.Finding, opts EnvelopeOptions, policy *PolicyGate, now time.Time) envelopeParts {
	assert.That(policy != nil && opts.NoiseFloor != nil, "policy gate and noise floor must not be nil")
	out := envelopeParts{active: make([]EnvelopeFinding, 0, len(items))}
	for i := 0; i < len(items); i++ {
		ef := buildEnvelopeFinding(items[i], i)
		if rule, matched := opts.Suppressions.Match(ef.Fingerprint, ef.VulnClass, ef.Name, now); matched {
			out.suppressed = append(out.suppressed, SuppressedEnvelopeFinding{Rule: rule.ID, Reason: rule.Reason, Finding: ef})
			continue
		}
		if opts.NoiseFloor.Matches(ef.Severity, ef.POELevel, ef.Location.Weakness) {
			out.filtered = append(out.filtered, ef)
			continue
		}
		out.active = append(out.active, ef)
		if policy.BlocksFinding(ef) {
			out.blocking++
		}
	}
	assert.That(len(out.active)+len(out.suppressed)+len(out.filtered) == len(items), "partitioned findings must account for all items")
	assert.That(out.blocking >= 0 && out.blocking <= len(out.active), "blocking count must stay within active findings")
	return out
}

// BlocksFinding reports whether a finding of a report fails the gate. A closed
// finding does not fail it. With RequireVerifiedFix, a fixed or resolved
// finding stays open until a retest proves the fix with recorded traffic.
func (p *PolicyGate) BlocksFinding(f EnvelopeFinding) bool {
	assert.That(p != nil, "policy gate must not be nil")
	assert.That(f.POELevel >= 0, "proof level must not be negative")
	open := isOpenFindingStatus(f.Status) || (p.RequireVerifiedFix && UnprovenFix(f.Status, f.Retest))
	return open && p.Blocks(f.Severity, f.POELevel)
}

// UnprovenFix reports whether a status says that the issue is gone, but the
// last retest does not prove the fix with recorded traffic.
func UnprovenFix(status string, r *RetestRecord) bool {
	assert.That(r == nil || r.Verdict != "", "a retest record has a verdict")
	norm := strings.ToLower(strings.TrimSpace(status))
	if norm != db.FindingFixed && norm != db.FindingResolved {
		return false
	}
	return r == nil || r.Verdict != db.FindingFixed || !r.Verified || len(r.ProofTrafficIDs) == 0
}

func assemblePentestReport(opts EnvelopeOptions, policy *PolicyGate, now time.Time, parts envelopeParts) PentestReport {
	assert.That(policy != nil, "policy gate must not be nil")
	assert.That(parts.blocking >= 0, "blocking count must be non-negative")
	doc := PentestReport{
		APIVersion:   EnvelopeAPIVersion,
		Kind:         EnvelopeKind,
		TaskID:       nz(strings.TrimSpace(opts.TaskID), "export"),
		Name:         strings.TrimSpace(opts.TaskName),
		Goal:         nz(strings.TrimSpace(opts.Goal), "Security posture verification"),
		Status:       nz(strings.TrimSpace(opts.TaskStatus), "done"),
		GeneratedAt:  now.Format(time.RFC3339),
		HTTPIdentity: opts.HTTPIdentity,
		Findings:     parts.active,
		Suppressed:   parts.suppressed,
		Filtered:     parts.filtered,
		Gate: GateSummary{
			Passed:             parts.blocking == 0,
			BlockingCount:      parts.blocking,
			FailOn:             policy.FailOn,
			MinPOELevel:        policy.MinPOELevel,
			RequireVerifiedFix: policy.RequireVerifiedFix,
		},
	}
	if opts.Attribution != nil && (opts.Attribution.Delegator != "" || opts.Attribution.Actor != "") {
		doc.Attribution = opts.Attribution
	}
	assert.That(doc.APIVersion == EnvelopeAPIVersion, "report API version must match constant")
	return doc
}

func isOpenFindingStatus(status string) bool {
	norm := strings.ToLower(strings.TrimSpace(status))
	assert.That(norm == strings.ToLower(norm), "normalized status must be lowercase")
	assert.That(!strings.HasPrefix(norm, " ") && !strings.HasSuffix(norm, " "), "normalized status must be trimmed")
	switch norm {
	case db.FindingFalsePositive, db.FindingIgnored, db.FindingRiskAccepted, db.FindingDuplicate, db.FindingFixed, db.FindingResolved:
		return false
	default:
		return true
	}
}
