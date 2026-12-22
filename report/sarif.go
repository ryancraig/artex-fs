package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/fingerprint"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

const (
	sarifSchemaURI  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion    = "2.1.0"
	sarifDriverName = "Lantern"
	sarifInfoURI    = "https://github.com/infrashift/lantern"
	maxSARIFResults = 10000
	maxSARIFHeaders = 64
)

var (
	sarifRuleSanitizeRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)                               // semscope: allow(NASA-P10-06) compiled regexp constant
	sarifURIExtractRe   = regexp.MustCompile(`(?i)\b(?:https?|ssh|tcp|tls)://[^\s"'<>\]\)]+`)  // semscope: allow(NASA-P10-06) compiled regexp constant
	sarifHostPortRe     = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9._-]{1,120}:\d{1,5})\b`) // semscope: allow(NASA-P10-06) compiled regexp constant
)

// SARIFOptions configures how FindingsSARIF builds an OASIS SARIF 2.1.0 report.
type SARIFOptions struct {
	ToolVersion  string
	TaskID       string
	GeneratedAt  time.Time
	Delegator    string
	Actor        string
	HTTPIdentity *HTTPIdentity
	Suppressions *Suppressions
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool              sarifTool               `json:"tool"`
	AutomationDetails *sarifAutomationDetails `json:"automationDetails,omitempty"`
	Invocations       []sarifInvocation       `json:"invocations,omitempty"`
	Results           []sarifResult           `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string                     `json:"name"`
	SemanticVersion string                     `json:"semanticVersion,omitempty"`
	InformationURI  string                     `json:"informationUri,omitempty"`
	Rules           []sarifReportingDescriptor `json:"rules"`
}

type sarifReportingDescriptor struct {
	ID                   string                  `json:"id"`
	Name                 string                  `json:"name,omitempty"`
	ShortDescription     *sarifMultiformatText   `json:"shortDescription,omitempty"`
	DefaultConfiguration *sarifRuleConfiguration `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any          `json:"properties,omitempty"`
}

type sarifMultiformatText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRuleConfiguration struct {
	Level string `json:"level,omitempty"`
}

type sarifAutomationDetails struct {
	ID string `json:"id,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool           `json:"executionSuccessful"`
	EndTimeUTC          string         `json:"endTimeUtc,omitempty"`
	Properties          map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID              string               `json:"ruleId"`
	RuleIndex           int                  `json:"ruleIndex"`
	Kind                string               `json:"kind,omitempty"`
	Level               string               `json:"level"`
	Rank                float64              `json:"rank,omitempty"`
	Message             sarifMultiformatText `json:"message"`
	Locations           []sarifLocation      `json:"locations,omitempty"`
	PartialFingerprints map[string]string    `json:"partialFingerprints,omitempty"`
	WebRequest          *sarifWebRequest     `json:"webRequest,omitempty"`
	WebResponse         *sarifWebResponse    `json:"webResponse,omitempty"`
	Suppressions        []sarifSuppression   `json:"suppressions,omitempty"`
	Properties          map[string]any       `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

type sarifSuppression struct {
	Kind          string         `json:"kind"`
	Status        string         `json:"status,omitempty"`
	Justification string         `json:"justification,omitempty"`
	Properties    map[string]any `json:"properties,omitempty"`
}

type sarifWebRequest struct {
	Protocol string            `json:"protocol,omitempty"`
	Version  string            `json:"version,omitempty"`
	Target   string            `json:"target,omitempty"`
	Method   string            `json:"method,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
}

type sarifWebResponse struct {
	Protocol     string            `json:"protocol,omitempty"`
	Version      string            `json:"version,omitempty"`
	StatusCode   int               `json:"statusCode,omitempty"`
	ReasonPhrase string            `json:"reasonPhrase,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

// FindingsSARIF renders findings into a validated OASIS SARIF 2.1.0 JSON document.
func FindingsSARIF(fs []*db.Finding, opts SARIFOptions) ([]byte, error) {
	items := append([]*db.Finding(nil), fs...)
	sortFindingsForExport(items)
	if len(items) > maxSARIFResults {
		items = items[:maxSARIFResults]
	}
	assert.That(len(items) <= maxSARIFResults, "SARIF findings count must stay within limit")
	now := normalizeUTC(opts.GeneratedAt)
	rules, results := collectSARIFEntries(items, now, opts.Suppressions)

	run := sarifRun{
		Tool: sarifTool{
			Driver: sarifDriver{
				Name:            sarifDriverName,
				SemanticVersion: strings.TrimSpace(opts.ToolVersion),
				InformationURI:  sarifInfoURI,
				Rules:           rules,
			},
		},
		Invocations: []sarifInvocation{buildSARIFInvocation(opts, now)},
		Results:     results,
	}
	if strings.TrimSpace(opts.TaskID) != "" {
		run.AutomationDetails = &sarifAutomationDetails{ID: "lantern/task/" + strings.TrimSpace(opts.TaskID)}
	}
	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs:    []sarifRun{run},
	}
	assert.That(len(doc.Runs) == 1, "SARIF log must contain exactly one run")
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal SARIF 2.1.0: %w", err)
	}
	v, verr := cueschema.Shared()
	if verr != nil {
		return nil, fmt.Errorf("init SARIF schema validator: %w", verr)
	}
	if err := v.Verify("#SARIFLog", raw, nil); err != nil {
		return nil, fmt.Errorf("SARIF 2.1.0 schema check failed: %w", err)
	}
	assert.That(len(raw) > 0, "marshaled SARIF document must not be empty")
	return raw, nil
}

func collectSARIFEntries(items []*db.Finding, now time.Time, supps *Suppressions) ([]sarifReportingDescriptor, []sarifResult) {
	assert.That(len(items) <= maxSARIFResults, "SARIF items must respect upper bound")
	rules := make([]sarifReportingDescriptor, 0)
	ruleIndex := make(map[string]int)
	results := make([]sarifResult, 0, len(items))

	for i := 0; i < len(items); i++ {
		f := items[i]
		ruleID := sarifRuleID(f.VulnClass)
		idx, exists := ruleIndex[ruleID]
		if !exists {
			idx = len(rules)
			ruleIndex[ruleID] = idx
			rules = append(rules, buildSARIFRule(ruleID, f))
		}
		results = append(results, buildSARIFResult(f, ruleID, idx, now, supps))
	}
	assert.That(len(results) == len(items), "SARIF result count must match input items")
	assert.That(len(rules) <= len(items), "SARIF rule count must not exceed input items")
	return rules, results
}

func buildSARIFInvocation(opts SARIFOptions, now time.Time) sarifInvocation {
	inv := sarifInvocation{
		ExecutionSuccessful: true,
		EndTimeUTC:          now.Format(time.RFC3339),
	}
	props := map[string]any{}
	if d := strings.TrimSpace(opts.Delegator); d != "" {
		props["delegator"] = d
	}
	if a := strings.TrimSpace(opts.Actor); a != "" {
		props["actor"] = a
	}
	if opts.HTTPIdentity != nil {
		props["http_identity"] = opts.HTTPIdentity
	}
	if len(props) > 0 {
		inv.Properties = props
	}
	assert.That(inv.ExecutionSuccessful, "SARIF invocation must record execution success")
	assert.That(inv.EndTimeUTC != "", "SARIF invocation end time must not be empty")
	return inv
}

func sarifRuleID(vulnClass string) string {
	cleaned := strings.Trim(sarifRuleSanitizeRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(vulnClass)), "-"), ".-")
	out := "lantern/" + cleaned
	if cleaned == "" {
		out = "lantern/uncategorized"
	}
	assert.That(strings.HasPrefix(out, "lantern/"), "SARIF rule ID must start with lantern/")
	assert.That(len(out) > len("lantern/"), "SARIF rule ID must include suffix")
	return out
}

func sarifSeverityMeta(sev string) (level string, rank float64, secSeverity string) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case db.SeverityCritical:
		level, rank, secSeverity = "error", 95.0, "9.5"
	case db.SeverityHigh:
		level, rank, secSeverity = "error", 80.0, "8.0"
	case db.SeverityMedium:
		level, rank, secSeverity = "warning", 55.0, "5.5"
	case db.SeverityLow:
		level, rank, secSeverity = "note", 25.0, "3.0"
	default:
		level, rank, secSeverity = "note", 10.0, "1.0"
	}
	assert.That(level != "" && secSeverity != "", "SARIF severity metadata strings must not be empty")
	assert.That(rank > 0 && rank <= 100, "SARIF severity rank must stay in (0,100]")
	return level, rank, secSeverity
}

func buildSARIFRule(ruleID string, f *db.Finding) sarifReportingDescriptor {
	assert.That(ruleID != "", "SARIF rule ID must not be empty")
	assert.That(f != nil, "finding must not be nil")
	level, rank, secSev := sarifSeverityMeta(f.Severity)
	assert.That(rank > 0, "SARIF rule severity rank must be positive")
	label := nz(f.VulnClass, "Uncategorized")
	return sarifReportingDescriptor{
		ID:               ruleID,
		Name:             label,
		ShortDescription: &sarifMultiformatText{Text: label},
		DefaultConfiguration: &sarifRuleConfiguration{
			Level: level,
		},
		Properties: map[string]any{
			"tags":              []string{"security", "posture", "lantern"},
			"security-severity": secSev,
		},
	}
}

func buildSARIFResult(f *db.Finding, ruleID string, ruleIdx int, now time.Time, supps *Suppressions) sarifResult {
	assert.That(f != nil, "finding must not be nil")
	assert.That(ruleIdx >= 0, "SARIF rule index must be non-negative")
	level, rank, secSev := sarifSeverityMeta(f.Severity)
	assert.That(secSev != "", "SARIF security severity must not be empty")
	fp := findingFingerprint(f)
	title := findingTitle(f)
	text := title
	if s := strings.TrimSpace(f.Summary); s != "" && s != title {
		text = title + ": " + s
	}
	md := buildSARIFMarkdown(f, title)
	poe := computePOELevel(f)

	res := sarifResult{
		RuleID:    ruleID,
		RuleIndex: ruleIdx,
		Kind:      "fail",
		Level:     level,
		Rank:      rank,
		Message:   sarifMultiformatText{Text: text, Markdown: md},
		Locations: buildSARIFLocations(f),
		PartialFingerprints: map[string]string{
			"lantern/findingFingerprint/v1": fp,
		},
		Properties: map[string]any{
			"finding_id":    f.ID,
			"severity":      nz(strings.ToLower(f.Severity), "low"),
			"vulnclass":     nz(f.VulnClass, "uncategorized"),
			"status":        nz(f.Status, db.FindingPending),
			"poe_level":     poe,
			"traffic_count": len(f.TrafficBindings),
		},
	}
	if f.Location.Weakness != "" {
		res.Properties["weakness"] = f.Location.Weakness
	}
	if rec := NewRetestRecord(f.LatestRetest); rec != nil {
		assert.That(rec.ProofTrafficIDs != nil, "the gate needs a proof list, not null")
		res.Properties["retest"] = rec
	}
	if f.ExportCaseID > 0 {
		res.Properties["case_id"] = f.ExportCaseID
	}
	if f.TaskID != nil && *f.TaskID > 0 {
		res.Properties["task_id"] = *f.TaskID
	}
	if req, resp := buildSARIFWebEvidence(f.TrafficBindings); req != nil || resp != nil {
		res.WebRequest = req
		res.WebResponse = resp
	}
	res.Suppressions = buildSARIFSuppressions(f, fp, now, supps)
	return res
}

func buildSARIFMarkdown(f *db.Finding, title string) string {
	assert.That(f != nil, "finding must not be nil")
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n\n", title)
	if s := strings.TrimSpace(f.Summary); s != "" {
		b.WriteString(s + "\n\n")
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "### Evidence\n\n```\n%s\n```\n", e)
	}
	out := strings.TrimSpace(b.String())
	assert.That(out != "", "SARIF markdown message must not be empty")
	return out
}

func buildSARIFLocations(f *db.Finding) []sarifLocation {
	assert.That(f != nil, "finding must not be nil")
	var targetURI string
	var logicalName string
	if len(f.TrafficBindings) > 0 && strings.TrimSpace(f.TrafficBindings[0].Snapshot.URL) != "" {
		targetURI = strings.TrimSpace(f.TrafficBindings[0].Snapshot.URL)
	}
	if targetURI == "" && f.Location.Target != "" {
		targetURI = "//" + f.Location.Target + f.Location.Path // the scheme is not known
	}
	corpus := strings.Join([]string{f.Name, f.Summary, f.Evidence}, "\n")
	if targetURI == "" {
		if m := sarifURIExtractRe.FindString(corpus); m != "" {
			targetURI = strings.TrimRight(m, ".,;:)")
		} else if m := sarifHostPortRe.FindStringSubmatch(corpus); len(m) == 2 {
			targetURI = "tcp://" + m[1]
		}
	}
	if targetURI != "" {
		if u, err := url.Parse(targetURI); err == nil && u.Host != "" {
			logicalName = u.Host
		}
	}
	if targetURI == "" {
		targetURI = fmt.Sprintf("lantern://finding/%d", f.ID)
	}
	assert.That(targetURI != "", "SARIF location URI must not be empty")
	loc := sarifLocation{
		PhysicalLocation: &sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: targetURI},
		},
	}
	if logicalName != "" {
		loc.LogicalLocations = []sarifLogicalLocation{{
			Name:               logicalName,
			FullyQualifiedName: targetURI,
			Kind:               "endpoint",
		}}
	}
	return []sarifLocation{loc}
}

func buildSARIFWebEvidence(bindings []db.FindingTrafficBinding) (*sarifWebRequest, *sarifWebResponse) {
	if len(bindings) == 0 {
		return nil, nil
	}
	assert.That(len(bindings) > 0, "web evidence bindings must not be empty")
	pick := bindings[0]
	for i := 0; i < len(bindings); i++ {
		if strings.EqualFold(bindings[i].Role, "proof") {
			pick = bindings[i]
			break
		}
	}
	snap := pick.Snapshot
	var req *sarifWebRequest
	if snap.Method != "" || snap.URL != "" || snap.ReqHead != "" {
		proto, ver := parseHTTPProto(snap.ReqHead, true)
		req = &sarifWebRequest{
			Protocol: proto,
			Version:  ver,
			Method:   snap.Method,
			Target:   snap.URL,
			Headers:  parseRedactedHeaders(snap.ReqHead),
		}
	}
	var resp *sarifWebResponse
	if snap.Status >= 100 && snap.Status <= 599 {
		proto, ver := parseHTTPProto(snap.RespHead, false)
		resp = &sarifWebResponse{
			Protocol:   proto,
			Version:    ver,
			StatusCode: snap.Status,
			Headers:    parseRedactedHeaders(snap.RespHead),
		}
	}
	assert.That(resp == nil || (resp.StatusCode >= 100 && resp.StatusCode <= 599), "SARIF response status must be valid HTTP status")
	return req, resp
}

func parseHTTPProto(head string, isRequest bool) (proto, ver string) {
	normalized := strings.ReplaceAll(head, "\r\n", "\n")
	firstLine := normalized
	if idx := strings.IndexByte(normalized, '\n'); idx >= 0 {
		firstLine = normalized[:idx]
	}
	assert.That(!strings.Contains(firstLine, "\n"), "HTTP first line must not contain newline")
	fields := strings.Fields(firstLine)
	token := ""
	if isRequest && len(fields) >= 3 {
		token = fields[2]
	} else if !isRequest && len(fields) >= 1 {
		token = fields[0]
	}
	rawProto, rawVer, ok := strings.Cut(token, "/")
	if !ok {
		return "http", "1.1"
	}
	proto = strings.ToLower(rawProto)
	ver = rawVer
	assert.That(strings.EqualFold(proto, rawProto), "HTTP protocol must match raw token")
	return proto, ver
}

func parseRedactedHeaders(head string) map[string]string {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) <= 1 {
		return nil
	}
	out := make(map[string]string)
	for i := 1; i < len(lines) && len(out) < maxSARIFHeaders; i++ {
		k, v, ok := strings.Cut(lines[i], ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		val := strings.TrimSpace(v)
		if isSensitiveHeader(key) {
			val = "[REDACTED]"
		}
		out[key] = val
	}
	assert.That(len(out) <= maxSARIFHeaders, "redacted headers must respect upper bound")
	if len(out) == 0 {
		return nil
	}
	assert.That(len(out) > 0, "non-nil header map must not be empty")
	return out
}

func isSensitiveHeader(name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	assert.That(norm == strings.ToLower(norm), "header name must be lowercase")
	assert.That(!strings.HasPrefix(norm, " ") && !strings.HasSuffix(norm, " "), "header name must be trimmed")
	switch norm {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-session-token":
		return true
	default:
		return false
	}
}

// TriageJustification starts the text that explains a SARIF suppression that
// comes from the triage status of a finding. lantern-gate reads it.
const TriageJustification = "Lantern triage status: "

func buildSARIFSuppressions(f *db.Finding, fp string, now time.Time, supps *Suppressions) []sarifSuppression {
	assert.That(f != nil, "finding must not be nil")
	var out []sarifSuppression
	switch strings.ToLower(strings.TrimSpace(f.Status)) {
	case db.FindingFalsePositive, db.FindingIgnored, db.FindingRiskAccepted, db.FindingDuplicate, db.FindingFixed, db.FindingResolved:
		out = append(out, sarifSuppression{
			Kind:          "external",
			Status:        "accepted",
			Justification: TriageJustification + f.Status,
		})
	}
	if supps != nil {
		if rule, matched := supps.Match(fp, f.VulnClass, findingTitle(f), now); matched {
			out = append(out, sarifSuppression{
				Kind:          "external",
				Status:        "accepted",
				Justification: rule.Reason,
				Properties:    map[string]any{"rule_id": rule.ID},
			})
		}
	}
	assert.That(len(out) <= 2, "SARIF suppressions per finding must not exceed two")
	return out
}

func findingFingerprint(f *db.Finding) string {
	assert.That(f != nil, "finding must not be nil")
	fp := fingerprint.Fallback(fingerprint.Input{
		VulnClass: f.VulnClass,
		Name:      f.Name,
		Summary:   f.Summary,
		Evidence:  f.Evidence,
		AssetIDs:  f.AssetIDs,
		Location:  f.Location,
	})
	assert.That(fp != "", "finding fingerprint must not be empty")
	return fp
}

func computePOELevel(f *db.Finding) int {
	assert.That(f != nil, "finding must not be nil")
	level := 0
	if len(f.TrafficBindings) > 0 {
		level = 2
	} else if strings.TrimSpace(f.Evidence) != "" {
		level = 1
	}
	assert.That(level >= 0 && level <= 2, "PoE level must stay in [0,2]")
	return level
}
