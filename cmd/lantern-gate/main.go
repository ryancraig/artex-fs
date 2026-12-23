// Command lantern-gate checks exported SARIF 2.1.0 or PentestReport JSON against
// a CUE policy gate, suppression rules and a noise floor.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
	"github.com/infrashift/lantern/report"
)

const (
	maxGateInputBytes = 16 << 20
	maxGateResults    = 10000
	exitPass          = 0
	exitError         = 1
	exitBlocked       = 2
)

type gateResult struct {
	Passed        bool     `json:"passed"`
	Format        string   `json:"format"`
	TotalFindings int      `json:"total_findings"`
	Suppressed    int      `json:"suppressed"`
	Filtered      int      `json:"filtered"`
	Blocking      int      `json:"blocking"`
	FailOn        []string `json:"fail_on"`
	MinPOELevel   int      `json:"min_poe_level"`
	// RequireVerifiedFix echoes the policy rule for proof of repair.
	RequireVerifiedFix bool `json:"require_verified_fix,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	assert.That(stdout != nil && stderr != nil, "output streams must not be nil")
	fs := flag.NewFlagSet("lantern-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "", "path to SARIF 2.1.0 or PentestReport JSON file")
	policyPath := fs.String("policy", "", "optional path to PolicyGate JSON file")
	suppressionsPath := fs.String("suppressions", "", "optional path to Suppressions JSON file")
	noisePath := fs.String("noise-floor", "", "optional path to NoiseFloor JSON file")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	assert.That(inputPath != nil && policyPath != nil && suppressionsPath != nil && noisePath != nil, "flag pointers must not be nil")
	res, err := evaluateFiles(*inputPath, rulePaths{policy: *policyPath, suppressions: *suppressionsPath, noise: *noisePath}, time.Now().UTC())
	if err != nil {
		writeErrLine(stderr, "lantern-gate: "+err.Error())
		return exitError
	}
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		writeErrLine(stderr, "lantern-gate: encode output: "+err.Error())
		return exitError
	}
	assert.That(len(raw) > 0, "encoded gate output must not be empty")
	if _, werr := stdout.Write(append(raw, '\n')); werr != nil {
		return exitError
	}
	if !res.Passed {
		return exitBlocked
	}
	return exitPass
}

func writeErrLine(w io.Writer, msg string) {
	assert.That(w != nil, "stderr writer must not be nil")
	assert.That(msg != "", "error message must not be empty")
	if _, err := io.WriteString(w, msg+"\n"); err != nil {
		return
	}
}

// rulePaths holds the optional rule files. An empty path selects the default.
type rulePaths struct{ policy, suppressions, noise string }

func evaluateFiles(inputPath string, paths rulePaths, now time.Time) (gateResult, error) {
	assert.That(!now.IsZero(), "evaluation timestamp must not be zero")
	if strings.TrimSpace(inputPath) == "" {
		return gateResult{}, fmt.Errorf("-input is required")
	}
	rawInput, err := readBoundedFile(inputPath)
	if err != nil {
		return gateResult{}, err
	}
	assert.That(len(rawInput) <= maxGateInputBytes, "input file size must stay within cap")
	rules, err := loadRules(paths, now)
	if err != nil {
		return gateResult{}, err
	}
	return evaluateJSON(rawInput, rules)
}

// gateRules holds all rules of one run of the gate.
type gateRules struct {
	policy *report.PolicyGate
	supps  *report.Suppressions
	noise  *report.NoiseFloor
	now    time.Time
}

func loadRules(paths rulePaths, now time.Time) (gateRules, error) {
	out := gateRules{now: now}
	raw, err := readRuleFile(paths.policy)
	if err != nil {
		return out, err
	}
	if out.policy, err = report.ParsePolicyGate(raw); err != nil {
		return out, err
	}
	if raw, err = readRuleFile(paths.suppressions); err != nil {
		return out, err
	}
	if out.supps, err = report.ParseSuppressions(raw); err != nil {
		return out, err
	}
	if raw, err = readRuleFile(paths.noise); err != nil {
		return out, err
	}
	if out.noise, err = report.ParseNoiseFloor(raw); err != nil {
		return out, err
	}
	assert.That(out.policy != nil && out.supps != nil, "policy and suppressions must not be nil")
	assert.That(out.noise != nil, "noise floor must not be nil")
	return out, nil
}

func readRuleFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := readBoundedFile(path)
	assert.That(len(raw) <= maxGateInputBytes, "rule file size exceeds cap")
	assert.That(err == nil || raw == nil, "a failed read must not give data")
	return raw, err
}

// count puts one finding in its group. The order is the same as in a report.
func (r gateRules) count(res *gateResult, f report.EnvelopeFinding) {
	assert.That(res != nil && r.policy != nil, "result and policy must not be nil")
	assert.That(!r.now.IsZero(), "evaluation timestamp must not be zero")
	res.TotalFindings++
	if _, ok := r.supps.Match(f.Fingerprint, f.VulnClass, f.Name, r.now); ok {
		res.Suppressed++
		return
	}
	if r.noise.Matches(f.Severity, f.POELevel, f.Location.Weakness) {
		res.Filtered++
		return
	}
	if r.policy.BlocksFinding(f) {
		res.Blocking++
	}
}

func (r gateRules) result(format string) *gateResult {
	assert.That(r.policy != nil, "policy must not be nil")
	assert.That(format != "", "result format must be set")
	return &gateResult{Format: format, FailOn: r.policy.FailOn, MinPOELevel: r.policy.MinPOELevel, RequireVerifiedFix: r.policy.RequireVerifiedFix}
}

func readBoundedFile(path string) ([]byte, error) {
	assert.That(strings.TrimSpace(path) != "", "file path must not be empty")
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("open dir %s: %w", clean, err)
	}
	defer func() {
		if cerr := root.Close(); cerr != nil {
			_ = cerr
		}
	}()
	base := filepath.Base(clean)
	info, err := root.Stat(base)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", clean, err)
	}
	if info.Size() > maxGateInputBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", clean, maxGateInputBytes)
	}
	data, err := root.ReadFile(base)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", clean, err)
	}
	assert.That(len(data) <= maxGateInputBytes, "read file size exceeds cap")
	return data, nil
}

func evaluateJSON(raw []byte, rules gateRules) (gateResult, error) {
	assert.That(rules.policy != nil && rules.supps != nil, "policy and suppressions must not be nil")
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return gateResult{}, fmt.Errorf("decode input JSON: %w", err)
	}
	v, err := cueschema.Shared()
	if err != nil {
		return gateResult{}, err
	}
	assert.That(v != nil, "schema validator must not be nil")
	if probe["runs"] != nil {
		return evaluateSARIF(v, raw, rules)
	}
	if probe["apiVersion"] != nil {
		return evaluateEnvelope(v, raw, rules)
	}
	return gateResult{}, fmt.Errorf("input is neither SARIF 2.1.0 nor PentestReport JSON")
}

func evaluateEnvelope(v *cueschema.Validator, raw []byte, rules gateRules) (gateResult, error) {
	assert.That(v != nil, "validator must not be nil")
	var doc report.PentestReport
	if err := v.Verify("#PentestReport", raw, &doc); err != nil {
		return gateResult{}, err
	}
	if n := len(doc.Findings); n > maxGateResults {
		return gateResult{}, tooManyResults(n)
	}
	res := rules.result("envelope")
	for _, f := range doc.Findings {
		rules.count(res, f)
	}
	assert.That(res.Blocking <= len(doc.Findings), "blocking count must not exceed findings")
	res.TotalFindings += len(doc.Suppressed) + len(doc.Filtered)
	res.Suppressed += len(doc.Suppressed)
	res.Filtered += len(doc.Filtered)
	res.Passed = res.Blocking == 0
	return *res, nil
}

// tooManyResults gives an error to stop the gate. A gate that reads only a part of its
// input could accept a report with a critical finding.
func tooManyResults(n int) error {
	assert.That(n > maxGateResults, "the number of results must be too large")
	err := fmt.Errorf("the input has %d results, but the limit is %d: export fewer findings", n, maxGateResults)
	assert.That(err != nil, "an error must have a value")
	return err
}

type sarifGateDoc struct {
	Runs []struct {
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			PartialFingerprints map[string]string      `json:"partialFingerprints"`
			Suppressions        []sarifGateSuppression `json:"suppressions"`
			Properties          map[string]any         `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func evaluateSARIF(v *cueschema.Validator, raw []byte, rules gateRules) (gateResult, error) {
	assert.That(v != nil, "validator must not be nil")
	var doc sarifGateDoc
	if err := v.Verify("#SARIFLog", raw, &doc); err != nil {
		return gateResult{}, err
	}
	total := 0
	for _, run := range doc.Runs {
		total += len(run.Results)
	}
	if total > maxGateResults {
		return gateResult{}, tooManyResults(total)
	}
	res := rules.result("sarif")
	for _, run := range doc.Runs {
		for _, item := range run.Results {
			f := sarifResultMeta(item.Level, item.RuleID, item.Properties)
			f.Fingerprint = item.PartialFingerprints["lantern/findingFingerprint/v1"]
			f.Name = item.Message.Text
			if sarifResultSuppressed(item.Suppressions, rules.unprovenFix(f)) {
				res.TotalFindings++
				res.Suppressed++
				continue
			}
			rules.count(res, f)
		}
	}
	assert.That(res.TotalFindings == total, "the gate must count each result")
	res.Passed = res.Blocking == 0
	return *res, nil
}

// sarifGateSuppression is one suppression of a SARIF result.
type sarifGateSuppression struct {
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

// sarifResultSuppressed reports whether the result has a suppression with the
// status accepted. With skipTriage, a suppression that comes from the triage status
// does not count, so that an unproven fix reaches the policy.
func sarifResultSuppressed(list []sarifGateSuppression, skipTriage bool) bool {
	assert.That(len(list) <= maxGateResults, "suppression list exceeds cap")
	for i := 0; i < len(list) && i < 64; i++ {
		if skipTriage && strings.HasPrefix(list[i].Justification, report.TriageJustification) {
			continue
		}
		if list[i].Status == "" || list[i].Status == "accepted" {
			return true
		}
	}
	return false
}

// unprovenFix reports whether the policy needs proof of repair and the finding
// says fixed or resolved without it.
func (r gateRules) unprovenFix(f report.EnvelopeFinding) bool {
	assert.That(r.policy != nil, "policy must not be nil")
	return r.policy.RequireVerifiedFix && report.UnprovenFix(f.Status, f.Retest)
}

func sarifResultMeta(level, ruleID string, props map[string]any) report.EnvelopeFinding {
	assert.That(level != "", "SARIF result level must not be empty")
	out := report.EnvelopeFinding{Severity: mapLevelToSeverity(level), POELevel: 1, VulnClass: ruleID}
	if s, ok := props["severity"].(string); ok && slices.Contains([]string{"critical", "high", "medium", "low"}, strings.ToLower(s)) {
		out.Severity = strings.ToLower(s)
	}
	if p, ok := wholeNumber(props["poe_level"]); ok && p >= 0 && p <= 3 {
		out.POELevel = p
	}
	if vc, ok := props["vulnclass"].(string); ok && strings.TrimSpace(vc) != "" {
		out.VulnClass = vc
	}
	if w, ok := props["weakness"].(string); ok {
		out.Location.Weakness = w
	}
	if st, ok := props["status"].(string); ok {
		out.Status = strings.ToLower(strings.TrimSpace(st))
	}
	out.Retest = sarifRetest(props["retest"])
	assert.That(out.Retest == nil || out.Retest.Verdict != "", "a read retest record has a verdict")
	assert.That(out.POELevel >= 0 && out.POELevel <= 3, "POE level must stay in 0..3")
	return out
}

// sarifRetest reads the retest record of a SARIF result. A record that does
// not decode is absent, so it cannot prove a fix.
func sarifRetest(value any) *report.RetestRecord {
	if value == nil {
		return nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var rec report.RetestRecord
	if err := json.Unmarshal(raw, &rec); err != nil || !slices.Contains([]string{"reproduced", "fixed", "inconclusive"}, rec.Verdict) {
		return nil
	}
	assert.That(rec.Verdict != "", "a decoded retest record has a verdict")
	assert.That(len(raw) <= maxGateInputBytes, "a retest record comes from a bounded input")
	return &rec
}

// wholeNumber reads a number from decoded JSON. The CUE decoder gives an int for
// a whole number, but encoding/json gives a float64.
func wholeNumber(value any) (int, bool) {
	switch n := value.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		assert.That(!math.IsNaN(n), "JSON cannot have a NaN value")
		return int(n), n == math.Trunc(n)
	default:
		assert.That(value == nil || n != nil, "an unknown type must keep its value")
		return 0, false
	}
}

func mapLevelToSeverity(level string) string {
	assert.That(level != "", "SARIF level must not be empty")
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return "high"
	case "warning":
		return "medium"
	default:
		assert.That(level != "error", "default branch must not handle error")
		return "low"
	}
}
