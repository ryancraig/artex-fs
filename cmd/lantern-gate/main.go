// Command lantern-gate checks exported SARIF 2.1.0 or PentestReport JSON against
// a CUE policy gate and suppression rules.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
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
	Blocking      int      `json:"blocking"`
	FailOn        []string `json:"fail_on"`
	MinPOELevel   int      `json:"min_poe_level"`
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
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	assert.That(inputPath != nil && policyPath != nil && suppressionsPath != nil, "flag pointers must not be nil")
	res, err := evaluateFiles(*inputPath, *policyPath, *suppressionsPath, time.Now().UTC())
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

func evaluateFiles(inputPath, policyPath, suppressionsPath string, now time.Time) (gateResult, error) {
	assert.That(!now.IsZero(), "evaluation timestamp must not be zero")
	if strings.TrimSpace(inputPath) == "" {
		return gateResult{}, fmt.Errorf("-input is required")
	}
	rawInput, err := readBoundedFile(inputPath)
	if err != nil {
		return gateResult{}, err
	}
	assert.That(len(rawInput) <= maxGateInputBytes, "input file size must stay within cap")
	policy, err := loadPolicy(policyPath)
	if err != nil {
		return gateResult{}, err
	}
	supps, err := loadSuppressions(suppressionsPath)
	if err != nil {
		return gateResult{}, err
	}
	assert.That(policy != nil && supps != nil, "policy and suppressions must not be nil")
	return evaluateJSON(rawInput, policy, supps, now)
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

func loadPolicy(path string) (*report.PolicyGate, error) {
	if strings.TrimSpace(path) == "" {
		p, err := report.ParsePolicyGate(nil)
		assert.That(err != nil || p != nil, "default policy must not be nil")
		return p, err
	}
	raw, err := readBoundedFile(path)
	if err != nil {
		return nil, err
	}
	assert.That(len(raw) <= maxGateInputBytes, "policy file size exceeds cap")
	p, err := report.ParsePolicyGate(raw)
	assert.That(err != nil || p != nil, "parsed policy must not be nil")
	return p, err
}

func loadSuppressions(path string) (*report.Suppressions, error) {
	if strings.TrimSpace(path) == "" {
		s := &report.Suppressions{}
		assert.That(s != nil, "empty suppressions must not be nil")
		return s, nil
	}
	raw, err := readBoundedFile(path)
	if err != nil {
		return nil, err
	}
	assert.That(len(raw) <= maxGateInputBytes, "suppressions file size exceeds cap")
	s, err := report.ParseSuppressions(raw)
	assert.That(err != nil || s != nil, "parsed suppressions must not be nil")
	return s, err
}

func evaluateJSON(raw []byte, policy *report.PolicyGate, supps *report.Suppressions, now time.Time) (gateResult, error) {
	assert.That(policy != nil && supps != nil, "policy and suppressions must not be nil")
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
		return evaluateSARIF(v, raw, policy, supps, now)
	}
	if probe["apiVersion"] != nil {
		return evaluateEnvelope(v, raw, policy, supps, now)
	}
	return gateResult{}, fmt.Errorf("input is neither SARIF 2.1.0 nor PentestReport JSON")
}

func evaluateEnvelope(v *cueschema.Validator, raw []byte, policy *report.PolicyGate, supps *report.Suppressions, now time.Time) (gateResult, error) {
	assert.That(v != nil && policy != nil, "validator and policy must not be nil")
	var doc report.PentestReport
	if err := v.Verify("#PentestReport", raw, &doc); err != nil {
		return gateResult{}, err
	}
	suppressed := len(doc.Suppressed)
	blocking := 0
	for i := 0; i < len(doc.Findings) && i < maxGateResults; i++ {
		f := doc.Findings[i]
		if _, ok := supps.Match(f.Fingerprint, f.VulnClass, f.Name, now); ok {
			suppressed++
			continue
		}
		if policy.Blocks(f.Severity, f.POELevel) {
			blocking++
		}
	}
	assert.That(blocking >= 0, "blocking count must be non-negative")
	assert.That(blocking <= len(doc.Findings), "blocking count must not exceed findings")
	return gateResult{
		Passed:        blocking == 0,
		Format:        "envelope",
		TotalFindings: len(doc.Findings),
		Suppressed:    suppressed,
		Blocking:      blocking,
		FailOn:        policy.FailOn,
		MinPOELevel:   policy.MinPOELevel,
	}, nil
}

type sarifGateDoc struct {
	Runs []struct {
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Suppressions        []struct {
				Status string `json:"status"`
			} `json:"suppressions"`
			Properties map[string]any `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func evaluateSARIF(v *cueschema.Validator, raw []byte, policy *report.PolicyGate, supps *report.Suppressions, now time.Time) (gateResult, error) {
	assert.That(v != nil && policy != nil, "validator and policy must not be nil")
	var doc sarifGateDoc
	if err := v.Verify("#SARIFLog", raw, &doc); err != nil {
		return gateResult{}, err
	}
	total, suppressed, blocking := 0, 0, 0
	for rIdx := 0; rIdx < len(doc.Runs) && rIdx < 16; rIdx++ {
		results := doc.Runs[rIdx].Results
		for i := 0; i < len(results) && total < maxGateResults; i++ {
			total++
			item := results[i]
			if sarifResultSuppressed(item.Suppressions) {
				suppressed++
				continue
			}
			sev, poe, vc := sarifResultMeta(item.Level, item.RuleID, item.Properties)
			fp := item.PartialFingerprints["lantern/findingFingerprint/v1"]
			if _, ok := supps.Match(fp, vc, item.Message.Text, now); ok {
				suppressed++
				continue
			}
			if policy.Blocks(sev, poe) {
				blocking++
			}
		}
	}
	assert.That(blocking <= total, "blocking count must not exceed total findings")
	assert.That(suppressed <= total, "suppressed count must not exceed total findings")
	return gateResult{
		Passed:        blocking == 0,
		Format:        "sarif",
		TotalFindings: total,
		Suppressed:    suppressed,
		Blocking:      blocking,
		FailOn:        policy.FailOn,
		MinPOELevel:   policy.MinPOELevel,
	}, nil
}

func sarifResultSuppressed(list []struct {
	Status string `json:"status"`
}) bool {
	assert.That(len(list) <= maxGateResults, "suppression list exceeds cap")
	for i := 0; i < len(list) && i < 64; i++ {
		if list[i].Status == "" || list[i].Status == "accepted" {
			return true
		}
	}
	return false
}

func sarifResultMeta(level, ruleID string, props map[string]any) (sev string, poe int, vulnClass string) {
	assert.That(level != "", "SARIF result level must not be empty")
	sev = mapLevelToSeverity(level)
	poe = 1
	vulnClass = ruleID
	if props != nil {
		if s, ok := props["severity"].(string); ok && slices.Contains([]string{"critical", "high", "medium", "low"}, strings.ToLower(s)) {
			sev = strings.ToLower(s)
		}
		if p, ok := props["poe_level"].(float64); ok && p >= 0 && p <= 3 {
			poe = int(p)
		}
		if vc, ok := props["vulnclass"].(string); ok && strings.TrimSpace(vc) != "" {
			vulnClass = vc
		}
	}
	assert.That(poe >= 0 && poe <= 3, "POE level must stay in 0..3")
	return sev, poe, vulnClass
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
