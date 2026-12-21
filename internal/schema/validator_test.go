package schema

import (
	"errors"
	"sync"
	"testing"
)

func TestValidatorCompilesEmbeddedSchemas(t *testing.T) {
	v, err := New()
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defs := []string{
		"#ReportFindingInput",
		"#AddIntentInput",
		"#RecordFactInput",
		"#JudgeVerdict",
		"#Config",
		"#CreateTaskRequest",
		"#MCPRPCRequest",
		"#Credential",
		"#PentestReport",
		"#PolicyGate",
		"#Suppressions",
		"#ScopePolicy",
		"#RunBudget",
		"#SARIFLog",
	}
	for i := 0; i < len(defs); i++ {
		if !v.HasDefinition(defs[i]) {
			t.Fatalf("missing definition %s", defs[i])
		}
	}
}

func TestValidatorRejectsUnknownFieldAndBadEnum(t *testing.T) {
	v, err := New()
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	badEnum := []byte(`{"vulnclass":"sqli","severity":"urgent","summary":"test"}`)
	if err := v.Verify("#ReportFindingInput", badEnum, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for bad severity, got %v", err)
	}
	unknown := []byte(`{"vulnclass":"sqli","severity":"high","summary":"test","extra":true}`)
	if err := v.Verify("#ReportFindingInput", unknown, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for unknown field, got %v", err)
	}
	valid := []byte(`{"vulnclass":"sqli","severity":"high","summary":"sql injection on /login"}`)
	var out struct {
		VulnClass string `json:"vulnclass"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Force     bool   `json:"force"`
	}
	if err := v.Verify("#ReportFindingInput", valid, &out); err != nil {
		t.Fatalf("expected valid payload to pass, got %v", err)
	}
	if out.Severity != "high" || out.Force {
		t.Fatalf("unexpected decoded output: %+v", out)
	}
}

func TestValidatorJudgeAndPolicyDefaults(t *testing.T) {
	v, err := New()
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	verdict := []byte(`{"decision":"deny","comment":"Actual operation: drop table; Consequence if successful: deletes records; Matched rule: D4"}`)
	if err := v.Verify("#JudgeVerdict", verdict, nil); err != nil {
		t.Fatalf("expected valid judge verdict, got %v", err)
	}
	badVerdict := []byte(`{"decision":"deny","comment":"missing segments"}`)
	if err := v.Verify("#JudgeVerdict", badVerdict, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for malformed comment, got %v", err)
	}
	var gate struct {
		FailOn      []string `json:"fail_on"`
		MinPOELevel int      `json:"min_poe_level"`
	}
	if err := v.Verify("#PolicyGate", []byte(`{}`), &gate); err != nil {
		t.Fatalf("expected PolicyGate defaults, got %v", err)
	}
	if len(gate.FailOn) != 2 || gate.MinPOELevel != 1 {
		t.Fatalf("unexpected PolicyGate defaults: %+v", gate)
	}
}

func TestValidatorConcurrentAccess(t *testing.T) {
	v, err := New()
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	payload := []byte(`{"action":"pause"}`)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if verr := v.Verify("#TaskControlRequest", payload, nil); verr != nil {
				t.Errorf("concurrent verify failed: %v", verr)
			}
		}()
	}
	wg.Wait()
}
