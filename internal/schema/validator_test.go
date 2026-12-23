package schema

import (
	"errors"
	"strings"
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
		"#AssetItem",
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
	valid := []byte(`{"vulnclass":"sqli","severity":"high","summary":"sql injection on /login","evidence":"response","location":{"weakness":"CWE-89","target":"example.com"}}`)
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

func TestValidatorAcceptsSingleOrBatchInput(t *testing.T) {
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ def, single, batch, missing string }{
		{"#AddIntentInput", `{"summary":"probe"}`, `{"intents":[{"summary":"probe"}]}`, "summary"},
		{"#RecordFactInput", `{"summary":"open port"}`, `{"facts":[{"summary":"open port"}]}`, "summary"},
		{"#SetGoalsInput", `{"text":"find issues"}`, `{"goals":[{"text":"find issues"}]}`, "text"},
		{"#SetConstraintsInput", `{"type":"allow","text":"no changes"}`, `{"constraints":[{"type":"allow","text":"no changes"}]}`, "text"},
	} {
		for _, payload := range []string{tc.single, tc.batch} {
			if err := v.Verify(tc.def, []byte(payload), nil); err != nil {
				t.Errorf("%s refused %s: %v", tc.def, payload, err)
			}
		}
		if err := v.Verify(tc.def, []byte(`{}`), nil); err == nil || !strings.Contains(err.Error(), tc.missing) {
			t.Errorf("%s empty input error = %v, want the name of the missing field %q", tc.def, err, tc.missing)
		}
		if err := v.Verify(tc.def, []byte(`{"unknown":1,`+tc.single[1:]), nil); err == nil {
			t.Errorf("%s accepted an unknown field", tc.def)
		}
	}
}

func TestReportFindingNeedsProofAndLocation(t *testing.T) {
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	const place = `"location":{"weakness":"CWE-89","target":"example.com:8443","method":"GET","path":"/orders/7","parameter":"id"}`
	for _, tc := range []struct{ fields, problem string }{
		{`"severity":"low",` + place, ""},
		{`"severity":"high","evidence":"response",` + place, ""},
		{`"severity":"critical","traffic_refs":[{"traffic_id":"t1"}],` + place, ""},
		{`"severity":"high","evidence_hint_id":4,` + place, ""},
		{`"severity":"high",` + place, "must have evidence or traffic_refs"},
		{`"severity":"critical","evidence":"  ","traffic_refs":[],` + place, "must have evidence or traffic_refs"},
		{`"severity":"low"`, "location"},
		{`"severity":"low","location":{"weakness":"SQLi","target":"example.com"}`, "weakness"},
		{`"severity":"low","location":{"weakness":"CWE-89","target":"https://example.com/a"}`, "target"},
		{`"severity":"low","location":{"weakness":"CWE-89","target":"example.com","path":"/a"}`, "method"},
		{`"severity":"low","location":{"weakness":"CWE-89","target":"example.com","method":"GET","path":"/a?id=1"}`, "path"},
	} {
		err := v.Verify("#ReportFindingInput", []byte(`{"vulnclass":"sqli","summary":"test",`+tc.fields+`}`), nil)
		if tc.problem == "" && err != nil {
			t.Errorf("%s: %v", tc.fields, err)
		}
		if tc.problem != "" && (err == nil || !strings.Contains(err.Error(), tc.problem)) {
			t.Errorf("%s: want an error about %q, got %v", tc.fields, tc.problem, err)
		}
	}
}
