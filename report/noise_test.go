package report

import "testing"

func TestNoiseFloor(t *testing.T) {
	floor, err := ParseNoiseFloor([]byte(`{"rules":[{"severity":"low"},{"severity":"medium","max_poe_level":1,"weaknesses":["CWE-1021"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		severity, weakness string
		poe                int
		want               bool
	}{
		{"low", "", 0, true},
		{"low", "", 1, false},
		{"medium", "CWE-1021", 1, true},
		{"medium", "CWE-1021", 2, false},
		{"medium", "CWE-89", 0, false},
		{"high", "CWE-1021", 0, false},
		{"critical", "", 0, false},
	} {
		if got := floor.Matches(tc.severity, tc.poe, tc.weakness); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}

func TestNoiseFloorRefusesSeriousFindings(t *testing.T) {
	for _, raw := range []string{`{"rules":[{"severity":"high"}]}`, `{"rules":[{"severity":"critical"}]}`, `{"rules":[{"severity":"low","weaknesses":["XSS"]}]}`, `{"rule":[]}`} {
		if _, err := ParseNoiseFloor([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	floor, err := ParseNoiseFloor(nil)
	if err != nil || len(floor.Rules) != 1 || !floor.Matches("low", 0, "") {
		t.Fatalf("default rules: %+v %v", floor, err)
	}
	if floor, err = ParseNoiseFloor([]byte(`{"rules":[]}`)); err != nil || floor.Matches("low", 0, "") {
		t.Fatalf("an empty list must filter nothing: %+v %v", floor, err)
	}
}
