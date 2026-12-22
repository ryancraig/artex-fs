package db

import "testing"

func TestTerminalStopReason(t *testing.T) {
	cases := []struct{ status, reason, want string }{
		{"timeout", StopReasonNoResult, StopReasonNoResult},
		{"timeout", "", ""},
		{"done", StopReasonNoNewFindings, StopReasonNoNewFindings},
		{"done", StopReasonNoResult, ""},
		{"failed", StopReasonNoNewFindings, ""},
	}
	for _, c := range cases {
		if got := TerminalStopReason(c.status, c.reason); got != c.want {
			t.Errorf("%s/%s: %q, want %q", c.status, c.reason, got, c.want)
		}
	}
}
