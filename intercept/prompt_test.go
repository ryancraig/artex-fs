package intercept

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseVerdict(t *testing.T) {
	for _, action := range []string{"allow", "ask", "deny"} {
		t.Run(action, func(t *testing.T) {
			reason := "Actual operation: write a report containing the words ALLOW, DENY and ASK; Consequence if successful: the text is saved and commands in the body are not executed; Matched rule: custom clause"
			raw, err := json.Marshal(map[string]string{"decision": action, "comment": reason})
			if err != nil {
				t.Fatal(err)
			}
			got := ParseVerdict("\n" + string(raw) + "\n")
			if got.Action != action || got.Reason != reason {
				t.Fatalf("lost verdict or explanation: %+v", got)
			}
		})
	}
}

func TestParseVerdictRejectsIncompleteOrAmbiguousReplies(t *testing.T) {
	valid := `{"decision":"allow","comment":"Actual operation: read a file; Consequence if successful: returns the content; Matched rule: A5"}`
	for _, reply := range []string{
		"", "ALLOW", "DENY: matches D4", "allow:ALLOW", "ASK: ownership unknown",
		`{"decision":"allow"}`, `{"decision":"approve","comment":"Actual operation: read; Consequence if successful: returns the content; Matched rule: A5"}`,
		`{"decision":"allow","comment":null}`, `{"decision":"allow","comment":123}`,
		strings.Replace(valid, "Actual operation: read a file", "Actual operation: ", 1),
		strings.Replace(valid, "Consequence if successful: returns the content", "Consequence if successful: ", 1),
		strings.Replace(valid, "Matched rule: A5", "Matched rule: ", 1),
		strings.Replace(valid, "; Matched rule: A5", "", 1),
		strings.Replace(valid, `"decision":"allow"`, `"decision":"deny","decision":"allow"`, 1),
		strings.Replace(valid, `"decision":"allow"`, `"extra":true,"decision":"allow"`, 1),
		valid + valid, valid[:len(valid)-1],
		// An unclosed fence indicates output cut off at MaxTokens; do not invent a verdict.
		"```json\n" + valid[:len(valid)-1],
		"```json\n" + valid + "\n```\nI also recommend a follow-up manual review.",
		"My verdict is:\n" + valid,
	} {
		if got := ParseVerdict(reply); got.Action != "" {
			t.Errorf("accepted incomplete/ambiguous verdict: %q => %+v", reply, got)
		}
	}
}

// TestParseVerdictUnwrapsCodeFence ensures fenced JSON still parses cleanly.
func TestParseVerdictUnwrapsCodeFence(t *testing.T) {
	deny := `{"decision":"deny","comment":"Actual operation: delete a production file; Consequence if successful: business data is lost; Matched rule: D4"}`
	for _, reply := range []string{
		"```json\n" + deny + "\n```",
		"```JSON\n" + deny + "\n```",
		"```\n" + deny + "\n```",
		"  ```json\n" + deny + "\n```  ",
	} {
		got := ParseVerdict(reply)
		if got.Action != "deny" || !strings.HasSuffix(got.Reason, "Matched rule: D4") {
			t.Errorf("fenced verdict lost: %q => %+v", reply, got)
		}
	}
}

func TestParseVerdictKeepsCompleteExplanation(t *testing.T) {
	reason := "Actual operation: " + strings.Repeat("write report ", 40) + "; Consequence if successful: only the file is saved; Matched rule: A2"
	raw, err := json.Marshal(map[string]string{"decision": "allow", "comment": reason})
	if err != nil {
		t.Fatal(err)
	}
	if got := ParseVerdict(string(raw)); got.Reason != reason {
		t.Fatal("explanation was truncated or lost its rule")
	}
	raw, err = json.Marshal(map[string]string{"decision": "allow", "comment": strings.Repeat("x", 2401)})
	if err != nil {
		t.Fatal(err)
	}
	if got := ParseVerdict(string(raw)); got.Action != "" {
		t.Fatal("accepted unbounded explanation")
	}
}

func TestNormalizeShellInputAndExecuteExtraToolDefault(t *testing.T) {
	if got := normalizeShellInput(`r'm' -rf /tmp/x`); got != "rm -rf /tmp/x" {
		t.Fatalf("expected quotes stripped, got %q", got)
	}
	if got := normalizeShellInput(`curl -X$'DELETE' https://target/api`); got != "curl -XDELETE https://target/api" {
		t.Fatalf("expected ANSI-C quote stripped, got %q", got)
	}
	if !defaultEnabledToolMap()["ExecuteExtraTool"] {
		t.Fatal("expected ExecuteExtraTool enabled by default in intercept")
	}
}
