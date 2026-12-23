package modelanswer

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type stubModel struct {
	answers []string
	seen    [][]llm.Message
	repairs []bool
	err     error
}

func (m *stubModel) Answer(_ context.Context, messages []llm.Message, repair bool) (string, llm.Usage, error) {
	m.seen = append(m.seen, append([]llm.Message(nil), messages...))
	m.repairs = append(m.repairs, repair)
	usage := llm.Usage{InputTokens: 10, OutputTokens: 1}
	if m.err != nil {
		return "", usage, m.err
	}
	answer := m.answers[min(len(m.seen), len(m.answers))-1]
	return answer, usage, nil
}

type action struct {
	Action string `json:"action"`
}

func ask(t *testing.T, m *stubModel) (action, Usage, error) {
	t.Helper()
	var out action
	usage, err := Ask(t.Context(), m, llm.UserText("question"), "#TaskControlRequest", &out)
	return out, usage, err
}

func TestAskAcceptsTheFirstValidAnswer(t *testing.T) {
	m := &stubModel{answers: []string{"```json\n{\"action\":\"pause\"}\n```"}}
	out, usage, err := ask(t, m)
	if err != nil || out.Action != "pause" || usage.Repairs != 0 || len(m.seen) != 1 {
		t.Fatalf("out=%+v usage=%+v err=%v", out, usage, err)
	}
}

func TestAskGivesTheExactErrorToTheModel(t *testing.T) {
	m := &stubModel{answers: []string{`{"action":"stop"}`, `{"action":"resume"}`}}
	out, usage, err := ask(t, m)
	if err != nil || out.Action != "resume" || usage.Repairs != 1 || usage.InputTokens != 20 {
		t.Fatalf("out=%+v usage=%+v err=%v", out, usage, err)
	}
	second := m.seen[1]
	if len(second) != 3 || second[1].Text() != `{"action":"stop"}` || !strings.Contains(second[2].Text(), "#TaskControlRequest.action") {
		t.Fatalf("messages = %+v", second)
	}
	if m.repairs[0] || !m.repairs[1] {
		t.Fatalf("repair flags = %v", m.repairs)
	}
}

func TestAskStopsAfterTwoRepairs(t *testing.T) {
	m := &stubModel{answers: []string{""}}
	_, usage, err := ask(t, m)
	if !errors.Is(err, ErrInvalid) || len(m.seen) != 1+MaxRepairs || usage.Repairs != MaxRepairs || usage.OutputTokens != 3 {
		t.Fatalf("calls=%d usage=%+v err=%v", len(m.seen), usage, err)
	}
	if got := m.seen[1][1].Text(); got != "(no answer)" {
		t.Fatalf("empty answer went to the model as %q", got)
	}
}

func TestAskDoesNotRepairAFailedCall(t *testing.T) {
	m := &stubModel{err: errors.New("connection refused")}
	_, usage, err := ask(t, m)
	if err == nil || errors.Is(err, ErrInvalid) || len(m.seen) != 1 || usage.InputTokens != 10 {
		t.Fatalf("calls=%d err=%v", len(m.seen), err)
	}
}

func TestParseRefusesAnswersThatAreNotClear(t *testing.T) {
	for _, text := range []string{
		"", "pause", `["pause"]`, `{"action":"pause"} {"action":"pause"}`, `{"action":"pause"`,
		`{"action":"resume","action":"pause"}`, `{"action":"pause","more":1}`, `Answer: {"action":"pause"}`,
	} {
		var out action
		if err := Parse("#TaskControlRequest", text, &out); err == nil {
			t.Errorf("accepted %q as %+v", text, out)
		}
	}
}
