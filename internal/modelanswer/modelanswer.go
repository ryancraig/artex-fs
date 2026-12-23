// Package modelanswer reads JSON answers from a model and compares them with a
// CUE contract. It gives the exact error to the model, so that the model can
// correct its answer.
package modelanswer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

// MaxRepairs is the largest number of corrections for one answer.
const MaxRepairs = 2

// maxErrorText limits the contract error that goes to the model.
const maxErrorText = 2000

// ErrInvalid shows that the model gave no answer that agrees with the contract.
const ErrInvalid cueschema.SentinelError = "the model gave no valid answer"

// Model gives the text answer to a list of messages. The value of repair is
// true when the model must correct its last answer. An error stops the exchange.
type Model interface {
	Answer(ctx context.Context, messages []llm.Message, repair bool) (string, llm.Usage, error)
}

// Usage is the cost of one exchange with all its corrections.
type Usage struct {
	llm.Usage
	Repairs int
}

// Ask sends a question and stores the answer in out. When the answer does not
// agree with the definition, it asks the model to correct it, MaxRepairs times
// at most.
func Ask(ctx context.Context, model Model, question llm.Message, definition string, out any) (Usage, error) {
	assert.That(ctx != nil && model != nil, "context and model must not be nil")
	assert.That(definition != "" && out != nil, "definition and output must be set")
	var total Usage
	var problem error
	messages := []llm.Message{question}
	for try := 0; try <= MaxRepairs; try++ {
		total.Repairs = try
		text, usage, err := model.Answer(ctx, messages, try > 0)
		total.add(usage)
		if err != nil {
			return total, err
		}
		if problem = Parse(definition, text, out); problem == nil {
			return total, nil
		}
		messages = append(messages, repairMessages(text, problem)...)
	}
	return total, fmt.Errorf("%w: %w", ErrInvalid, problem)
}

func (u *Usage) add(more llm.Usage) {
	assert.That(u != nil, "usage must not be nil")
	u.InputTokens += more.InputTokens
	u.OutputTokens += more.OutputTokens
	u.CacheReadTokens += more.CacheReadTokens
	u.CacheWriteTokens += more.CacheWriteTokens
	assert.That(u.Repairs <= MaxRepairs, "repair count is out of range")
}

// repairMessages gives the incorrect answer and its error. Some providers refuse
// an empty message, so an empty answer gets a short text.
func repairMessages(text string, problem error) []llm.Message {
	assert.That(problem != nil, "a correction must have an error")
	answer := strings.TrimSpace(text)
	if answer == "" {
		answer = "(no answer)"
	}
	detail := problem.Error()
	if len(detail) > maxErrorText {
		detail = strings.ToValidUTF8(detail[:maxErrorText], "")
	}
	out := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(answer)}},
		llm.UserText("Your answer does not agree with the contract: " + detail +
			"\nSend the full corrected JSON object and no other text. Do not change your conclusion only to correct the format."),
	}
	assert.That(len(out) == 2, "a correction must have two messages")
	return out
}

// Parse compares one answer with the definition and stores it in out. The
// answer must be one JSON object, and it can be in one code block. A key that
// occurs two times is an error, because its value is not clear.
func Parse(definition, text string, out any) error {
	assert.That(definition != "", "definition must be set")
	assert.That(out != nil, "output must not be nil")
	raw := []byte(stripCodeFence(text))
	if err := checkObject(raw); err != nil {
		return err
	}
	v, err := cueschema.Shared()
	if err != nil {
		return err
	}
	if err := v.Verify(definition, raw, nil); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode the answer: %w", err)
	}
	return nil
}

func checkObject(raw []byte) error {
	const problem = "the answer must be one JSON object with no other text"
	d := json.NewDecoder(strings.NewReader(string(raw)))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return fmt.Errorf("%s", problem)
	}
	seen := map[string]bool{}
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return fmt.Errorf("%s: %w", problem, err)
		}
		key, ok := tok.(string)
		if !ok || seen[key] {
			return fmt.Errorf("the key %q occurs two times", key)
		}
		seen[key] = true
		var skip json.RawMessage
		if err := d.Decode(&skip); err != nil {
			return fmt.Errorf("%s: %w", problem, err)
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return fmt.Errorf("%s", problem)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("%s", problem)
	}
	assert.That(len(raw) > 1, "a JSON object must have two characters or more")
	return nil
}

// stripCodeFence removes one code block mark from the start and the end.
func stripCodeFence(text string) string {
	t := strings.TrimSpace(text)
	if len(t) <= 6 || !strings.HasPrefix(t, "```") || !strings.HasSuffix(t, "```") {
		assert.That(len(t) <= len(text), "trimmed text cannot grow")
		return t
	}
	t = strings.TrimSpace(t[3 : len(t)-3])
	if !strings.HasPrefix(t, "{") {
		if _, rest, ok := strings.Cut(t, "\n"); ok {
			t = strings.TrimSpace(rest)
		}
	}
	assert.That(len(t) < len(text), "text in a code block must be shorter than the block")
	return t
}
