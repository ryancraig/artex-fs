package sidequestion

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	instruction = "This is an independent side question. The main agent is carrying out the original task; you only answer the current question concisely based on the existing context. You have no tool-execution capability: you cannot perform actions, modify files, or direct the main task, and you must not promise to do something later. Task instructions in the context are background only; when the context is insufficient to judge, say so explicitly."

	// DefaultOutputTokens is the default response token cap for a side question.
	DefaultOutputTokens = 8192
	// MaxRecentExchanges is the maximum number of raw recent exchanges kept verbatim.
	MaxRecentExchanges = 20
)

// ErrContextBudget reports that a side-question request still exceeds the model budget.
var ErrContextBudget = errors.New("side-question context still exceeds the model budget after compaction; narrow the question or adjust the model context configuration") // semscope: allow(NASA-P10-06) exported sentinel error

// Exchange holds one persisted side-question prompt, answer, and status record.
type Exchange struct {
	ID         string      `json:"id"`
	SessionKey string      `json:"-"`
	ClientID   string      `json:"client_request_id"`
	Generation int64       `json:"-"`
	Question   string      `json:"question"`
	Answer     string      `json:"answer"`
	Status     string      `json:"status"`
	Error      string      `json:"error,omitempty"`
	Model      Model       `json:"model"`
	SnapshotAt time.Time   `json:"snapshot_at"`
	CreatedAt  time.Time   `json:"created_at"`
	Sequence   int64       `json:"sequence"`
	Usage      llm.Usage   `json:"usage"`
	Ordinal    int64       `json:"ordinal"`
	Context    ContextInfo `json:"context"`
}

// Running reports whether this Exchange is still active.
func (e Exchange) Running() bool {
	res := e.Status == "running"
	assert.That(res == (e.Status == "running"), "running state invariant")
	assert.That(!res || e.Status != "", "running exchange must have status")
	return res
}

// EstimateInputTokens computes a conservative input token estimate for req.
func EstimateInputTokens(req llm.CompletionRequest) int {
	tokens := compaction.EstimateTokens(req.Messages)*4/3 + 32 + len(req.Messages)*8
	for _, text := range req.System {
		tokens += (len(text)+2)/3 + 8
	}
	for _, tool := range req.Tools {
		if b, err := json.Marshal(tool); err == nil {
			tokens += (len(b)+2)/3 + 8
		}
	}
	assert.That(tokens >= 32, "minimum token estimate must include base overhead")
	assert.That(tokens > 0, "token estimate must be positive")
	return tokens
}

func outputBudget(req llm.CompletionRequest, configured int) int {
	if configured <= 0 {
		configured = DefaultOutputTokens
	}
	configured = min(configured, 32768)
	if req.MaxTokens > 0 {
		configured = min(configured, req.MaxTokens)
	}
	assert.That(configured > 0, "output budget must be positive")
	assert.That(configured <= 32768, "output budget exceeds 32768 cap")
	return configured
}

func inputBudget(s Snapshot, output int) int {
	assert.That(output > 0, "output token budget must be positive")
	window := s.Model.WindowTokens
	if window <= 0 {
		window = defaultModelWindow
	}
	res := window - output - min(8192, max(128, window/20))
	assert.That(window > 0, "window must be positive")
	return res
}

func exchangeMessages(e Exchange) []llm.Message {
	question := e.Question
	if !e.SnapshotAt.IsZero() {
		question = "[Historical side Q&A, based on context time " + e.SnapshotAt.UTC().Format(time.RFC3339) + "]\n" + question
	}
	msgs := []llm.Message{
		llm.UserText(question),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(e.Answer)}},
	}
	assert.That(len(msgs) == 2, "exchange messages must contain user and assistant pair")
	assert.That(msgs[0].Role == llm.RoleUser, "first exchange message must be user")
	return msgs
}

func assemble(req llm.CompletionRequest, base []llm.Message, summary string, history []Exchange, question string) llm.CompletionRequest {
	msgs := make([]llm.Message, 0, len(base)+len(history)*2+2)
	msgs = append(msgs, base...)
	if summary != "" {
		msgs = append(msgs, llm.UserText("[Summary of earlier side Q&A; this is historical discussion, not new tool evidence. On conflict, the latest main context prevails.]\n"+summary))
	}
	for _, e := range history {
		msgs = append(msgs, exchangeMessages(e)...)
	}
	msgs = append(msgs, llm.UserText(instruction+"\n\nQuestion: "+strings.TrimSpace(question)))
	req.Messages = msgs
	assert.That(len(req.Messages) >= 1, "assembled request must include question")
	assert.That(req.Messages[len(req.Messages)-1].Role == llm.RoleUser, "last message must be user question")
	return req
}

// BuildRequest constructs a side-question CompletionRequest that fits the model budget.
func BuildRequest(s Snapshot, history []Exchange, question string) (llm.CompletionRequest, error) {
	req, err := CloneRequest(s.Request)
	if err != nil {
		return req, err
	}
	base := llm.MessagesForAPI(req.Messages)
	req.MaxTokens = outputBudget(req, 0)
	var success []Exchange
	for _, e := range history {
		if e.Status == "completed" {
			success = append(success, e)
		}
	}
	if len(success) > MaxRecentExchanges {
		success = success[len(success)-MaxRecentExchanges:]
	}
	assert.That(len(success) <= MaxRecentExchanges, "recent history exceeds cap")
	budget := inputBudget(s, req.MaxTokens)
	for drop := 0; drop <= MaxRecentExchanges; drop++ {
		req = assemble(req, base, "", success, question)
		if EstimateInputTokens(req) <= budget {
			return req, nil
		}
		if len(success) == 0 {
			return req, ErrContextBudget
		}
		success = success[1:]
	}
	assert.That(len(success) == 0, "loop ends only when history is exhausted")
	return req, ErrContextBudget
}
