package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const reviewTextLimit = 4000
const maxReviewScriptBytes = 1 << 20

// BackgroundUserMessage identifies background text bound from a user message.
const BackgroundUserMessage = "user_message"

// ReviewBackground carries the current user message as read-only review context.
type ReviewBackground struct {
	Source    string `json:"source"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ReviewScript holds a bounded snapshot of a script that a tool call names.
type ReviewScript struct {
	Path      string `json:"path"`
	Source    string `json:"source,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	Content   string `json:"content,omitempty"`
	Complete  bool   `json:"complete"`
	Truncated bool   `json:"truncated,omitempty"`
	ReadError string `json:"read_error,omitempty"`
}

// ReviewInput holds the current tool call and its explicit review context.
type ReviewInput struct {
	Version             int               `json:"version"`
	WorkingDir          string            `json:"working_directory,omitempty"`
	Background          *ReviewBackground `json:"background,omitempty"`
	ScriptCaptureStatus string            `json:"script_capture_status,omitempty"`
	Scripts             []ReviewScript    `json:"script_files,omitempty"`
	Tool                string            `json:"tool_name"`
	Arguments           json.RawMessage   `json:"arguments"`
	EvidenceTruncated   bool              `json:"evidence_truncated,omitempty"`
}

type reviewContextKey struct{}
type reviewEnvironment struct {
	workingDir string
	background ReviewBackground
}

// WithReviewContext binds workingDir and explicit user background to ctx.
func WithReviewContext(ctx context.Context, workingDir string, background ReviewBackground) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	out := context.WithValue(ctx, reviewContextKey{}, reviewEnvironment{workingDir, background})
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// WithReviewWorkingDirectory updates workingDir on ctx and keeps any explicit background.
func WithReviewWorkingDirectory(ctx context.Context, workingDir string) context.Context {
	assert.That(ctx != nil, "context must not be nil")
	env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	if !ok {
		env = reviewEnvironment{}
	}
	env.workingDir = workingDir
	out := context.WithValue(ctx, reviewContextKey{}, env)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// BuildReviewInput assembles a ReviewInput from ctx, tool name, and raw JSON arguments.
func BuildReviewInput(ctx context.Context, tool string, arguments json.RawMessage) (ReviewInput, error) {
	assert.That(ctx != nil, "context must not be nil")
	if !json.Valid(arguments) {
		return ReviewInput{}, fmt.Errorf("tool arguments are not valid JSON")
	}
	in := ReviewInput{Version: 5, Tool: tool, Arguments: append(json.RawMessage(nil), arguments...)}
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		in.WorkingDir = env.workingDir
		background := env.background
		if background.Source == BackgroundUserMessage && strings.TrimSpace(background.Text) != "" {
			var cut bool
			background.Text, cut = bounded(background.Text, reviewTextLimit)
			background.Truncated = background.Truncated || cut
			in.Background = &background
		}
	}
	in.Scripts, in.ScriptCaptureStatus = captureScripts(in.WorkingDir, tool, arguments)
	assert.That(in.Version == 5 && in.Tool == tool, "review input version and tool must match")
	return in, nil
}
