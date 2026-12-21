package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/sidequestion"
)

type sideAgentProvider struct {
	t     *testing.T
	calls int
	path  string
}

func (p *sideAgentProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) {
		msg, stop, _, err := p.Complete(ctx, req)
		if err != nil {
			y(llm.StreamEvent{}, err)
			return
		}
		for _, b := range msg.Content {
			if b.Type == llm.BlockToolUse {
				if !y(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) {
					return
				}
				if !y(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil) {
					return
				}
			} else if !y(llm.StreamEvent{Type: llm.SETextDelta, Text: b.Text}, nil) {
				return
			}
		}
		if !y(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil) {
			return
		}
		y(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *sideAgentProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.calls == 1 {
		input, err := json.Marshal(map[string]string{"file_path": p.path})
		if err != nil {
			p.t.Errorf("marshal read input: %v", err)
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "fixture-read", Name: "Read", Input: input}}}, "tool_use", llm.Usage{}, nil
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("main finished")}}, "end_turn", llm.Usage{}, nil
}

func runSideChatIsolationMode(t *testing.T, streaming bool) {
	t.Helper()
	dir := t.TempDir()
	sessionDir := filepath.Join(dir, "sessions", "conv-987654")
	if err := os.MkdirAll(sessionDir, 0o750); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(sessionDir, "asset.txt")
	if err := os.WriteFile(file, []byte("controlled-homepage-result"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &sideAgentProvider{t: t, path: file}
	bound := sidequestion.Bind(p, sidequestion.Model{Model: "fixture", Streaming: streaming})
	store := transcript.NewStore(filepath.Join(dir, "transcripts"))
	chat := NewChatAgent(bound, "fixture", dir, store, 100000)
	chat.SetNonStreaming(StaticBool(!streaming))
	var snapshots []sidequestion.Snapshot
	activities := &activityCollector{}
	ctx := sidequestion.WithPublisher(t.Context(), &testSidePublisher{out: &snapshots})
	if _, err := chat.Chat(ctx, "mainagent", "conv-987654", "Read the local fixture", 5, time.Minute, false, activities); err != nil {
		t.Fatal(err)
	}
	if len(snapshots) < 3 {
		t.Fatalf("actual Chat missed capture hooks: %d", len(snapshots))
	}
	last := snapshots[len(snapshots)-1]
	raw := mustMarshalJSON(t, last)
	if last.Parent.ConversationID != 987654 || !strings.Contains(string(raw), "controlled-homepage-result") || !strings.Contains(string(raw), "main finished") {
		t.Fatalf("missing real tool result/final reply: %s", raw)
	}
	verifySideQuestionIsolation(t, dir, store, p, bound, streaming, activities, &snapshots, last)
}

func verifySideQuestionIsolation(
	t *testing.T,
	dir string,
	store *transcript.Store,
	p *sideAgentProvider,
	bound llm.Provider,
	streaming bool,
	activities *activityCollector,
	snapshots *[]sidequestion.Snapshot,
	last sidequestion.Snapshot,
) {
	t.Helper()
	before, err := os.ReadFile(store.MainPath("conv-987654"))
	if err != nil {
		t.Fatal(err)
	}
	count := len(activities.items)
	tools := 0
	for _, a := range activities.items {
		if a.Kind == "tool_use" {
			tools++
		}
	}
	if tools != 1 {
		t.Fatalf("main fixture tool executions: %d", tools)
	}
	req, err := sidequestion.BuildRequest(last, nil, "side-only-question")
	if err != nil {
		t.Fatal(err)
	}
	p.calls = 0
	p.path = filepath.Join(dir, "nonexistent")
	answer, err := (sidequestion.Service{Provider: bound}).Answer(t.Context(), req, streaming, nil)
	if err != nil || !answer.ToolUse || p.calls != 1 || !strings.Contains(answer.Text, "cannot execute tool") {
		t.Fatalf("tool denial %+v %v", answer, err)
	}
	after, err := os.ReadFile(store.MainPath("conv-987654"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || len(activities.items) != count {
		t.Fatal("side question modified main transcript/activity")
	}
	if len(*snapshots) == 0 || (*snapshots)[len(*snapshots)-1].Version != last.Version {
		t.Fatal("side request replaced main checkpoint")
	}
}

func TestSideActualChatCheckpointToolResultAndTranscriptIsolation(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		mode := "atomic"
		if streaming {
			mode = "stream"
		}
		t.Run(mode, func(t *testing.T) {
			runSideChatIsolationMode(t, streaming)
		})
	}
}

type testSidePublisher struct {
	out *[]sidequestion.Snapshot
}

func (p *testSidePublisher) Publish(s sidequestion.Snapshot) {
	*p.out = append(*p.out, s)
}
