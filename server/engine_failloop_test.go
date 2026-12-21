package server

import (
	"context"
	"strings"
	"testing"

	"github.com/infrashift/lantern/agent"
)

func TestSteerHooksBlocksRepeatedFailingToolCall(t *testing.T) {
	t.Parallel()
	h := steerHooks{
		failLoop: agent.NewFailLoopGuard(3),
		label:    "worker-1 · #9",
	}
	in := []byte(`{"command":"nmap -p 80 198.51.100.1"}`)
	errOut := []byte("Host seems down.\n[exit code 1]")

	for i := 0; i < 3; i++ {
		if blocked, _, _ := h.PreToolUse(context.Background(), "Bash", in); blocked {
			t.Fatalf("call %d should not be blocked", i+1)
		}
		h.PostToolUse(context.Background(), "Bash", in, errOut, true)
	}

	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", in)
	if !blocked || !strings.Contains(msg, "Repeated failure loop detected") {
		t.Fatalf("4th identical failing call should be blocked, got blocked=%v msg=%q", blocked, msg)
	}
}
