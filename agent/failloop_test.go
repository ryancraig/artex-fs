package agent

import (
	"strings"
	"testing"
)

func TestFailLoopGuardBlocksFourthIdenticalFailure(t *testing.T) {
	t.Parallel()
	g := NewFailLoopGuard(3)
	in1 := []byte(`{"command":"curl http://10.0.0.1","timeout_ms":5000}`)
	in1Reordered := []byte(`{"timeout_ms":5000, "command": "curl http://10.0.0.1"}`)
	errBody := []byte("curl: (7) Failed to connect\n\n[exit code 7]")

	for i := 1; i <= 3; i++ {
		if blocked, _ := g.Check("Bash", in1); blocked {
			t.Fatalf("attempt %d should not be blocked yet", i)
		}
		g.Record("Bash", in1, errBody, true)
	}

	blocked, msg := g.Check("Bash", in1Reordered)
	if !blocked || !strings.Contains(msg, "Repeated failure loop detected") {
		t.Fatalf("4th identical failure should be blocked, got blocked=%v msg=%q", blocked, msg)
	}

	// The guard permits a different command at once.
	other := []byte(`{"command":"curl http://10.0.0.1:8080"}`)
	if blocked, _ := g.Check("Bash", other); blocked {
		t.Fatal("different input should not be blocked")
	}

	// A success resets the fail streak so the original call can run again.
	g.Record("Bash", other, []byte("HTTP/1.1 200 OK"), false)
	if blocked, _ := g.Check("Bash", in1); blocked {
		t.Fatal("streak should reset after a successful tool call")
	}
}

func TestFailLoopGuardResetsOnDifferentError(t *testing.T) {
	t.Parallel()
	g := NewFailLoopGuard(3)
	in := []byte(`{"command":"probe"}`)
	g.Record("Bash", in, []byte("err A"), true)
	g.Record("Bash", in, []byte("err A"), true)
	g.Record("Bash", in, []byte("err B"), true)

	if blocked, _ := g.Check("Bash", in); blocked {
		t.Fatal("different error output should reset streak to 1")
	}
}

func TestFailLoopGuardBlocksVaryingArgsSameErrorClass(t *testing.T) {
	t.Parallel()
	g := NewFailLoopGuard(3)
	for i := 1; i <= 4; i++ {
		in := []byte(`{"command":"ssh -p 2222 user` + string(rune('0'+i)) + `@sfd-gitd"}`)
		errBody := []byte("ssh: connect to host sfd-gitd port 2222: Connection refused (attempt " + string(rune('0'+i)) + ")")
		if blocked, _ := g.Check("Bash", in); blocked {
			t.Fatalf("attempt %d should not be blocked yet", i)
		}
		g.Record("Bash", in, errBody, true)
	}
	blocked, msg := g.Check("Bash", []byte(`{"command":"ssh -p 2222 user9@sfd-gitd"}`))
	if !blocked || !strings.Contains(msg, "same error class") {
		t.Fatalf("expected error-class loop block, got blocked=%v msg=%q", blocked, msg)
	}
	g.Record("Bash", []byte(`{"command":"echo ok"}`), []byte("ok"), false)
	if blocked, _ := g.Check("Bash", []byte(`{"command":"ssh -p 2222 user9@sfd-gitd"}`)); blocked {
		t.Fatal("success should reset error-class streak")
	}
}
