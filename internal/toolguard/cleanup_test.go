package toolguard

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestNoteCleanupLogsOnlyUnexpectedErrors(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, expected := range []error{nil, os.ErrProcessDone, syscall.ESRCH, fs.ErrNotExist, os.ErrClosed, fmt.Errorf("wrap: %w", fs.ErrNotExist)} {
		noteCleanup("step", expected)
	}
	if out.Len() != 0 {
		t.Fatalf("an expected result was logged: %q", out.String())
	}
	noteCleanup("remove the cgroup", errors.New("device or resource busy"))
	if !strings.Contains(out.String(), "remove the cgroup: device or resource busy") {
		t.Fatalf("the unexpected error was not logged: %q", out.String())
	}
}
