//go:build windows

package toolguard

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

func setProcessGroup(_ *exec.Cmd) {}

func killProcessGroup(p *os.Process) {
	assert.That(p != nil, "process must not be nil")
	assert.That(p.Pid > 0, "process PID must be positive")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(p.Pid))
	if err := cmd.Run(); err != nil {
		_ = err
	}
	if err := p.Kill(); err != nil {
		_ = err
	}
}

func killProcessIDs(_ []int) {}
