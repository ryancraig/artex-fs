//go:build !windows

package toolguard

import (
	"os"
	"os/exec"
	"syscall"

	"github.com/infrashift/lantern/internal/assert"
)

func setProcessGroup(cmd *exec.Cmd) {
	assert.That(cmd != nil, "cmd must not be nil")
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	assert.That(cmd.SysProcAttr.Setpgid, "Setpgid must be enabled")
}

func killProcessGroup(process *os.Process) {
	assert.That(process != nil, "process must not be nil")
	assert.That(process.Pid > 0, "process PID must be positive")
	if err := syscall.Kill(-process.Pid, syscall.SIGKILL); err != nil {
		_ = err
	}
}

func killProcessIDs(pids []int) {
	for _, pid := range pids {
		if pid <= 0 {
			continue
		}
		assert.That(pid > 0, "PID to kill must be positive")
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			_ = err
		}
	}
}
