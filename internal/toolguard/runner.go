package toolguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// RunResult holds the outcome of one guarded subprocess run.
type RunResult struct {
	Output           string
	OutputTruncated  bool
	ExitCode         int
	TimedOut         bool
	MemoryKilled     bool
	KilledByCgroup   bool
	PeakMemoryBytes  int64
	MemoryLimitBytes int64
	Err              error
}

// Run executes a one-shot subprocess and cleans up its process group when done.
// The caller supplies the deadline, if any. The caller must pass an unstarted cmd.
func Run(ctx context.Context, cfg Config, cmd *exec.Cmd) RunResult {
	assert.That(ctx != nil, "Run requires non-nil context")
	assert.That(cmd != nil, "Run requires non-nil cmd")
	cfg = cfg.withDefaults()
	scope := newCgroupScope(cfg.MemoryLimitBytes(), cfg.PidsLimit)
	if scope != nil {
		defer scope.Cleanup()
	}
	res := run(ctx, cfg, cmd, scope, 0, nil)
	assert.That(res.MemoryLimitBytes >= 0, "RunResult memory limit must be non-negative")
	return res
}

// group is zero for foreground commands. A background helper runs its command
// inside its own process group, so norma's TaskStop can kill both.
func run(ctx context.Context, cfg Config, cmd *exec.Cmd, scope *cgroupScope, group int, stream io.Writer) RunResult {
	assert.That(ctx != nil, "run requires non-nil context")
	assert.That(cmd != nil, "run requires non-nil cmd")
	assert.That(group >= 0, "process group ID must be non-negative")
	res := RunResult{ExitCode: -1, MemoryLimitBytes: cfg.MemoryLimitBytes()}
	if err := ctx.Err(); err != nil {
		res.Err, res.TimedOut = err, errors.Is(err, context.DeadlineExceeded)
		return res
	}
	if group == 0 {
		setProcessGroup(cmd)
	}
	// Own the combined output pipe so Wait sees direct child exit even when
	// a descendant still keeps stdout or stderr open.
	r, w, err := os.Pipe()
	if err != nil {
		res.Err = err
		return res
	}
	defer closeFileQuiet(r)
	defer closeFileQuiet(w)
	cmd.Stdout, cmd.Stderr = w, w
	cmd.WaitDelay = time.Second // bounds os/exec stdin pump when present
	started, err := startCommand(cmd, scope)
	if scope != nil {
		scope.CloseFD()
	}
	if err != nil {
		res.Err = err
		return res
	}
	closeFileQuiet(w)

	capture := newOutputCapture(cfg.MaxOutputBytes, stream)
	drained := startOutputDrain(capture, r)
	waited := startProcessWait(started)

	waitForProcess(ctx, cfg, started, scope, group, waited, &res)
	finalizeRunResult(started, scope, &res)
	drainOutput(r, drained, capture, &res)
	assert.That(res.PeakMemoryBytes >= 0, "peak memory must be non-negative")
	return res
}

func startOutputDrain(capture *outputCapture, r *os.File) <-chan struct{} {
	assert.That(capture != nil, "output drain requires capture")
	assert.That(r != nil, "output drain requires pipe reader")
	drained := make(chan struct{})
	go func() {
		assert.That(capture != nil && r != nil, "drain goroutine requires capture and reader")
		if _, err := io.Copy(capture, r); err != nil {
			_ = err
		}
		close(drained)
	}()
	return drained
}

func startProcessWait(cmd *exec.Cmd) <-chan error {
	assert.That(cmd != nil, "wait requires cmd")
	assert.That(cmd.Process != nil, "wait requires a started process")
	waited := make(chan error, 1)
	go func() {
		assert.That(cmd != nil, "wait goroutine requires cmd")
		waited <- cmd.Wait()
	}()
	return waited
}

func waitForProcess(ctx context.Context, cfg Config, cmd *exec.Cmd, scope *cgroupScope, group int, waited <-chan error, res *RunResult) {
	assert.That(ctx != nil && cmd != nil && cmd.Process != nil, "waitForProcess requires context and started process")
	assert.That(waited != nil && res != nil, "waitForProcess requires wait channel and result")
	root := cmd.Process.Pid
	assert.That(root > 0, "started process PID must be positive")
	groupID := root
	if group != 0 {
		groupID = group
	}
	// When delegated memory.max is active, the kernel enforces the bound and
	// the guard skips /proc walks. Otherwise, it runs the sampled watchdog.
	var samples <-chan time.Time
	if res.MemoryLimitBytes > 0 && (scope == nil || !scope.active) && watchdogAvailable() {
		ticker := time.NewTicker(cfg.PollInterval)
		defer ticker.Stop()
		samples = ticker.C
	}
	var overSince time.Time
	for done := false; !done; {
		select {
		case res.Err = <-waited:
			killProcessTree(cmd, scope, root, groupID, group, true) // one-shot commands must not leave workers behind
			done = true
		case <-ctx.Done():
			res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
			killProcessTree(cmd, scope, root, groupID, group, false)
			if waitErr := <-waited; waitErr != nil {
				_ = waitErr
			}
			res.Err = ctx.Err()
			done = true
		case now := <-samples:
			if checkMemorySample(now, cfg, cmd, scope, root, groupID, group, waited, &overSince, res) {
				done = true
			}
		}
	}
}

func checkMemorySample(now time.Time, cfg Config, cmd *exec.Cmd, scope *cgroupScope, root, groupID, group int, waited <-chan error, overSince *time.Time, res *RunResult) bool {
	assert.That(overSince != nil && res != nil, "memory sample check requires state pointers")
	assert.That(root > 0 && res.MemoryLimitBytes > 0, "memory sample check requires positive PID and limit")
	used, pids, ok := readProcessTreeMemory(root, groupID, group)
	if !ok || used <= res.MemoryLimitBytes {
		*overSince = time.Time{}
		return false
	}
	res.PeakMemoryBytes = max(res.PeakMemoryBytes, used)
	if overSince.IsZero() {
		*overSince = now
	}
	if used-res.MemoryLimitBytes >= res.MemoryLimitBytes/4 || now.Sub(*overSince) >= cfg.Grace {
		res.MemoryKilled = true
		if group == 0 {
			// Include freshly observed descendants that changed process groups.
			killProcessIDs(pids)
		}
		killProcessTree(cmd, scope, root, groupID, group, false)
		res.Err = <-waited
		assert.That(res.MemoryKilled, "memory kill flag must be set")
		return true
	}
	return false
}

func killProcessTree(cmd *exec.Cmd, scope *cgroupScope, root, groupID, group int, exited bool) {
	assert.That(cmd != nil && cmd.Process != nil, "killProcessTree requires a started process")
	assert.That(root > 0, "killProcessTree requires positive root PID")
	if scope != nil && scope.active {
		scope.Kill()
	}
	if group == 0 {
		if runtime.GOOS == "windows" && exited {
			return
		}
		killProcessGroup(cmd.Process)
		return
	}
	if scope == nil || !scope.active {
		// Do not kill the background helper itself: it still writes
		// the resource-limit error to the task output file.
		used, pids, ok := readProcessTreeMemory(root, groupID, group)
		assert.That(used >= 0, "process tree memory must be non-negative")
		if ok {
			killProcessIDs(pids)
		}
		if err := cmd.Process.Kill(); err != nil {
			_ = err
		}
	}
}

func finalizeRunResult(cmd *exec.Cmd, scope *cgroupScope, res *RunResult) {
	assert.That(cmd != nil, "finalizeRunResult requires cmd")
	assert.That(res != nil, "finalizeRunResult requires result")
	res.KilledByCgroup = scope != nil && scope.active && scope.OOMKilled()
	res.MemoryKilled = res.MemoryKilled || res.KilledByCgroup
	if res.MemoryKilled {
		res.TimedOut = false
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	assert.That(!res.MemoryKilled || !res.TimedOut, "memory kill must clear timeout flag")
}

func drainOutput(r *os.File, drained <-chan struct{}, capture *outputCapture, res *RunResult) {
	assert.That(r != nil && drained != nil, "drainOutput requires pipe reader and drain channel")
	assert.That(capture != nil && res != nil, "drainOutput requires capture and result")
	// Bound drain time even when an untracked process inherits the output pipe.
	drainTimer := time.NewTimer(time.Second)
	defer drainTimer.Stop()
	select {
	case <-drained:
	case <-drainTimer.C:
		closeFileQuiet(r)
		<-drained
	}
	res.Output, res.OutputTruncated = capture.output(), capture.truncated
	assert.That(res.Output == capture.output(), "drained output must match capture buffer")
}

func closeFileQuiet(f *os.File) {
	assert.That(f != nil, "file to close must not be nil")
	assert.That(f.Name() != "", "file to close must have a name")
	if err := f.Close(); err != nil {
		_ = err
	}
}

// FormatMemoryKilled returns a clear stop reason for the model.
func FormatMemoryKilled(peakBytes, limitBytes int64, byCgroup bool) string {
	assert.That(limitBytes >= 0, "memory limit bytes must be non-negative")
	assert.That(peakBytes >= 0, "peak memory bytes must be non-negative")
	const mib = 1 << 20
	var msg string
	if byCgroup {
		msg = fmt.Sprintf("[command killed: memory limit exceeded (cgroup cap %d MiB; reduce memory usage or adjust %s)]", limitBytes/mib, EnvToolMemoryLimitMB)
	} else {
		msg = fmt.Sprintf("[command killed: memory limit exceeded (sampled %.1f MiB, limit %d MiB; reduce memory usage or adjust %s)]", float64(peakBytes)/mib, limitBytes/mib, EnvToolMemoryLimitMB)
	}
	assert.That(msg != "", "formatted memory kill message must not be empty")
	return msg
}
