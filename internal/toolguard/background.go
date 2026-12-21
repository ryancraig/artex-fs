package toolguard

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	backgroundArg     = "--lantern-internal-background-tool"
	backgroundExe     = "_LANTERN_BG_EXE"
	backgroundCommand = "_LANTERN_BG_COMMAND"
	backgroundTimeout = "_LANTERN_BG_TIMEOUT"
	backgroundCgroup  = "_LANTERN_BG_CGROUP"
	outputLimitNote   = "\n\n[output truncated at capture limit]"
)

// The SDK task manager accepts only a shell command, not an exec hook.
// Its shell runs this binary in helper mode to preserve task IDs, streaming output, and stop controls.
func runGuardedBashBackground(ctx context.Context, tc *actool.ToolContext, cfg Config, command string, timeout time.Duration) (actool.Result, error) {
	assert.That(ctx != nil, "background bash requires context")
	assert.That(tc != nil && tc.Tasks != nil, "background bash requires task manager")
	assert.That(command != "", "background bash requires non-empty command")
	assert.That(timeout > 0, "background bash requires positive timeout")
	exe, errMsg := resolveBackgroundExe()
	if errMsg != "" {
		return actool.Errorf(errMsg), nil
	}
	var dir string
	scope := newCgroupScope(cfg.MemoryLimitBytes(), cfg.PidsLimit)
	if scope != nil {
		dir = scope.dir
		scope.CloseFD()
	}
	env := buildBackgroundEnv(tc, cfg, exe, command, timeout, dir)
	mgr := tc.Tasks
	t, spawnErr := mgr.Spawn(actool.SpawnSpec{
		Command: backgroundTrampoline(), Kind: actool.KindBash, WorkingDir: tc.WorkingDir,
		Description: backgroundDescription(command), Env: env,
	})
	if spawnErr != nil {
		if scope != nil {
			scope.Cleanup()
		}
		return actool.Errorf("Error: failed to start background command: " + spawnErr.Error()), nil
	}
	mgr.Background(t.ID)
	if scope != nil {
		watchBackgroundScope(context.WithoutCancel(ctx), mgr, t.ID, timeout, scope)
	}
	return actool.Text(fmt.Sprintf(
		"Running in background as %s. Output file: %s\nUse TaskOutput{task_id:%q} or Read to read its output; you are notified when it completes.",
		t.ID, t.OutputPath, t.ID)), nil
}

func resolveBackgroundExe() (exe, errMsg string) {
	path, err := os.Executable()
	if err != nil {
		errMsg = "Error: failed to locate background helper: " + err.Error()
		assert.That(errMsg != "", "error message must not be empty")
		return "", errMsg
	}
	assert.That(path != "", "resolved executable path must not be empty")
	return path, ""
}

func buildBackgroundEnv(tc *actool.ToolContext, cfg Config, exe, command string, timeout time.Duration, dir string) []string {
	assert.That(tc != nil && exe != "" && command != "", "background env inputs must be valid")
	assert.That(timeout > 0, "background env timeout must be positive")
	env := append([]string{}, EnsureTempEnv(tc.WorkingDir, tc.Env)...)
	// Pass the command as data, not shell syntax in the trampoline.
	env = append(env, backgroundExe+"="+exe, backgroundCommand+"="+command,
		backgroundTimeout+"="+timeout.String(), backgroundCgroup+"="+dir,
		EnvToolMemoryLimitMB+"="+strconv.Itoa(cfg.MemoryLimitMB),
		EnvToolPidsLimit+"="+strconv.Itoa(cfg.PidsLimit))
	assert.That(len(env) >= 6, "background env must include all control variables")
	return env
}

func backgroundTrampoline() string {
	var trampoline string
	if runtime.GOOS == "windows" {
		trampoline = `& $env:` + backgroundExe + ` '` + backgroundArg + `'; exit $LASTEXITCODE`
	} else {
		trampoline = `exec "$` + backgroundExe + `" ` + backgroundArg
	}
	assert.That(trampoline != "", "trampoline command must not be empty")
	assert.That(strings.Contains(trampoline, backgroundArg), "trampoline must pass background arg")
	return trampoline
}

func backgroundDescription(command string) string {
	assert.That(command != "", "background command must not be empty")
	desc := strings.TrimSpace(strings.ReplaceAll(command, "\n", " "))
	if len(desc) > 60 {
		desc = desc[:57] + "..."
	}
	assert.That(len(desc) <= 60, "background description must be at most 60 bytes")
	return desc
}

func watchBackgroundScope(waitCtx context.Context, mgr *actool.Manager, id string, timeout time.Duration, scope *cgroupScope) {
	assert.That(waitCtx != nil && mgr != nil && scope != nil, "scope watcher inputs must not be nil")
	assert.That(id != "" && timeout > 0, "scope watcher requires task ID and positive timeout")
	go func() {
		assert.That(scope != nil, "watcher scope must not be nil")
		assert.That(mgr != nil, "watcher task manager must not be nil")
		// TaskStop can send SIGKILL to the helper, so the parent owns
		// the scope and cleans it up after the task exits.
		_, done := mgr.Wait(waitCtx, id, timeout)
		if !done {
			_, done = mgr.Wait(waitCtx, id, 5*time.Second)
		}
		if !done {
			mgr.Kill(id)
		}
		scope.Cleanup()
	}()
}

// BackgroundHelper handles the internal helper invocation before normal app
// startup. The helper uses the task manager's cwd, environment, and output file.
func BackgroundHelper(args []string) (exitCode int, handled bool) {
	if len(args) != 1 || args[0] != backgroundArg {
		return 0, false
	}
	assert.That(len(args) == 1 && args[0] == backgroundArg, "background helper must match flag")
	command, dir := os.Getenv(backgroundCommand), os.Getenv(backgroundCgroup)
	timeout, err := time.ParseDuration(os.Getenv(backgroundTimeout))
	clearBackgroundEnv()
	if command == "" || err != nil || timeout <= 0 {
		writeStderrLine("invalid background tool invocation")
		return 1, true
	}
	cfg := FromEnv()
	cfg.MaxOutputBytes -= 4096 // leave room for the error note below norma's task-file cap
	assert.That(cfg.MaxOutputBytes > 0, "background helper output cap must stay positive")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := newShellCmd(command)
	group := os.Getpid()
	if runtime.GOOS == "windows" {
		group = 0 // Windows stops the process tree by PID, without a Unix group.
	}
	res := run(ctx, cfg, cmd, openCgroupScope(dir), group, os.Stdout)
	code := reportBackgroundResult(res, timeout)
	assert.That(code >= 0, "background helper exit code must be non-negative")
	return code, true
}

func clearBackgroundEnv() {
	keys := []string{backgroundExe, backgroundCommand, backgroundTimeout, backgroundCgroup}
	assert.That(len(keys) == 4, "background env key list must have four entries")
	for _, name := range keys {
		assert.That(name != "", "background env key must not be empty")
		noteCleanup("clear "+name, os.Unsetenv(name))
	}
}

func reportBackgroundResult(res RunResult, timeout time.Duration) int {
	assert.That(timeout > 0, "background timeout must be positive")
	if res.OutputTruncated {
		writeStderrLine(outputLimitNote)
	}
	switch {
	case res.MemoryKilled:
		writeStderrLine(FormatMemoryKilled(res.PeakMemoryBytes, res.MemoryLimitBytes, res.KilledByCgroup))
		return 1
	case res.TimedOut:
		writeStderrLine(timeoutNote(timeout))
		return 1
	case res.ExitCode >= 0:
		assert.That(res.ExitCode >= 0, "exit code must be non-negative")
		return res.ExitCode
	default:
		writeStderrLine(fmt.Sprintf("[failed to run: %v]", res.Err))
		return 1
	}
}

// writeStderrLine writes a note for the operator. The exit code of the helper
// carries the result. When stderr fails, the helper has no other output, and
// it loses only the note.
func writeStderrLine(msg string) {
	assert.That(msg != "", "stderr message must not be empty")
	assert.That(os.Stderr != nil, "os.Stderr must not be nil")
	_, _ = fmt.Fprintln(os.Stderr, msg) // semscope: allow(NASA-P10-07) the helper has no other output for a failed write to stderr
}
