package toolguard

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

// NewBash keeps the SDK permission floor and runs commands through Lantern's guard.
func NewBash() actool.CoreTool {
	base := actool.NewBash()
	assert.That(base != nil, "base bash tool must not be nil")
	schema := maps.Clone(base.InputSchema())
	rawProps, ok := schema["properties"].(map[string]any)
	assert.That(ok, "base bash schema must expose properties map")
	props := maps.Clone(rawProps)
	if _, hasBg := props["run_in_background"]; hasBg {
		props["run_in_background"] = map[string]any{"type": "boolean", "description": "Run asynchronously; read output with TaskOutput and stop it with TaskStop. The same memory and time limits apply."}
	}
	props["timeout_ms"] = map[string]any{"type": "integer", "description": "Command timeout in milliseconds (operator-configured default, normally 120000)."}
	schema["properties"] = props
	tool := actool.Build(actool.Spec{
		Name:        base.Name(),
		Description: base.Description(),
		Prompt:      strings.Replace(base.Prompt(), "A timeout (default 120s, max 600s) applies.", "Commands are terminated at their timeout instead of moving to the background.", 1),
		Schema:      schema,
		ReadOnly:    base.IsReadOnly,
		Concurrent:  base.IsConcurrencySafe,
		Permissions: base.CheckPermissions,
		Run:         runGuardedBash,
	})
	assert.That(tool != nil, "built bash tool must not be nil")
	return tool
}

func runGuardedBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	assert.That(ctx != nil, "context must not be nil")
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}

	// Custom command tools can call this handler outside norma's permission
	// pipeline. Enforce the same catastrophic-command floor here.
	if dec := actool.NewBash().CheckPermissions(ctx, input, permission.Context{}); dec.Behavior == permission.Deny {
		return actool.Errorf(dec.Message), nil
	}
	cfg := FromEnv()
	timeout := cfg.ResolveTimeout(in.TimeoutMS)
	assert.That(timeout > 0, "resolved bash timeout must be positive")
	if in.RunInBackground && tc != nil && tc.Tasks != nil && !actool.BackgroundTasksDisabled() {
		return runGuardedBashBackground(ctx, tc, cfg, in.Command, timeout)
	}
	return runGuardedBashForeground(ctx, tc, cfg, in.Command, timeout), nil
}

func runGuardedBashForeground(ctx context.Context, tc *actool.ToolContext, cfg Config, command string, timeout time.Duration) actool.Result {
	assert.That(ctx != nil, "foreground bash requires context")
	assert.That(command != "", "foreground bash requires command")
	assert.That(timeout > 0, "foreground bash timeout must be positive")
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := newShellCmd(command)
	assert.That(cmd != nil, "constructed shell command must not be nil")
	if tc != nil {
		cmd.Dir = tc.WorkingDir
		extra := EnsureTempEnv(tc.WorkingDir, tc.Env)
		if env := mergedEnv(extra); env != nil {
			cmd.Env = env
		}
	}
	res := Run(cctx, cfg, cmd)
	return formatBashResult(ctx, tc, res, timeout)
}

func formatBashResult(ctx context.Context, tc *actool.ToolContext, res RunResult, timeout time.Duration) actool.Result {
	assert.That(ctx != nil, "bash result formatting requires context")
	assert.That(timeout > 0, "bash result formatting requires positive timeout")
	out := actool.Capture(tc, res.Output)
	if res.OutputTruncated {
		out += outputLimitNote
	}
	if res.MemoryKilled {
		return actool.Errorf(nonEmptyOutput(out) + "\n\n" + FormatMemoryKilled(res.PeakMemoryBytes, res.MemoryLimitBytes, res.KilledByCgroup))
	}
	if res.TimedOut {
		return actool.Errorf(out + timeoutNote(timeout))
	}
	if ctx.Err() != nil {
		return actool.Errorf("Error: " + ctx.Err().Error())
	}
	if res.Err != nil {
		if res.ExitCode >= 0 {
			return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", nonEmptyOutput(out), res.ExitCode))
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[failed to run: %v]", out, res.Err))
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	assert.That(out != "", "formatted foreground output must not be empty")
	return actool.Text(out)
}

func nonEmptyOutput(out string) string {
	if strings.TrimSpace(out) == "" {
		return "(no output)"
	}
	assert.That(strings.TrimSpace(out) != "", "non-empty output must contain visible text")
	assert.That(out != "", "non-empty output must not be empty")
	return out
}

func newShellCmd(command string) *exec.Cmd {
	assert.That(command != "", "shell command must not be empty")
	shell, flags := platformShellCmd()
	args := make([]string, 0, len(flags)+2)
	args = append(args, shell)
	args = append(args, flags...)
	args = append(args, command)
	cmd := &exec.Cmd{Path: shell, Args: args}
	lp, err := exec.LookPath(shell)
	if err != nil {
		cmd.Err = err
	} else {
		cmd.Path = lp
	}
	assert.That(len(cmd.Args) >= 2, "shell command must include executable and command arg")
	return cmd
}

func platformShellCmd() (shell string, flags []string) {
	if runtime.GOOS == "windows" {
		shell = "powershell"
		flags = []string{"-NoProfile", "-NonInteractive", "-Command"}
	} else {
		shell = "bash"
		flags = []string{"-c"}
	}
	assert.That(shell != "", "platform shell must not be empty")
	assert.That(len(flags) > 0, "platform shell flags must not be empty")
	return shell, flags
}

func mergedEnv(extra []string) []string {
	if len(extra) == 0 {
		return nil
	}
	assert.That(len(extra) > 0, "extra env must be non-empty")
	out := MergeEnv(os.Environ(), extra)
	assert.That(len(out) > 0, "merged env with extras must not be empty")
	return out
}

func timeoutNote(limit time.Duration) string {
	assert.That(limit > 0, "timeout limit must be positive")
	note := fmt.Sprintf("\n\n[command timed out (configured limit %s)]", limit)
	assert.That(note != "", "timeout note must not be empty")
	return note
}
