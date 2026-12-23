package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/mcp"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/toolguard"
)

type stdioRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type stdioRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *stdioRPCError  `json:"error"`
}

type stdioRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Error returns the code and the message of the RPC error.
func (e *stdioRPCError) Error() string {
	return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message)
}

type stdioRemoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// tailBuffer keeps the last limit bytes written to it so child-process stderr
// can surface actionable diagnostics without unbounded memory growth.
type tailBuffer struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

// newTailBuffer returns a buffer that keeps the last limit bytes.
func newTailBuffer(limit int) *tailBuffer {
	assert.That(limit > 0, "tail buffer limit must be positive")
	return &tailBuffer{limit: limit}
}

// Write keeps the last bytes of p and of the earlier writes.
func (t *tailBuffer) Write(p []byte) (int, error) {
	assert.That(t != nil && t.limit > 0, "tail buffer must have a positive limit")
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(p) >= t.limit {
		t.buf = append(t.buf[:0], p[len(p)-t.limit:]...)
		return len(p), nil
	}
	if excess := len(t.buf) + len(p) - t.limit; excess > 0 {
		copy(t.buf, t.buf[excess:])
		t.buf = t.buf[:len(t.buf)-excess]
	}
	t.buf = append(t.buf, p...)
	assert.That(len(t.buf) <= t.limit, "tail buffer must not grow past its limit")
	return len(p), nil
}

// String returns the kept bytes without the white space at the two ends.
func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

// stdioMCPClient sends JSON-RPC 2.0 lines over stdio to a child MCP server.
// The child starts in an explicit work folder. So a tool that writes files
// puts a relative path in the active agent session or workspace, not in the
// CWD of the server binary. An example is browser_take_screenshot of Playwright.
type stdioMCPClient struct {
	server  string
	w       io.Writer
	mu      sync.Mutex
	nextID  int
	pending map[int]chan stdioRPCResponse
	closeCh chan struct{}
	once    sync.Once

	cmd       *exec.Cmd
	stdin     io.Closer
	stderr    *tailBuffer
	closeOnce sync.Once
	waitOnce  sync.Once
	waitDone  chan struct{} // closes after the child exits and Wait copies all of its stderr
}

// newStdioMCPClient starts the MCP server command in workDir and does the
// MCP handshake with it.
func newStdioMCPClient(ctx context.Context, server, workDir, command string, env map[string]string, args ...string) (*stdioMCPClient, error) {
	assert.That(ctx != nil && command != "", "context and command must be set")
	// The child outlives the handshake context, so its end does not kill it.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), command, args...)
	if strings.TrimSpace(workDir) != "" {
		cmd.Dir = workDir
	}
	var extraEnv []string
	if tmpDir := strings.TrimSpace(agent.RunInfoFrom(ctx).TmpDir); tmpDir != "" {
		extraEnv = append(extraEnv, toolguard.TempEnvForDir(tmpDir)...)
	} else if strings.TrimSpace(workDir) != "" {
		extraEnv = toolguard.EnsureTempEnv(workDir, nil)
	}
	for k, v := range env {
		extraEnv = append(extraEnv, k+"="+v)
	}
	if len(extraEnv) > 0 {
		cmd.Env = toolguard.MergeEnv(os.Environ(), extraEnv)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := newTailBuffer(4096)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &stdioMCPClient{
		server:   server,
		w:        stdin,
		pending:  map[int]chan stdioRPCResponse{},
		closeCh:  make(chan struct{}),
		waitDone: make(chan struct{}),
		cmd:      cmd,
		stdin:    stdin,
		stderr:   stderr,
	}
	go c.readLoop(stdout)
	if err := c.initialize(ctx); err != nil {
		if closeErr := c.Close(); closeErr != nil {
			return nil, errors.Join(err, closeErr)
		}
		return nil, err
	}
	return c, nil
}

// readLoop reads the answer lines of the server until stdout ends, and sends
// each answer to the call that waits for it.
func (c *stdioMCPClient) readLoop(r io.Reader) {
	assert.That(c != nil && r != nil, "client and reader must not be nil")
	br := bufio.NewReaderSize(r, 64*1024)
	var readErr error
	for readErr == nil {
		var line []byte
		line, readErr = br.ReadBytes('\n')
		c.dispatch(bytes.TrimSpace(line))
	}
	c.once.Do(func() { close(c.closeCh) })
}

// dispatch sends one answer line to the call that waits for its ID. It drops
// a line that is not a JSON-RPC answer.
func (c *stdioMCPClient) dispatch(line []byte) {
	assert.That(c != nil, "client must not be nil")
	if len(line) == 0 {
		return
	}
	var resp stdioRPCResponse
	if err := json.Unmarshal(line, &resp); err != nil || resp.ID == 0 {
		return
	}
	c.mu.Lock()
	ch := c.pending[resp.ID]
	delete(c.pending, resp.ID)
	c.mu.Unlock()
	if ch != nil {
		ch <- resp
	}
}

// writeLocked writes one JSON line. The caller holds c.mu.
func (c *stdioMCPClient) writeLocked(v any) error {
	assert.That(c != nil && c.w != nil, "client writer must not be nil")
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = c.w.Write(data)
	return err
}

// This method sends a JSON-RPC message that gets no answer.
func (c *stdioMCPClient) notify(method string, params any) error {
	assert.That(c != nil && method != "", "client and method must be set")
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeLocked(stdioRPCRequest{JSONRPC: "2.0", Method: method, Params: params})
}

// call sends one JSON-RPC request and waits for its answer.
func (c *stdioMCPClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	assert.That(c != nil && ctx != nil && method != "", "client, context, and method must be set")
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan stdioRPCResponse, 1)
	c.pending[id] = ch
	err := c.writeLocked(stdioRPCRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		delete(c.pending, id)
	}
	c.mu.Unlock()
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, os.ErrClosed) {
		// The server stopped before it read the request. Give its reason.
		return nil, c.closedError()
	}
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closeCh:
		return nil, c.closedError()
	case resp := <-ch:
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	}
}

// reap waits for the child process in the background, one time. It returns a
// channel that closes after the child exits. os/exec copies all of the stderr
// of the child into the tail buffer only when Wait returns.
func (c *stdioMCPClient) reap() <-chan struct{} {
	assert.That(c != nil && c.waitDone != nil, "client wait channel must not be nil")
	c.waitOnce.Do(func() {
		if c.cmd == nil || c.cmd.Process == nil {
			close(c.waitDone)
			return
		}
		go func() {
			c.logWaitError(c.cmd.Wait())
			close(c.waitDone)
		}()
	})
	return c.waitDone
}

// logWaitError logs a failed Wait of the child. An exit status or a signal is
// the normal end of the child, so the function does not log it.
func (c *stdioMCPClient) logWaitError(err error) {
	assert.That(c != nil, "client must not be nil")
	if err == nil {
		return
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return
	}
	log.Printf("[mcp] %s: wait for the server process: %v", c.server, err)
}

// closedError returns a closed connection error with the stderr text of the
// server. The read loop can see stdout close before the stderr copy is
// complete. Without a wait, a server that writes its reason and exits gives an
// error with no reason. So wait a short time for the exit. Do not wait for a
// server that closed stdout but continues to run.
func (c *stdioMCPClient) closedError() error {
	assert.That(c != nil && c.stderr != nil, "client stderr buffer must not be nil")
	select {
	case <-c.reap():
	case <-time.After(2 * time.Second):
	}
	if msg := c.stderr.String(); msg != "" {
		return fmt.Errorf("mcp: connection closed (%s)", msg)
	}
	return fmt.Errorf("mcp: connection closed")
}

// initialize does the MCP handshake.
func (c *stdioMCPClient) initialize(ctx context.Context) error {
	assert.That(c != nil && ctx != nil, "client and context must not be nil")
	_, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "norma", "version": "0.2"},
	})
	if err != nil {
		return err
	}
	return c.notify("notifications/initialized", map[string]any{})
}

// Tools returns the tools of the server as core tools.
func (c *stdioMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	assert.That(c != nil && ctx != nil, "client and context must not be nil")
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []stdioRemoteTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(res.Tools))
	for _, rt := range res.Tools {
		out = append(out, c.wrap(rt))
	}
	assert.That(len(out) == len(res.Tools), "each remote tool must have a core tool")
	return out, nil
}

// wrap turns one remote tool into a core tool that calls the server.
func (c *stdioMCPClient) wrap(rt stdioRemoteTool) actool.CoreTool {
	assert.That(c != nil && rt.Name != "", "client and tool name must be set")
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := mcp.ToolName(c.server, rt.Name)
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return c.callTool(ctx, rt.Name, in, tc), nil
		},
	})
}

// callTool calls one remote tool. A failed call gives an error result for the
// model, not a Go error.
func (c *stdioMCPClient) callTool(ctx context.Context, name string, in json.RawMessage, tc *actool.ToolContext) actool.Result {
	assert.That(c != nil && name != "", "client and tool name must be set")
	var args any
	if len(in) > 0 {
		if err := json.Unmarshal(in, &args); err != nil {
			// The call goes on without arguments. Keep a record of the bad input.
			log.Printf("[mcp] %s: tool %s input is not JSON: %v", c.server, name, err)
		}
	}
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return actool.Errorf("Error: " + err.Error())
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return actool.Errorf("Error: bad MCP response: " + err.Error())
	}
	var text string
	for _, blk := range res.Content {
		text += blk.Text
	}
	return actool.Result{Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text))}, IsError: res.IsError}
}

// Close stops the server: it closes stdin, kills the process and waits for
// its exit. Only the first call does the work.
func (c *stdioMCPClient) Close() error {
	assert.That(c != nil, "client must not be nil")
	var err error
	c.closeOnce.Do(func() { err = c.shutdown() })
	return err
}

// shutdown closes stdin, kills the process and waits for its exit. A pipe that
// is already closed or a process that already exited is not an error.
func (c *stdioMCPClient) shutdown() error {
	assert.That(c != nil, "client must not be nil")
	var errs []error
	if c.stdin != nil {
		if err := c.stdin.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			errs = append(errs, fmt.Errorf("mcp: close the stdin of %s: %w", c.server, err))
		}
	}
	if c.cmd != nil && c.cmd.Process != nil {
		if err := c.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			errs = append(errs, fmt.Errorf("mcp: stop %s: %w", c.server, err))
		}
		<-c.reap()
	}
	return errors.Join(errs...)
}
