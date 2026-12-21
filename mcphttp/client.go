// Package mcphttp provides remote Streamable HTTP and legacy SSE MCP clients.
//
// The core mcp package speaks only stdio. This package adapts an HTTP JSON-RPC
// MCP server to the tool.CoreTool shape (mcp__server__tool) outside the SDK.
// The Streamable HTTP transport sends JSON-RPC over HTTP POST.
// The server replies with application/json or a text/event-stream response.
// Callers pass custom headers such as Authorization through the MCP row env map.
package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	protocolVersion          = "2025-06-18"
	legacySSEProtocolVersion = "2024-11-05"
	maxMCPResponseBytes      = 8 * 1024 * 1024
	maxSSEEndpointLines      = 1024
	maxSnippetBytes          = 2048
	httpClientTimeout        = 120 * time.Second
	closeSessionTimeout      = 5 * time.Second
)

// ToolName mirrors mcp.ToolName so remote tools share the mcp__server__tool scheme.
func ToolName(server, name string) string {
	assert.That(server != "", "server name must not be empty")
	assert.That(name != "", "tool name must not be empty")
	out := "mcp__" + server + "__" + name
	assert.That(strings.HasPrefix(out, "mcp__"), "tool name must carry mcp prefix")
	return out
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string {
	assert.That(e != nil, "rpcError must not be nil")
	msg := fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message)
	assert.That(msg != "", "rpc error text must not be empty")
	return msg
}

// Client is a connection to one remote MCP server.
// New uses Streamable HTTP; NewSSE uses the legacy GET /sse and POST /message transport.
type Client struct {
	server  string
	url     string
	headers map[string]string
	http    *http.Client

	mu        sync.Mutex
	nextID    int
	sessionID string

	// legacySSE enables the pre-2025 MCP SSE transport for servers such as GSL5.
	legacySSE    bool
	messageURL   string
	streamBody   io.ReadCloser
	streamCancel context.CancelFunc
	streamDone   chan struct{}
	legacyMu     sync.Mutex
	pendingMu    sync.Mutex
	pending      map[int]chan *rpcResponse
	streamErr    chan error
	protocol     string
}

func newHTTPClient(timeout time.Duration, insecure bool) *http.Client {
	assert.That(timeout >= 0, "HTTP timeout must be non-negative")
	hc := &http.Client{Timeout: timeout}
	if insecure {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		tlsCfg.InsecureSkipVerify = insecure
		hc.Transport = &http.Transport{TLSClientConfig: tlsCfg}
	}
	assert.That(hc != nil, "HTTP client must not be nil")
	return hc
}

func normalizeHeaders(headers map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		clean := strings.TrimSpace(key)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP header name %q", key)
		}
		out[clean] = value
	}
	assert.That(out != nil, "normalized header map must not be nil")
	assert.That(len(out) <= len(headers), "normalized headers cannot exceed input size")
	return out, nil
}

// applyHeaders attaches configured headers to a request.
// Go HTTP transport ignores Header["Host"], so this helper sets Request.Host directly.
func applyHeaders(req *http.Request, headers map[string]string) {
	assert.That(req != nil, "HTTP request must not be nil")
	assert.That(req.Header != nil, "HTTP request header map must not be nil")
	for key, value := range headers {
		if strings.EqualFold(key, "Host") {
			req.Host = value
			continue
		}
		req.Header.Set(key, value)
	}
}

// New connects to a remote MCP endpoint and runs the initialize handshake.
// The client sends headers such as Authorization on every request.
// When insecure is true, the transport skips TLS certificate checks for self-signed servers.
func New(ctx context.Context, server, endpoint string, headers map[string]string, insecure bool) (*Client, error) {
	assert.That(ctx != nil, "context must not be nil")
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	hc := newHTTPClient(httpClientTimeout, insecure)
	c := &Client{
		server:   server,
		url:      endpoint,
		headers:  cleanHeaders,
		http:     hc,
		protocol: protocolVersion,
	}
	if err := c.initialize(ctx); err != nil {
		return nil, err
	}
	assert.That(c.http != nil, "client HTTP transport must be initialized")
	return c, nil
}

// NewSSE connects to the legacy MCP SSE transport.
// A long-lived GET /sse stream announces a per-session POST /message endpoint.
// The server delivers JSON-RPC responses asynchronously as SSE message events.
func NewSSE(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool) (*Client, error) {
	assert.That(ctx != nil, "context must not be nil")
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	hc := newHTTPClient(0, insecure)
	streamCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	endpoint, body, reader, err := openSSEStream(streamCtx, hc, sseURL, cleanHeaders)
	if err != nil {
		cancel()
		return nil, err
	}
	c := &Client{
		server:       server,
		url:          sseURL,
		headers:      cleanHeaders,
		http:         hc,
		legacySSE:    true,
		messageURL:   endpoint,
		streamBody:   body,
		streamCancel: cancel,
		streamDone:   make(chan struct{}),
		pending:      make(map[int]chan *rpcResponse),
		streamErr:    make(chan error, 1),
		protocol:     legacySSEProtocolVersion,
	}
	go c.readLegacySSE(streamCtx, reader)
	if err := c.initialize(ctx); err != nil {
		return nil, errors.Join(err, c.closeLegacySSE())
	}
	assert.That(c.messageURL != "", "legacy SSE message URL must not be empty")
	return c, nil
}

func openSSEStream(
	streamCtx context.Context,
	hc *http.Client,
	sseURL string,
	headers map[string]string,
) (string, io.ReadCloser, *bufio.Reader, error) {
	assert.That(streamCtx != nil, "stream context must not be nil")
	assert.That(hc != nil, "HTTP client must not be nil")
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, sseURL, http.NoBody)
	if err != nil {
		return "", nil, nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	applyHeaders(req, headers)
	resp, err := hc.Do(req)
	if err != nil {
		return "", nil, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := readSnippet(resp.Body)
		closeErr := resp.Body.Close()
		statusErr := fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, snippet)
		return "", nil, nil, errors.Join(statusErr, closeErr)
	}
	reader := bufio.NewReader(resp.Body)
	endpoint, err := readSSEEndpoint(reader, sseURL)
	if err != nil {
		closeErr := resp.Body.Close()
		return "", nil, nil, errors.Join(err, closeErr)
	}
	assert.That(endpoint != "", "SSE endpoint must not be empty")
	return endpoint, resp.Body, reader, nil
}

func readSSEEndpoint(r *bufio.Reader, base string) (string, error) {
	assert.That(r != nil, "SSE reader must not be nil")
	assert.That(maxSSEEndpointLines > 0, "maxSSEEndpointLines must be positive")
	for range maxSSEEndpointLines {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		candidate := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if candidate == "" {
			continue
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint URL: %w", err)
		}
		if !u.IsAbs() {
			b, err := url.Parse(base)
			if err != nil {
				return "", err
			}
			candidate = b.ResolveReference(u).String()
		}
		assert.That(candidate != "", "resolved SSE endpoint must not be empty")
		return candidate, nil
	}
	return "", fmt.Errorf("mcp sse endpoint: exceeded %d lines without endpoint", maxSSEEndpointLines)
}

func (c *Client) readLegacySSE(ctx context.Context, r *bufio.Reader) {
	assert.That(c != nil && ctx != nil, "client and stream context must not be nil")
	assert.That(r != nil, "SSE reader must not be nil")
	defer close(c.streamDone)
	for ctx.Err() == nil {
		line, err := r.ReadString('\n')
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				select {
				case c.streamErr <- err:
				default:
				}
			}
			return
		}
		c.dispatchLegacySSELine(line)
	}
}

func (c *Client) dispatchLegacySSELine(line string) {
	assert.That(c != nil, "client must not be nil")
	trimmed := strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(trimmed, "data:") {
		return
	}
	var response rpcResponse
	payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
	if err := json.Unmarshal([]byte(payload), &response); err != nil || response.ID == 0 {
		return
	}
	assert.That(response.ID != 0, "dispatched response ID must be non-zero")
	c.pendingMu.Lock()
	ch := c.pending[response.ID]
	delete(c.pending, response.ID)
	c.pendingMu.Unlock()
	if ch != nil {
		ch <- &response
	}
}

func (c *Client) initialize(ctx context.Context) error {
	assert.That(c != nil, "client must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	version := c.protocol
	if version == "" {
		version = protocolVersion
	}
	if _, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "lantern", "version": "0.2"},
	}); err != nil {
		return err
	}
	return c.notify(ctx, "notifications/initialized", map[string]any{})
}

// Tools lists the server tools and adapts them to CoreTools.
func (c *Client) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	assert.That(c != nil, "client must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []remoteTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(res.Tools))
	for _, rt := range res.Tools {
		out = append(out, c.wrap(rt))
	}
	assert.That(len(out) == len(res.Tools), "wrapped tool count must match server list")
	return out, nil
}

type remoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (c *Client) wrap(rt remoteTool) actool.CoreTool {
	assert.That(c != nil, "client must not be nil")
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := ToolName(c.server, rt.Name)
	assert.That(full != "", "wrapped tool name must not be empty")
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			assert.That(full != "", "permission prompt tool name must not be empty")
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			assert.That(ctx != nil, "tool execution context must not be nil")
			return c.runWrappedTool(ctx, rt.Name, in, tc), nil
		},
	})
}

func (c *Client) runWrappedTool(ctx context.Context, name string, in json.RawMessage, tc *actool.ToolContext) actool.Result {
	assert.That(c != nil, "client must not be nil")
	assert.That(name != "", "remote tool name must not be empty")
	var args any
	if len(bytes.TrimSpace(in)) > 0 {
		if err := json.Unmarshal(in, &args); err != nil {
			return actool.Errorf("Error: invalid arguments: " + err.Error())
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
	var text strings.Builder
	for _, blk := range res.Content {
		text.WriteString(blk.Text)
	}
	// Capture enforces MaxOutputChars (default 30000) on long output.
	// When ToolOutputDir has a path, Capture spills full text to disk and returns a head pointer.
	return actool.Result{
		Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text.String()))},
		IsError: res.IsError,
	}
}

// Call invokes one tool and returns the joined text of its content blocks.
// ScopeSentry answers with one JSON text block.
// Unlike Tools(), Call bypasses the agent AskUser layer for backend batch jobs.
func (c *Client) Call(ctx context.Context, tool string, args any) (string, error) {
	assert.That(c != nil, "client must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": tool, "arguments": args})
	if err != nil {
		return "", err
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("bad MCP response: %w", err)
	}
	var text strings.Builder
	for _, blk := range res.Content {
		text.WriteString(blk.Text)
	}
	if res.IsError {
		return text.String(), fmt.Errorf("mcp tool %q error: %s", tool, text.String())
	}
	return text.String(), nil
}

// Close ends the MCP session on a best-effort basis with HTTP DELETE.
// Servers that do not track sessions ignore this request.
func (c *Client) Close() error {
	assert.That(c != nil, "client must not be nil")
	if c.legacySSE {
		return c.closeLegacySSE()
	}
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid == "" {
		return nil
	}
	assert.That(c.http != nil, "HTTP client must not be nil")
	c.deleteSession(sid)
	return nil
}

func (c *Client) closeLegacySSE() error {
	assert.That(c != nil && c.legacySSE, "client must use legacy SSE")
	if c.streamCancel != nil {
		c.streamCancel()
	}
	var closeErr error
	if c.streamBody != nil {
		closeErr = c.streamBody.Close()
	}
	assert.That(c.streamDone != nil, "streamDone channel must not be nil")
	select {
	case <-c.streamDone:
	case <-time.After(time.Second):
	}
	return closeErr
}

func (c *Client) deleteSession(sid string) {
	assert.That(c != nil && c.http != nil, "client must be initialized")
	assert.That(sid != "", "session ID must not be empty")
	ctx, cancel := context.WithTimeout(context.Background(), closeSessionTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, http.NoBody)
	if err != nil {
		return
	}
	req.Header.Set("Mcp-Session-Id", sid)
	applyHeaders(req, c.headers)
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	if cerr := resp.Body.Close(); cerr != nil {
		return
	}
}

// --- JSON-RPC over Streamable HTTP ---

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	assert.That(c != nil, "client must not be nil")
	assert.That(method != "", "RPC method must not be empty")
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.mu.Unlock()
	assert.That(id > 0, "RPC request ID must be positive")
	resp, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}, true)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("mcp: empty response for %s", method)
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	return resp.Result, nil
}

func (c *Client) notify(ctx context.Context, method string, params any) error {
	assert.That(c != nil, "client must not be nil")
	assert.That(method != "", "RPC notify method must not be empty")
	_, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", Method: method, Params: params}, false)
	return err
}

// roundTrip sends one JSON-RPC frame over HTTP POST.
// When expectResp is false, the server replies 202 Accepted with no body.
// Otherwise this method reads the reply from JSON or an SSE stream.
func (c *Client) roundTrip(ctx context.Context, body rpcRequest, expectResp bool) (out *rpcResponse, retErr error) {
	assert.That(c != nil, "client must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	if c.legacySSE {
		return c.legacyRoundTrip(ctx, body, expectResp)
	}
	req, sid, err := c.buildStreamableRequest(ctx, body)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()
	c.captureSessionID(sid, resp)
	return decodeStreamableResponse(resp, body.ID, expectResp)
}

func (c *Client) buildStreamableRequest(ctx context.Context, body rpcRequest) (*http.Request, string, error) {
	assert.That(c != nil, "client must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	data, err := json.Marshal(body)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	version := c.protocol
	if version == "" {
		version = protocolVersion
	}
	req.Header.Set("MCP-Protocol-Version", version)
	applyHeaders(req, c.headers)
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	assert.That(req.Method == http.MethodPost, "streamable request must use POST")
	return req, sid, nil
}

func (c *Client) captureSessionID(sid string, resp *http.Response) {
	assert.That(c != nil, "client must not be nil")
	assert.That(resp != nil, "HTTP response must not be nil")
	if sid != "" {
		return
	}
	if got := resp.Header.Get("Mcp-Session-Id"); got != "" {
		c.mu.Lock()
		c.sessionID = got
		c.mu.Unlock()
	}
}

func decodeStreamableResponse(resp *http.Response, wantID int, expectResp bool) (*rpcResponse, error) {
	assert.That(resp != nil && resp.Body != nil, "HTTP response and body must not be nil")
	assert.That(maxMCPResponseBytes > 0, "maxMCPResponseBytes must be positive")
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if !expectResp {
		return nil, nil // one-way message has no JSON-RPC reply body
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return parseSSE(resp.Body, wantID)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxMCPResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mcp: read json response: %w", err)
	}
	if len(rawBody) > maxMCPResponseBytes {
		return nil, fmt.Errorf("mcp: response body exceeds %d bytes limit", maxMCPResponseBytes)
	}
	var out rpcResponse
	if err := json.Unmarshal(rawBody, &out); err != nil {
		return nil, fmt.Errorf("mcp: decode json response: %w", err)
	}
	return &out, nil
}

// legacyRoundTrip posts to the endpoint announced by GET /sse.
// The HTTP POST acknowledges receipt, and the SSE stream delivers the JSON-RPC response.
func (c *Client) legacyRoundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	assert.That(c != nil && c.legacySSE, "client must use legacy SSE")
	assert.That(ctx != nil, "context must not be nil")
	// Lock calls in sequence so this client stays deterministic while the SSE reader handles async frames.
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()

	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var responseCh chan *rpcResponse
	if expectResp {
		responseCh = make(chan *rpcResponse, 1)
		c.pendingMu.Lock()
		c.pending[body.ID] = responseCh
		c.pendingMu.Unlock()
		defer func() {
			c.pendingMu.Lock()
			delete(c.pending, body.ID)
			c.pendingMu.Unlock()
		}()
	}
	if err := c.postLegacyMessage(ctx, data); err != nil {
		return nil, err
	}
	if !expectResp {
		return nil, nil
	}
	select {
	case response := <-responseCh:
		return response, nil
	case err := <-c.streamErr:
		return nil, fmt.Errorf("mcp sse stream: %w", err)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) postLegacyMessage(ctx context.Context, data []byte) (retErr error) {
	assert.That(c != nil && c.http != nil, "client must be initialized")
	assert.That(c.messageURL != "", "legacy message URL must not be empty")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.messageURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	applyHeaders(req, c.headers)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	return nil
}

// parseSSE reads an SSE stream and returns the first JSON-RPC response with ID wantID.
// The parser skips server-to-client requests and one-way events.
func parseSSE(r io.Reader, wantID int) (*rpcResponse, error) {
	assert.That(r != nil, "SSE reader must not be nil")
	assert.That(maxMCPResponseBytes > 0, "maxMCPResponseBytes must be positive")
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxMCPResponseBytes)
	var dataBuf strings.Builder
	for sc.Scan() {
		line := sc.Text()
		if line == "" { // event boundary
			if resp, ok := flushSSEFrame(&dataBuf, wantID); ok {
				return resp, nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataBuf.WriteString(strings.TrimSpace(line[len("data:"):]))
		}
	}
	if resp, ok := flushSSEFrame(&dataBuf, wantID); ok {
		return resp, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("mcp: no matching response in event stream")
}

func flushSSEFrame(dataBuf *strings.Builder, wantID int) (*rpcResponse, bool) {
	assert.That(dataBuf != nil, "SSE data buffer must not be nil")
	if dataBuf.Len() == 0 {
		return nil, false
	}
	payload := dataBuf.String()
	dataBuf.Reset()
	var out rpcResponse
	if err := json.Unmarshal([]byte(payload), &out); err != nil {
		return nil, false
	}
	if out.ID != wantID {
		return nil, false
	}
	assert.That(out.ID == wantID, "matched SSE response must carry wantID")
	return &out, true
}

func readSnippet(r io.Reader) string {
	assert.That(r != nil, "snippet reader must not be nil")
	b, err := io.ReadAll(io.LimitReader(r, maxSnippetBytes))
	if err != nil && len(b) == 0 {
		return ""
	}
	out := strings.TrimSpace(string(b))
	assert.That(len(out) <= maxSnippetBytes, "snippet length exceeds cap")
	return out
}
