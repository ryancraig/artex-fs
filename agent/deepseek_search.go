package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

const deepSeekToolsURL = "https://api.deepseek.com/v1/tools/"

func deepSeekTools(opts WebSearchOpts) []actool.CoreTool {
	if !opts.Enabled || opts.Backend != "deepseek" {
		return nil
	}
	key := strings.TrimSpace(opts.DeepSeekAPIKey)
	if key == "" {
		return nil
	}
	client, err := newDeepSeekClient(opts.Proxy)
	if err != nil {
		return nil
	}
	tools := []actool.CoreTool{
		deepSeekTool("deepseek_search", "Search the web with DeepSeek and return ranked titles, URLs, and snippets.", "search", key, client, map[string]any{
			"query": map[string]any{"type": "string", "description": "Search query"},
			"count": map[string]any{"type": "integer", "description": "Maximum results (1-10)"},
		}, "query"),
		deepSeekTool("deepseek_fetch", "Fetch a web page with DeepSeek and return its extracted content.", "fetch", key, client, map[string]any{
			"url": map[string]any{"type": "string", "description": "Page URL to fetch"},
		}, "url"),
	}
	assert.That(len(tools) == 2, "DeepSeek backend must expose search and fetch tools")
	assert.That(client != nil, "DeepSeek HTTP client must not be nil")
	return tools
}

func newDeepSeekClient(proxy string) (*http.Client, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	trimmed := strings.TrimSpace(proxy)
	if trimmed != "" {
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return nil, fmt.Errorf("invalid search proxy URL")
		}
		client.Transport = &http.Transport{Proxy: http.ProxyURL(parsed)}
	}
	assert.That(client.Timeout == 30*time.Second, "DeepSeek HTTP timeout must be 30s")
	assert.That(trimmed == "" || client.Transport != nil, "proxy URL must configure transport")
	return client, nil
}

// DeepSeekSearchProbe checks DeepSeek search connectivity and returns the hit count.
func DeepSeekSearchProbe(ctx context.Context, key, proxy, query string, count int) (n int, err error) {
	assert.That(ctx != nil, "context must not be nil")
	trimmedKey := strings.TrimSpace(key)
	if trimmedKey == "" {
		return 0, fmt.Errorf("DeepSeek Search API Key is required")
	}
	client, err := newDeepSeekClient(proxy)
	if err != nil {
		return 0, err
	}
	body, err := json.Marshal(map[string]any{"query": query, "count": count})
	if err != nil {
		return 0, fmt.Errorf("encode DeepSeek probe payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, deepSeekToolsURL+"search", strings.NewReader(string(body)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+trimmedKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return parseDeepSeekProbeResponse(resp)
}

func parseDeepSeekProbeResponse(resp *http.Response) (int, error) {
	assert.That(resp != nil, "HTTP response must not be nil")
	assert.That(resp.Body != nil, "HTTP response body must not be nil")
	var result map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&result); err != nil {
		return 0, fmt.Errorf("DeepSeek returned invalid JSON: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("DeepSeek search returned HTTP %d: %s", resp.StatusCode, string(result["error"]))
	}
	for _, field := range []string{"results", "data", "items"} {
		var items []json.RawMessage
		if json.Unmarshal(result[field], &items) == nil && len(items) > 0 {
			assert.That(len(items) > 0, "result item count must be positive")
			return len(items), nil
		}
	}
	return 0, fmt.Errorf("DeepSeek search response did not contain results")
}

func deepSeekTool(name, description, endpoint, key string, client *http.Client, properties map[string]any, required string) actool.CoreTool {
	assert.That(name != "", "DeepSeek tool name must not be empty")
	assert.That(endpoint != "", "DeepSeek endpoint must not be empty")
	assert.That(client != nil, "DeepSeek HTTP client must not be nil")
	tool := actool.Build(actool.Spec{
		Name: name, Description: description,
		Schema:   map[string]any{"type": "object", "properties": properties, "required": []any{required}},
		ReadOnly: func(json.RawMessage) bool { return true }, Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return runDeepSeekTool(ctx, endpoint, key, client, input)
		},
	})
	assert.That(tool != nil, "built DeepSeek tool must not be nil")
	return tool
}

func runDeepSeekTool(ctx context.Context, endpoint, key string, client *http.Client, input json.RawMessage) (actool.Result, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(client != nil, "DeepSeek HTTP client must not be nil")
	var args map[string]any
	if err := json.Unmarshal(input, &args); err != nil {
		return actool.Errorf("invalid input"), nil
	}
	body, err := json.Marshal(args)
	if err != nil {
		return actool.Errorf("invalid input"), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, deepSeekToolsURL+endpoint, strings.NewReader(string(body)))
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return actool.Errorf("DeepSeek " + endpoint + " failed: " + err.Error()), nil
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("[deepseek] close response body: %v", closeErr)
		}
	}()
	var result json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&result); err != nil {
		return actool.Errorf("DeepSeek returned invalid JSON"), nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return actool.Errorf(fmt.Sprintf("DeepSeek %s returned HTTP %d: %s", endpoint, resp.StatusCode, string(result))), nil
	}
	assert.That(resp.StatusCode >= 200, "successful status must be at least 200")
	assert.That(resp.StatusCode < 300, "successful status must be below 300")
	return actool.Text(string(result)), nil
}
