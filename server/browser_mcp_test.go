package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
)

func TestEnsureBrowserMCPArgs(t *testing.T) {
	got := ensureBrowserMCPArgs([]string{"@playwright/mcp", "--headless"}, true)
	want := []string{"@playwright/mcp", "--headless", "--browser", "chromium", "--no-sandbox", "--ignore-https-errors", "--isolated"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ensureBrowserMCPArgs(default) = %v, want %v", got, want)
	}

	// Idempotent on second call.
	if again := ensureBrowserMCPArgs(got, true); !reflect.DeepEqual(again, want) {
		t.Fatalf("ensureBrowserMCPArgs not idempotent: %v", again)
	}

	// The function removes --user-data-dir when it adds --isolated, and keeps an explicit --browser.
	custom := ensureBrowserMCPArgs([]string{"@playwright/mcp", "--browser", "firefox", "--user-data-dir", "/tmp/p", "--user-data-dir=/tmp/q"}, true)
	for _, arg := range custom {
		if strings.HasPrefix(arg, "--user-data-dir") || arg == "/tmp/p" {
			t.Fatalf("stale user-data-dir remained: %v", custom)
		}
		if arg == "chromium" {
			t.Fatalf("explicit --browser firefox was overwritten: %v", custom)
		}
	}
	if !contains(custom, "--isolated") || !contains(custom, "--ignore-https-errors") || !contains(custom, "--no-sandbox") {
		t.Fatalf("missing required flags: %v", custom)
	}
}

type stubPathLookup struct {
	bins map[string]string
}

func (s stubPathLookup) LookPath(file string) (string, error) {
	if path, ok := s.bins[file]; ok {
		return path, nil
	}
	return "", errors.New("not found")
}

func TestResolveStdioMCPCommand(t *testing.T) {
	found := stubPathLookup{bins: map[string]string{"playwright-mcp": "/usr/local/bin/playwright-mcp"}}
	cmd, args := resolveStdioMCPCommandWith("npx", []string{"-y", "@playwright/mcp", "--browser", "chromium", "--headless"}, found)
	if cmd != "/usr/local/bin/playwright-mcp" || !reflect.DeepEqual(args, []string{"--browser", "chromium", "--headless"}) {
		t.Fatalf("container path: got (%q, %v)", cmd, args)
	}

	missing := stubPathLookup{}
	cmd, args = resolveStdioMCPCommandWith("npx", []string{"@playwright/mcp", "--browser", "chromium"}, missing)
	// Without a local binary, the command stays unchanged so npx does not add -y.
	if cmd != "npx" || !reflect.DeepEqual(args, []string{"@playwright/mcp", "--browser", "chromium"}) {
		t.Fatalf("npx fallback: got (%q, %v)", cmd, args)
	}

	// Unrelated npx packages pass through with no change.
	cmd, args = resolveStdioMCPCommandWith("npx", []string{"some-other-mcp", "--flag"}, missing)
	if cmd != "npx" || !reflect.DeepEqual(args, []string{"some-other-mcp", "--flag"}) {
		t.Fatalf("other npx package modified: got (%q, %v)", cmd, args)
	}
}

func TestStdioMCPClientUsesWorkingDirectoryAndCapturesStderr(t *testing.T) {
	workDir := t.TempDir()
	script := filepath.Join(t.TempDir(), "fake-mcp.sh")
	body := `#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"fake","version":"1"}}}\n'
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"browser_take_screenshot","description":"save shot","inputSchema":{"type":"object"}}]}}\n'
      ;;
    *'"method":"tools/call"'*)
      mkdir -p findings/screenshots
      printf 'png-bytes' > findings/screenshots/finding-7-step-1.png
      printf '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"saved in %s"}]}}\n' "$(pwd)"
      ;;
  esac
done
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil { //nolint:gosec // G306: the test runs this script, so it needs the exec bit
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cl, err := newStdioMCPClient(ctx, "browser", workDir, script, nil)
	if err != nil {
		t.Fatalf("newStdioMCPClient: %v", err)
	}
	defer g2Close(t, "stdio MCP client", cl)

	tools, err := cl.Tools(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name() != "mcp__browser__browser_take_screenshot" {
		t.Fatalf("tools = %v, err = %v", tools, err)
	}
	res, err := tools[0].Call(ctx, json.RawMessage(`{"filename":"findings/screenshots/finding-7-step-1.png"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("tool call failed: res=%+v err=%v", res, err)
	}
	shotPath := filepath.Join(workDir, "findings", "screenshots", "finding-7-step-1.png")
	data, err := g2ReadFile(shotPath)
	if err != nil || string(data) != "png-bytes" {
		t.Fatalf("screenshot not written in workDir (%s): data=%q err=%v", shotPath, string(data), err)
	}

	// When a stdio MCP crashes before the handshake, the error must show its stderr.
	failScript := filepath.Join(t.TempDir(), "fail-mcp.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho 'boom: chrome missing' >&2\nexit 1\n"), 0o700); err != nil { //nolint:gosec // G306: the test runs this script, so it needs the exec bit
		t.Fatal(err)
	}
	if _, err := newStdioMCPClient(ctx, "browser", workDir, failScript, nil); err == nil || !strings.Contains(err.Error(), "boom: chrome missing") {
		t.Fatalf("expected stderr in error, got: %v", err)
	}
}

func TestDefaultEnabledSettingsAndScreenshotTimestampHeader(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg

	keys := []string{
		settingBrowserScreenshot,
		settingScreenshotTimestamp,
		settingAgentTrafficBinding,
		db.SettingTaskIntelligence,
	}
	for _, k := range keys {
		if _, err := pg.ExecContext(t.Context(), `DELETE FROM settings WHERE key=$1`, k); err != nil {
			t.Fatal(err)
		}
		key := k
		t.Cleanup(func() { g2CleanupExec(t, pg, `DELETE FROM settings WHERE key=$1`, key) })
	}

	// Browser screenshots enable the unsandboxed browser MCP, so they stay off
	// until an operator opts in; the other evidence settings default to on.
	payload := s.settingsPayload()
	for _, k := range keys {
		want := k != settingBrowserScreenshot
		if payload[k] != want {
			t.Fatalf("expected %s to default to %v, got %v", k, want, payload[k])
		}
	}

	// With no value for task_intelligence_enabled (default true), a request to enable credential_agent_enabled must succeed.
	t.Cleanup(func() {
		g2CleanupExec(t, pg, `DELETE FROM settings WHERE key IN ($1,$2,$3)`, db.SettingTaskIntelligence, db.SettingCredentialAgent, db.SettingCredentialTraffic)
	})
	if r := request("PUT", "/api/settings", `{"credential_agent_enabled":true}`); r.Code != 200 {
		t.Fatalf("enabling credential_agent_enabled under default task_intelligence_enabled failed: %d %s", r.Code, r.Body.String())
	}

	// Archived screenshot under tasks/<id>/findings/screenshots/ previews with timestamp header by default.
	shot := filepath.Join(s.m.dir, "tasks", "99", "findings", "screenshots", "finding-99-step-1.png")
	if err := os.MkdirAll(filepath.Dir(shot), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shot, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := newTestRequest(t, http.MethodGet, "/api/workspace/preview?path=findings/screenshots/finding-99-step-1.png", http.NoBody)
	s.wsPreview(rec, req)
	if rec.Code != 200 {
		t.Fatalf("wsPreview status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Report-Screenshot-Timestamp") == "" {
		t.Fatal("expected X-Report-Screenshot-Timestamp header when setting is unset (default true)")
	}
}
