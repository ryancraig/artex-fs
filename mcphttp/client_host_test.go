package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

type observedHostRequest struct {
	method string
	host   string
	header string
}

func newHostOverrideHandler(t *testing.T, seen *[]observedHostRequest) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		method := r.Method
		var req rpcRequest
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode request: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			method = req.Method
		}
		*seen = append(*seen, observedHostRequest{
			method: method,
			host:   r.Host,
			header: r.Header.Get("X-MCP-Test"),
		})
		writeHostOverrideResponse(t, w, method, req.ID)
	}
}

func writeHostOverrideResponse(t *testing.T, w http.ResponseWriter, method string, id int) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	var writeErr error
	switch method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "session-1")
		_, writeErr = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"test","version":"1"}}}`, id)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		_, writeErr = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, id)
	case "tools/call":
		_, writeErr = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"ok"}]}}`, id)
	}
	if writeErr != nil {
		t.Errorf("write %s response: %v", method, writeErr)
	}
}

func TestStreamableClientHostOverrideAcrossSession(t *testing.T) {
	var seen []observedHostRequest
	srv := httptest.NewServer(newHostOverrideHandler(t, &seen))
	defer srv.Close()

	c, err := New(context.Background(), "test", srv.URL, map[string]string{
		"Host":       "127.0.0.1:9876",
		"X-MCP-Test": "header-preserved",
	}, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := c.Tools(context.Background()); err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if got, err := c.Call(context.Background(), "echo", map[string]any{}); err != nil || got != "ok" {
		t.Fatalf("tools/call = %q, %v", got, err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	wantMethods := []string{"initialize", "notifications/initialized", "tools/list", "tools/call", http.MethodDelete}
	if len(seen) != len(wantMethods) {
		t.Fatalf("requests = %+v, want %d methods", seen, len(wantMethods))
	}
	for i, want := range wantMethods {
		if seen[i].method != want {
			t.Errorf("request %d method = %q, want %q", i, seen[i].method, want)
		}
		if seen[i].host != "127.0.0.1:9876" {
			t.Errorf("%s Host = %q, want override", seen[i].method, seen[i].host)
		}
		if seen[i].header != "header-preserved" {
			t.Errorf("%s X-MCP-Test = %q", seen[i].method, seen[i].header)
		}
	}
}
