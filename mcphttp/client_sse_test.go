package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeLegacySSEServer struct {
	mu       sync.Mutex
	baseURL  string
	stream   http.ResponseWriter
	sessions map[string]bool
	messages chan []byte
}

func newFakeLegacySSEServer() *fakeLegacySSEServer {
	return &fakeLegacySSEServer{
		sessions: make(map[string]bool),
		messages: make(chan []byte, 8),
	}
}

func (s *fakeLegacySSEServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/sse":
		s.handleSSE(w, r)
	case "/message":
		s.handleMessage(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *fakeLegacySSEServer) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	const id = "test-session"
	s.mu.Lock()
	s.sessions[id] = true
	s.stream = w
	baseURL := s.baseURL
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	if _, err := fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=%s\n\n", baseURL, id); err != nil {
		return
	}
	flusher.Flush()
	for {
		select {
		case payload := <-s.messages:
			if _, err := fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (s *fakeLegacySSEServer) handleMessage(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	knownSession := s.sessions["test-session"]
	s.mu.Unlock()
	if r.URL.Query().Get("sessionId") != "test-session" || !knownSession {
		http.Error(w, "unknown session", http.StatusBadRequest)
		return
	}
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	if req.ID == 0 {
		return
	}
	resultJSON, err := json.Marshal(fakeLegacyResult(req.Method))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	payload, err := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	streamReady := s.stream != nil
	s.mu.Unlock()
	if streamReady {
		s.messages <- payload
	}
}

func fakeLegacyResult(method string) any {
	switch method {
	case "initialize":
		return map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "test", "version": "1"},
		}
	case "tools/list":
		return map[string]any{
			"tools": []any{
				map[string]any{
					"name":        "echo",
					"description": "echo input",
					"inputSchema": map[string]any{"type": "object"},
				},
			},
		}
	case "tools/call":
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
	default:
		return map[string]any{}
	}
}

func TestLegacySSEClientDiscoverAndCall(t *testing.T) {
	handler := newFakeLegacySSEServer()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	handler.mu.Lock()
	handler.baseURL = srv.URL
	handler.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization ": "Bearer test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := c.Close(); cerr != nil {
			t.Errorf("close client: %v", cerr)
		}
	}()
	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !strings.Contains(tools[0].Name(), "echo") {
		t.Fatalf("unexpected tools: %#v", tools)
	}
	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "ok" {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}
