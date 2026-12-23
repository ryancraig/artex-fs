package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTargetHTTPIdentityOverrides(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	for _, route := range []string{"custom", "repeater"} {
		for _, tc := range []struct {
			name, env, want string
			headers         map[string]string
		}{
			{name: "default"},
			{name: "environment", env: "Captured-UA/1.0", want: "Captured-UA/1.0"},
			{name: "override", env: "Environment-UA/1.0", want: "Explicit-UA/1.0", headers: map[string]string{"user-agent": "Explicit-UA/1.0"}},
			{name: "explicit-empty", env: "Environment-UA/1.0", headers: map[string]string{"User-Agent": ""}},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				t.Setenv("LANTERN_HTTP_USER_AGENT", tc.env)
				server := httptest.NewServer(httpIdentityCheckHandler(t, tc.name, tc.want))
				defer server.Close()
				payload := map[string]any{"url": server.URL, "headers": tc.headers, "use_recording_proxy": false}
				sendHTTPIdentityRequest(t, route, payload)
			})
		}
	}
}

// httpIdentityCheckHandler returns a handler that checks the User-Agent of
// each request for the case name.
func httpIdentityCheckHandler(t *testing.T, name, want string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.UserAgent(); name == "default" && !strings.HasPrefix(got, "Lantern/") {
			t.Errorf("Lantern identity missing: %q", got)
		} else if name != "default" && got != want {
			t.Errorf("User-Agent = %q, want %q", got, want)
		}
		if _, present := r.Header["User-Agent"]; name == "explicit-empty" && present {
			t.Error("empty User-Agent present on wire")
		}
		writeTestBody(t, w, "ok")
	})
}

// sendHTTPIdentityRequest sends payload through the custom HTTP tool or
// through the repeater, as route tells.
func sendHTTPIdentityRequest(t *testing.T, route string, payload map[string]any) {
	t.Helper()
	if route == "custom" {
		raw := mustMarshal(t, payload)
		result, err := (&Server{}).runHTTPTool(context.Background(), raw, nil, nil)
		if err != nil || result.IsError {
			t.Fatalf("custom tool: %v %+v", err, result)
		}
		return
	}
	status, result, body := repeaterTestSend(t, &Server{}, payload)
	if status != http.StatusOK || result.Status != http.StatusOK {
		t.Fatalf("repeater: %d %s", status, body)
	}
}
