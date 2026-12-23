package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// enableGateForTest turns on the Basic Auth gate of s and returns the
// cookies of the answer.
func enableGateForTest(t *testing.T, s *Server) []*http.Cookie {
	t.Helper()
	w := saveBasicAuthForTest(s, `{"enabled":true,"username":"entry","password":"test-pass"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("enable gate: %d %s", w.Code, w.Body.String())
	}
	return w.Result().Cookies()
}

// healthRequest returns a health request with the credentials of auth.
func healthRequest(t *testing.T, s *Server, method, auth string, cookie *http.Cookie) *http.Request {
	t.Helper()
	r := newTestRequest(t, method, "/api/health", http.NoBody)
	switch auth {
	case "wrong":
		r.SetBasicAuth("entry", "wrong-password")
	case "basic":
		r.SetBasicAuth("entry", "test-pass")
	case "cookie":
		r.AddCookie(cookie)
	case "jwt":
		token, err := signJWT(s.jwtKey)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

// checkHealthResponse checks the status, the headers and the body of a health
// answer.
func checkHealthResponse(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status=%d want=%d: %s", w.Code, want, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("health response must not be cached")
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if want == http.StatusUnauthorized {
		if w.Header().Get("WWW-Authenticate") != `Basic realm="Restricted", charset="UTF-8"` {
			t.Fatal("health must require Basic Auth")
		}
		for _, field := range []string{"ok", "service", "version"} {
			if _, exists := body[field]; exists {
				t.Fatalf("unauthenticated health exposed %s: %s", field, w.Body.String())
			}
		}
		return
	}
	if w.Header().Get("WWW-Authenticate") != "" || len(body) != 1 || body["ok"] != true {
		t.Fatalf("unexpected health response: %v %s", w.Header(), w.Body.String())
	}
}

func TestHealthGateAndResponse(t *testing.T) {
	for _, tc := range []struct {
		name string
		gate bool
		auth string
		want int
	}{
		{name: "gate disabled", want: http.StatusOK},
		{name: "anonymous", gate: true, want: http.StatusUnauthorized},
		{name: "wrong credentials", gate: true, auth: "wrong", want: http.StatusUnauthorized},
		{name: "valid credentials", gate: true, auth: "basic", want: http.StatusOK},
		{name: "valid gate cookie", gate: true, auth: "cookie", want: http.StatusOK},
		{name: "admin JWT only", gate: true, auth: "jwt", want: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := basicAuthTestServer(t)
			var cookie *http.Cookie
			if tc.gate {
				cookie = enableGateForTest(t, s)[0]
			}
			h := s.Handler()
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				t.Run(method, func(t *testing.T) {
					w := httptest.NewRecorder()
					h.ServeHTTP(w, healthRequest(t, s, method, tc.auth, cookie))
					checkHealthResponse(t, w, tc.want)
				})
			}
		})
	}
}

// versionAuth holds the credentials that a version request sends.
type versionAuth struct {
	basic  bool
	token  string
	cookie bool
	// gateCookie sends the gate cookie that a Basic Auth answer sets.
	gateCookie bool
}

// versionRequest returns a version request with the credentials of a.
func versionRequest(t *testing.T, s *Server, a versionAuth, gateCookies []*http.Cookie) *http.Request {
	t.Helper()
	r := newTestRequest(t, http.MethodGet, "/api/version", http.NoBody)
	if a.gateCookie {
		for _, c := range gateCookies {
			r.AddCookie(c)
		}
	}
	if a.basic {
		r.SetBasicAuth("entry", "test-pass")
	}
	token := a.token
	if token == "valid" {
		var err error
		token, err = signJWT(s.jwtKey)
		if err != nil {
			t.Fatal(err)
		}
	}
	if token != "" {
		if a.cookie {
			r.AddCookie(&http.Cookie{Name: "lantern_token", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		} else {
			r.Header.Set("Authorization", "Bearer "+token)
		}
	}
	return r
}

// checkVersionResponse checks the status, the body and the cache header of a
// version answer.
func checkVersionResponse(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status=%d want=%d: %s", w.Code, want, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if want != http.StatusOK {
		if _, ok := body["version"]; ok {
			t.Fatalf("unauthorized request exposed version: %s", w.Body.String())
		}
		return
	}
	if len(body) != 1 || body["version"] != defaultBuildVersion {
		t.Fatalf("unexpected authenticated version: %s", w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("version response must not be cached")
	}
}

func TestVersionRequiresAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name string
		gate bool
		auth versionAuth
		want int
	}{
		{name: "anonymous", want: http.StatusUnauthorized},
		{name: "invalid JWT", auth: versionAuth{token: "invalid"}, want: http.StatusUnauthorized},
		{name: "valid JWT", auth: versionAuth{token: "valid"}, want: http.StatusOK},
		{name: "valid JWT cookie", auth: versionAuth{token: "valid", cookie: true}, want: http.StatusUnauthorized},
		{name: "gate anonymous", gate: true, want: http.StatusUnauthorized},
		{name: "gate Basic Auth only", gate: true, auth: versionAuth{basic: true}, want: http.StatusUnauthorized},
		{name: "gate JWT only", gate: true, auth: versionAuth{token: "valid"}, want: http.StatusUnauthorized},
		{name: "gate invalid JWT", gate: true, auth: versionAuth{basic: true, token: "invalid"}, want: http.StatusUnauthorized},
		{name: "gate Basic Auth and JWT cookie", gate: true, auth: versionAuth{basic: true, token: "valid", cookie: true}, want: http.StatusUnauthorized},
		{name: "gate cookie and JWT", gate: true, auth: versionAuth{gateCookie: true, token: "valid"}, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := basicAuthTestServer(t)
			var gateCookies []*http.Cookie
			if tc.gate {
				gateCookies = enableGateForTest(t, s)
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, versionRequest(t, s, tc.auth, gateCookies))
			checkVersionResponse(t, w, tc.want)
		})
	}
}
