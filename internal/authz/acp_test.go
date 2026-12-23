package authz

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type signer struct {
	key *rsa.PrivateKey
	kid string
}

func newSigner(t *testing.T, kid string) signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return signer{key: key, kid: kid}
}

func (s signer) jwk() map[string]string {
	e := big.NewInt(int64(s.key.E)).Bytes()
	return map[string]string{"kty": "RSA", "kid": s.kid, "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(s.key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(e)}
}

func (s signer) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	head := enc(header) + "." + enc(claims)
	sum := sha256.Sum256([]byte(head))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return head + "." + base64.RawURLEncoding.EncodeToString(sig)
}

var testNow = time.Unix(1_800_000_000, 0) //nolint:gochecknoglobals // test clock

func goodClaims() map[string]any {
	return map[string]any{
		"iss": "https://oathkeeper.test", "sub": "alice@example.com", "aud": []string{"lantern"},
		"exp": testNow.Add(time.Minute).Unix(), "nbf": testNow.Add(-time.Minute).Unix(), "iat": testNow.Unix(),
		"jti": "j1", "act": map[string]any{"sub": "scanner-1"}, "acp_env": "dev", "acp_object": "dev:lantern/mcp",
	}
}

type jwksServer struct {
	*httptest.Server
	hits atomic.Int32
}

func newJWKS(t *testing.T, body func() any) *jwksServer {
	t.Helper()
	s := &jwksServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		if err := json.NewEncoder(w).Encode(body()); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func newTestVerifier(t *testing.T, url string) *Verifier {
	t.Helper()
	v, err := NewVerifier(url, "https://oathkeeper.test", "lantern", &http.Client{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifierAcceptsAnOathkeeperToken(t *testing.T) {
	key := newSigner(t, "k1")
	jwks := newJWKS(t, func() any { return map[string]any{"keys": []any{key.jwk()}} })
	v := newTestVerifier(t, jwks.URL)
	c, err := v.Verify(t.Context(), key.sign(t, map[string]any{"alg": "RS256", "kid": "k1"}, goodClaims()), testNow)
	if err != nil || c.Subject != "alice@example.com" || c.Act.Sub != "scanner-1" || c.Env != "dev" {
		t.Fatalf("claims=%+v err=%v", c, err)
	}
}

func TestVerifierRefusesBadTokens(t *testing.T) {
	key, other := newSigner(t, "k1"), newSigner(t, "k1")
	jwks := newJWKS(t, func() any { return map[string]any{"keys": []any{key.jwk()}} })
	v := newTestVerifier(t, jwks.URL)
	rs := map[string]any{"alg": "RS256", "kid": "k1"}
	change := func(field string, value any) string {
		c := goodClaims()
		if value == nil {
			delete(c, field)
		} else {
			c[field] = value
		}
		return key.sign(t, rs, c)
	}
	for name, token := range map[string]string{
		"empty":          "",
		"two parts":      "a.b",
		"alg none":       key.sign(t, map[string]any{"alg": "none", "kid": "k1"}, goodClaims()),
		"alg HS256":      key.sign(t, map[string]any{"alg": "HS256", "kid": "k1"}, goodClaims()),
		"no kid":         key.sign(t, map[string]any{"alg": "RS256"}, goodClaims()),
		"other key":      other.sign(t, rs, goodClaims()),
		"issuer":         change("iss", "https://evil.test"),
		"audience":       change("aud", "other"),
		"expired":        change("exp", testNow.Add(-time.Hour).Unix()),
		"no expiry":      change("exp", nil),
		"not yet valid":  change("nbf", testNow.Add(time.Hour).Unix()),
		"no subject":     change("sub", ""),
		"no agent":       change("act", nil),
		"agent with ':'": change("act", map[string]any{"sub": "a:b"}),
		"environment":    change("acp_env", "test"),
		"no object":      change("acp_object", nil),
	} {
		if _, err := v.Verify(t.Context(), token, testNow); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestVerifierReadsTheKeysAgainAtMostEach30Seconds(t *testing.T) {
	key := newSigner(t, "k1")
	jwks := newJWKS(t, func() any { return map[string]any{"keys": []any{key.jwk()}} })
	v := newTestVerifier(t, jwks.URL)
	unknown := key.sign(t, map[string]any{"alg": "RS256", "kid": "k9"}, goodClaims())
	for range 5 {
		if _, err := v.Verify(t.Context(), unknown, testNow); err == nil {
			t.Fatal("accepted an unknown key")
		}
	}
	if got := jwks.hits.Load(); got != 1 {
		t.Fatalf("read the JWKS %d times", got)
	}
	if _, err := v.Verify(t.Context(), unknown, testNow.Add(jwksRefreshMin)); err == nil || jwks.hits.Load() != 2 {
		t.Fatalf("no new read after 30 seconds: hits=%d err=%v", jwks.hits.Load(), err)
	}
}

func TestVerifierSurvivesABadJWKS(t *testing.T) {
	key := newSigner(t, "k1")
	small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // the test makes a weak key that the verifier must refuse
	if err != nil {
		t.Fatal(err)
	}
	weak := signer{key: small, kid: "k1"}
	many := make([]any, maxKeys+1)
	for i := range many {
		many[i] = key.jwk()
	}
	for name, body := range map[string]any{
		"not JSON":      "[",
		"too many keys": map[string]any{"keys": many},
		"weak key":      map[string]any{"keys": []any{weak.jwk()}},
		"bad modulus":   map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "k1", "n": "%%", "e": "AQAB"}}},
		"EC key":        map[string]any{"keys": []any{map[string]string{"kty": "EC", "kid": "k1"}}},
	} {
		jwks := newJWKS(t, func() any { return body })
		v := newTestVerifier(t, jwks.URL)
		if _, err := v.Verify(t.Context(), weak.sign(t, map[string]any{"alg": "RS256", "kid": "k1"}, goodClaims()), testNow); err == nil {
			t.Errorf("%s: accepted a token", name)
		}
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(down.Close)
	if _, err := newTestVerifier(t, down.URL).Verify(t.Context(), key.sign(t, map[string]any{"alg": "RS256", "kid": "k1"}, goodClaims()), testNow); err == nil {
		t.Error("accepted a token without a JWKS")
	}
}

// fakeKeto accepts only subject sets, as keto-cue for ACP does.
func fakeKeto(t *testing.T, allow map[string]bool, status int) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/relation-tuples/check" || q.Has("subject_id") || !q.Has("subject_set.relation") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		key := q.Get("namespace") + ":" + q.Get("object") + "#" + q.Get("relation") + "@" + q.Get("subject_set.namespace") + ":" + q.Get("subject_set.object")
		if !allow[key] {
			w.WriteHeader(http.StatusForbidden)
		}
		if err := json.NewEncoder(w).Encode(map[string]bool{"allowed": allow[key]}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func newTestACP(t *testing.T, ketoURL string) *ACP {
	t.Helper()
	a, err := NewACP(ACPConfig{JWKSURL: "http://jwks.invalid", Issuer: "i", Audience: "lantern", KetoReadURL: ketoURL})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCanInvokeAsksForTheToolOfTheAgent(t *testing.T) {
	keto := fakeKeto(t, map[string]bool{"acp/mcp_tool:dev:lantern/list_tasks#invoke@acp/agent:scanner-1": true}, 0)
	a := newTestACP(t, keto.URL)
	agent := Principal{Delegator: "alice@example.com", Actor: "scanner-1", Env: "dev", Mode: ModeACP}
	if ok, err := a.CanInvoke(t.Context(), agent, "list_tasks"); !ok || err != nil {
		t.Fatalf("allowed tool: %v %v", ok, err)
	}
	if ok, err := a.CanInvoke(t.Context(), agent, "spawn_task"); ok || err != nil {
		t.Fatalf("a refusal is a correct no, not an error: %v %v", ok, err)
	}
	prod := agent
	prod.Env = "prod"
	if ok, err := a.CanInvoke(t.Context(), prod, "list_tasks"); ok || err != nil {
		t.Fatalf("a permission of dev applies in prod: %v %v", ok, err)
	}
	for _, p := range []Principal{{Actor: "scanner-1", Env: "dev", Mode: ModeStandalone}, {Actor: "a:b", Env: "dev", Mode: ModeACP}, {Actor: "scanner-1", Mode: ModeACP}} {
		if ok, err := a.CanInvoke(t.Context(), p, "list_tasks"); ok || err == nil {
			t.Errorf("%+v: %v %v", p, ok, err)
		}
	}
}

func TestKetoFaultsAreErrors(t *testing.T) {
	agent := Principal{Actor: "scanner-1", Env: "dev", Mode: ModeACP}
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadRequest} {
		if ok, err := newTestACP(t, fakeKeto(t, nil, status).URL).CanInvoke(t.Context(), agent, "list_tasks"); ok || err == nil {
			t.Errorf("status %d: %v %v", status, ok, err)
		}
	}
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte(`{}`)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(empty.Close)
	if ok, err := newTestACP(t, empty.URL).CanInvoke(t.Context(), agent, "list_tasks"); ok || err == nil {
		t.Errorf("an answer with no allowed field: %v %v", ok, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, err := newTestACP(t, fakeKeto(t, nil, 0).URL).CanInvoke(ctx, agent, "list_tasks"); ok || err == nil {
		t.Errorf("a cancelled call: %v %v", ok, err)
	}
}

func TestNewACPRefusesABadConfiguration(t *testing.T) {
	good := ACPConfig{JWKSURL: "https://o.test/jwks", Issuer: "i", Audience: "a", KetoReadURL: "https://k.test"}
	for name, change := range map[string]func(*ACPConfig){
		"JWKS URL":   func(c *ACPConfig) { c.JWKSURL = "file:///etc/passwd" },
		"issuer":     func(c *ACPConfig) { c.Issuer = "" },
		"audience":   func(c *ACPConfig) { c.Audience = "" },
		"keto URL":   func(c *ACPConfig) { c.KetoReadURL = "" },
		"API name":   func(c *ACPConfig) { c.API = "a/b" },
		"no timeout": func(c *ACPConfig) { c.HTTPClient = &http.Client{} },
	} {
		cfg := good
		change(&cfg)
		if _, err := NewACP(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewACP(good); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(newTestACP(t, "https://k.test").api, "lantern") {
		t.Fatal("the default API name is not lantern")
	}
}
