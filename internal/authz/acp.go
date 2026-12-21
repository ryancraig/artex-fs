package authz

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxJWKSBytes      = 256 << 10
	maxJWKSKeys       = 64
	maxKetoBodyBytes  = 64 << 10
	defaultJWKSTTL    = 5 * time.Minute
	defaultACPTimeout = 5 * time.Second
)

// ACPConfig configures Oathkeeper JWT checks and keto-cue permission queries.
type ACPConfig struct {
	JWKSURL     string
	Issuer      string
	Audience    string
	KetoReadURL string
	Namespace   string
	HTTPClient  *http.Client
	JWKSTTL     time.Duration
}

type jwkDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type acpClaims struct {
	jwt.RegisteredClaims
	SessionID string `json:"sid,omitempty"`
	Act       *struct {
		Sub string `json:"sub"`
	} `json:"act,omitempty"`
}

// ACPAdapter checks Oathkeeper JWTs and keto-cue dual-principal permissions.
type ACPAdapter struct {
	cfg    ACPConfig
	client *http.Client

	mu       sync.Mutex
	keys     map[string]crypto.PublicKey
	loadedAt time.Time
}

// NewACPAdapter checks cfg and returns an ACPAdapter.
func NewACPAdapter(cfg ACPConfig) (*ACPAdapter, error) {
	if strings.TrimSpace(cfg.JWKSURL) == "" {
		return nil, fmt.Errorf("acp: JWKSURL is required")
	}
	if strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.Audience) == "" {
		return nil, fmt.Errorf("acp: Issuer and Audience are required")
	}
	if strings.TrimSpace(cfg.KetoReadURL) == "" {
		return nil, fmt.Errorf("acp: KetoReadURL is required")
	}
	if strings.TrimSpace(cfg.Namespace) == "" {
		cfg.Namespace = "lantern_target"
	}
	if cfg.JWKSTTL <= 0 {
		cfg.JWKSTTL = defaultJWKSTTL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultACPTimeout}
	}
	assert.That(client != nil, "ACP HTTP client must not be nil")
	assert.That(cfg.Namespace != "", "ACP namespace must not be empty")
	return &ACPAdapter{cfg: cfg, client: client, keys: map[string]crypto.PublicKey{}}, nil
}

// Authenticate checks an Oathkeeper JWT and returns the human and agent Principal.
func (a *ACPAdapter) Authenticate(ctx context.Context, bearer string) (Principal, error) {
	assert.That(a != nil && a.client != nil, "ACPAdapter must be initialized")
	assert.That(ctx != nil, "context must not be nil")
	tokenStr := strings.TrimSpace(bearer)
	if tokenStr == "" {
		return Principal{}, fmt.Errorf("acp: empty bearer token")
	}
	keys, err := a.loadKeys(ctx)
	if err != nil {
		return Principal{}, err
	}
	claims := &acpClaims{}
	parsed, err := jwt.ParseWithClaims(
		tokenStr,
		claims,
		func(tok *jwt.Token) (any, error) {
			return selectJWK(tok, keys)
		},
		jwt.WithValidMethods([]string{"RS256", "ES256", "EdDSA"}),
		jwt.WithIssuer(a.cfg.Issuer),
		jwt.WithAudience(a.cfg.Audience),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !parsed.Valid {
		return Principal{}, fmt.Errorf("acp: invalid token: %w", err)
	}
	return principalFromClaims(claims)
}

func principalFromClaims(claims *acpClaims) (Principal, error) {
	assert.That(claims != nil, "claims must not be nil")
	delegator := strings.TrimSpace(claims.Subject)
	if delegator == "" {
		return Principal{}, fmt.Errorf("acp: token missing subject")
	}
	actor := ""
	if claims.Act != nil {
		actor = strings.TrimSpace(claims.Act.Sub)
	}
	sid := strings.TrimSpace(claims.SessionID)
	if sid == "" {
		sid = strings.TrimSpace(claims.ID)
	}
	assert.That(delegator != "", "delegator must not be empty")
	return Principal{
		Delegator: delegator,
		Actor:     actor,
		SessionID: sid,
		Mode:      ModeACP,
	}, nil
}

// Allowed checks keto-cue for the human delegator and, when present, the AI agent.
func (a *ACPAdapter) Allowed(ctx context.Context, p Principal, action Action, object string) (bool, error) {
	assert.That(a != nil && a.client != nil, "ACPAdapter must be initialized")
	assert.That(ctx != nil, "context must not be nil")
	if p.Delegator == "" || action == "" {
		return false, fmt.Errorf("acp: delegator and action are required")
	}
	if strings.TrimSpace(object) == "" {
		object = "global"
	}
	ok, err := a.checkSubject(ctx, "user:"+p.Delegator, string(action), object)
	if err != nil || !ok {
		return false, err
	}
	if p.Actor == "" {
		return true, nil
	}
	return a.checkSubject(ctx, "agent:"+p.Actor, string(action), object)
}

func (a *ACPAdapter) checkSubject(ctx context.Context, subject, relation, object string) (bool, error) {
	assert.That(subject != "" && relation != "", "keto subject and relation must not be empty")
	payload, err := json.Marshal(map[string]string{
		"namespace":  a.cfg.Namespace,
		"object":     object,
		"relation":   relation,
		"subject_id": subject,
	})
	if err != nil {
		return false, fmt.Errorf("acp: marshal keto check: %w", err)
	}
	endpoint := strings.TrimRight(a.cfg.KetoReadURL, "/") + "/relation-tuples/check"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return false, fmt.Errorf("acp: build keto request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("acp: keto request failed: %w", err)
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			_ = cerr
		}
	}()
	return decodeKetoResponse(resp)
}

func decodeKetoResponse(resp *http.Response) (bool, error) {
	assert.That(resp != nil && resp.Body != nil, "keto response must not be nil")
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKetoBodyBytes))
	if err != nil {
		return false, fmt.Errorf("acp: read keto response: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusForbidden {
		return false, fmt.Errorf("acp: keto status %d", resp.StatusCode)
	}
	var out struct {
		Allowed bool `json:"allowed"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return false, fmt.Errorf("acp: decode keto response: %w", err)
	}
	assert.That(resp.StatusCode == http.StatusOK || !out.Allowed, "403 keto reply must not allow")
	return out.Allowed, nil
}

func (a *ACPAdapter) loadKeys(ctx context.Context) (map[string]crypto.PublicKey, error) {
	assert.That(a != nil && a.client != nil, "ACPAdapter must be initialized")
	a.mu.Lock()
	if len(a.keys) > 0 && time.Since(a.loadedAt) < a.cfg.JWKSTTL {
		copied := copyKeys(a.keys)
		a.mu.Unlock()
		return copied, nil
	}
	a.mu.Unlock()

	fresh, err := a.fetchJWKS(ctx)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.keys = fresh
	a.loadedAt = time.Now()
	copied := copyKeys(a.keys)
	a.mu.Unlock()
	assert.That(len(copied) > 0, "loaded JWKS must hold at least one key")
	return copied, nil
}

func (a *ACPAdapter) fetchJWKS(ctx context.Context) (map[string]crypto.PublicKey, error) {
	assert.That(a != nil && a.cfg.JWKSURL != "", "JWKSURL must not be empty")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.JWKSURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("acp: build JWKS request: %w", err)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("acp: fetch JWKS: %w", err)
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			_ = cerr
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("acp: JWKS status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, fmt.Errorf("acp: read JWKS: %w", err)
	}
	keys, err := parseJWKS(body)
	assert.That(err != nil || len(keys) > 0, "parsed JWKS must not be empty")
	return keys, err
}

func parseJWKS(raw []byte) (map[string]crypto.PublicKey, error) {
	assert.That(len(raw) <= maxJWKSBytes, "JWKS payload exceeds cap")
	var doc jwkDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("acp: decode JWKS: %w", err)
	}
	out := make(map[string]crypto.PublicKey, len(doc.Keys))
	for i := 0; i < len(doc.Keys) && i < maxJWKSKeys; i++ {
		pub, err := parseJWK(doc.Keys[i])
		if err != nil {
			continue
		}
		out[doc.Keys[i].Kid] = pub
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("acp: JWKS contains no supported keys")
	}
	assert.That(len(out) <= maxJWKSKeys, "parsed key count exceeds cap")
	return out, nil
}

func parseJWK(k jwkKey) (crypto.PublicKey, error) {
	assert.That(k.Kty != "" || k.Kid == "", "JWK entry checked")
	switch k.Kty {
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %s", k.Crv)
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("bad Ed25519 key")
		}
		assert.That(len(raw) == ed25519.PublicKeySize, "Ed25519 public key must be 32 bytes")
		return ed25519.PublicKey(raw), nil
	case "RSA":
		return parseRSAJWK(k)
	case "EC":
		return parseECJWK(k)
	default:
		return nil, fmt.Errorf("unsupported JWK type %s", k.Kty)
	}
}

func parseRSAJWK(k jwkKey) (*rsa.PublicKey, error) {
	assert.That(k.Kty == "RSA", "RSA JWK must have kty RSA")
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, fmt.Errorf("bad RSA modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, fmt.Errorf("bad RSA exponent")
	}
	exp := 0
	for i := 0; i < len(eBytes); i++ {
		exp = (exp << 8) | int(eBytes[i])
	}
	if exp < 3 {
		return nil, fmt.Errorf("RSA exponent too small")
	}
	assert.That(exp >= 3, "RSA exponent must be at least 3")
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: exp}, nil
}

func parseECJWK(k jwkKey) (*ecdsa.PublicKey, error) {
	assert.That(k.Kty == "EC", "EC JWK must have kty EC")
	if k.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported EC curve %s", k.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) != 32 {
		return nil, fmt.Errorf("bad EC X coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yBytes) != 32 {
		return nil, fmt.Errorf("bad EC Y coordinate")
	}
	uncompressed := make([]byte, 1+len(xBytes)+len(yBytes))
	uncompressed[0] = 0x04
	copy(uncompressed[1:], xBytes)
	copy(uncompressed[1+len(xBytes):], yBytes)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("parse EC key: %w", err)
	}
	assert.That(pub != nil, "parsed EC key must not be nil")
	return pub, nil
}

func selectJWK(tok *jwt.Token, keys map[string]crypto.PublicKey) (any, error) {
	assert.That(tok != nil, "JWT token must not be nil")
	assert.That(len(keys) > 0, "key set must not be empty")
	kid, ok := tok.Header["kid"].(string)
	if ok {
		if pub, found := keys[kid]; found {
			return pub, nil
		}
		return nil, fmt.Errorf("acp: unknown kid %q", kid)
	}
	if len(keys) == 1 {
		for _, pub := range keys {
			return pub, nil
		}
	}
	return nil, fmt.Errorf("acp: token missing kid")
}

func copyKeys(src map[string]crypto.PublicKey) map[string]crypto.PublicKey {
	assert.That(len(src) <= maxJWKSKeys, "key cache exceeds cap")
	dst := make(map[string]crypto.PublicKey, len(src))
	for k, v := range src {
		dst[k] = v
	}
	assert.That(len(dst) == len(src), "copied key count must match source")
	return dst
}
