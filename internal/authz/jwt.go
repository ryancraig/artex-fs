package authz

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	maxTokenLen    = 8 << 10
	maxJWKSBytes   = 256 << 10
	maxKeys        = 16
	minRSABits     = 2048
	jwksRefreshMin = 30 * time.Second
	clockSkew      = 30 * time.Second
	maxClaimLen    = 256
	maxAgentIDLen  = 128
)

// SentinelError is an error value that is a constant.
type SentinelError string

// Error returns the text of the error.
func (e SentinelError) Error() string {
	assert.That(e != "", "a sentinel error must have a text")
	assert.That(len(e) < maxClaimLen, "a sentinel error must have a short text")
	return string(e)
}

// ErrUnauthorized shows that a request has no valid Oathkeeper JWT.
const ErrUnauthorized SentinelError = "acp: unauthorized"

// Claims are the claims of the downstream JWT that Oathkeeper signs.
type Claims struct {
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"`
	Audience  audClaim `json:"aud"`
	Expiry    int64    `json:"exp"`
	NotBefore int64    `json:"nbf"`
	IssuedAt  int64    `json:"iat"`
	ID        string   `json:"jti"`
	Act       struct {
		Sub string `json:"sub"`
	} `json:"act"`
	Env    string `json:"acp_env"`
	Object string `json:"acp_object"`
}

// audClaim holds the aud claim: one string or a list of strings.
type audClaim []string

// UnmarshalJSON accepts a string or an array of strings.
func (a *audClaim) UnmarshalJSON(b []byte) error {
	assert.That(a != nil, "the aud claim must not be nil")
	assert.That(len(b) > 0, "the JSON decoder never gives an empty value")
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audClaim{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return fmt.Errorf("acp: aud: %w", err)
	}
	*a = many
	return nil
}

// Verifier checks an Oathkeeper JWT. It checks the RS256 signature with a key
// of the JWKS, the issuer, the aud claim, the times and the ACP claims. For an
// unknown key ID, it reads the JWKS again. It does this at most one time each
// 30 seconds, so a series of bad tokens cannot flood Oathkeeper.
type Verifier struct {
	jwksURL  string
	issuer   string
	audience string
	http     *http.Client
	mu       sync.Mutex
	keys     map[string]*rsa.PublicKey
	fetched  time.Time
}

// NewVerifier returns a Verifier. The client must have a timeout.
func NewVerifier(jwksURL, issuer, aud string, hc *http.Client) (*Verifier, error) {
	if hc == nil || hc.Timeout <= 0 {
		return nil, errors.New("acp: the HTTP client needs a timeout")
	}
	if !strings.HasPrefix(jwksURL, "https://") && !strings.HasPrefix(jwksURL, "http://") {
		return nil, errors.New("acp: the JWKS URL must use http or https")
	}
	if issuer == "" || aud == "" || len(issuer) > maxClaimLen || len(aud) > maxClaimLen {
		return nil, errors.New("acp: the issuer and the audience are necessary")
	}
	v := &Verifier{jwksURL: jwksURL, issuer: issuer, audience: aud, http: hc, keys: map[string]*rsa.PublicKey{}}
	assert.That(v.http.Timeout > 0, "the HTTP client must have a timeout")
	assert.That(v.keys != nil, "the key map must exist")
	return v, nil
}

// Verify returns the claims of a valid token.
func (v *Verifier) Verify(ctx context.Context, raw string, now time.Time) (Claims, error) {
	assert.That(v != nil && ctx != nil, "verifier and context must not be nil")
	if raw == "" || len(raw) > maxTokenLen {
		return Claims{}, fmt.Errorf("%w: no token", ErrUnauthorized)
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 {
		return Claims{}, fmt.Errorf("%w: not a compact JWS", ErrUnauthorized)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &hdr); err != nil || hdr.Alg != "RS256" || hdr.Kid == "" {
		return Claims{}, fmt.Errorf("%w: header", ErrUnauthorized)
	}
	key, err := v.key(ctx, hdr.Kid, now)
	if err != nil {
		return Claims{}, err
	}
	assert.That(key != nil, "a key without an error must exist")
	if err := verifySignature(key, parts); err != nil {
		return Claims{}, err
	}
	var c Claims
	if err := decodeSegment(parts[1], &c); err != nil {
		return Claims{}, fmt.Errorf("%w: claims", ErrUnauthorized)
	}
	return c, v.check(c, now)
}

func verifySignature(key *rsa.PublicKey, parts []string) error {
	assert.That(key != nil && len(parts) == 3, "a signature check needs a key and three parts")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("%w: signature encoding", ErrUnauthorized)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	assert.That(len(sum) == sha256.Size, "a SHA-256 sum has 32 bytes")
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return fmt.Errorf("%w: signature", ErrUnauthorized)
	}
	return nil
}

func decodeSegment(seg string, out any) error {
	assert.That(out != nil, "output must not be nil")
	assert.That(len(seg) <= maxTokenLen, "a segment is part of a token of limited length")
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// check compares the claims of a token that has a valid signature.
func (v *Verifier) check(c Claims, now time.Time) error {
	assert.That(v != nil && !now.IsZero(), "verifier and time must be set")
	assert.That(v.issuer != "" && v.audience != "", "the verifier must have an issuer and an audience")
	if c.Issuer != v.issuer || !slices.Contains(c.Audience, v.audience) {
		return fmt.Errorf("%w: issuer or audience", ErrUnauthorized)
	}
	if c.Expiry == 0 || !now.Before(time.Unix(c.Expiry, 0).Add(clockSkew)) {
		return fmt.Errorf("%w: expired", ErrUnauthorized)
	}
	if c.NotBefore != 0 && now.Add(clockSkew).Before(time.Unix(c.NotBefore, 0)) {
		return fmt.Errorf("%w: not yet valid", ErrUnauthorized)
	}
	if c.Subject == "" || len(c.Subject) > maxClaimLen || !ValidAgentID(c.Act.Sub) {
		return fmt.Errorf("%w: sub or act.sub", ErrUnauthorized)
	}
	if c.Env != "dev" && c.Env != "staging" && c.Env != "prod" {
		return fmt.Errorf("%w: acp_env", ErrUnauthorized)
	}
	if c.Object == "" || len(c.Object) > maxClaimLen || len(c.ID) > maxClaimLen {
		return fmt.Errorf("%w: acp_object or jti", ErrUnauthorized)
	}
	assert.That(ValidAgentID(c.Act.Sub), "a valid token names a valid Agent")
	return nil
}

// ValidAgentID reports whether id can be an Agent ID of ACP: 1 to 128 ASCII
// letters, digits, '-', '_' or '.', with a letter or a digit first. An Agent
// ID goes into keto-cue object IDs, so it never has ':', '#' or '@'.
func ValidAgentID(id string) bool {
	if id == "" || len(id) > maxAgentIDLen {
		return false
	}
	for i, c := range id {
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !letter && (i == 0 || (c != '-' && c != '_' && c != '.')) {
			return false
		}
	}
	assert.That(len(id) <= maxAgentIDLen, "an agent ID must not be too long")
	assert.That(!strings.ContainsAny(id, ":#@/"), "an agent ID must not have a separator of keto-cue")
	return true
}

// key returns the key kid.
func (v *Verifier) key(ctx context.Context, kid string, now time.Time) (*rsa.PublicKey, error) {
	assert.That(v != nil && kid != "", "verifier and key ID must be set")
	v.mu.Lock()
	k, ok := v.keys[kid]
	stale := v.fetched.IsZero() || now.Sub(v.fetched) >= jwksRefreshMin
	v.mu.Unlock()
	if ok {
		return k, nil
	}
	if !stale {
		return nil, fmt.Errorf("%w: unknown key", ErrUnauthorized)
	}
	keys, err := v.fetch(ctx)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.keys, v.fetched = keys, now
	k, ok = keys[kid]
	v.mu.Unlock()
	assert.That(!ok || k != nil, "a stored key must not be nil")
	if !ok {
		return nil, fmt.Errorf("%w: unknown key", ErrUnauthorized)
	}
	return k, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// fetch reads the JWKS and returns its RSA keys for signatures by key ID. The data
// comes from the network, so each problem is an error and not an assertion.
func (v *Verifier) fetch(ctx context.Context) (out map[string]*rsa.PublicKey, err error) {
	assert.That(v != nil && ctx != nil, "verifier and context must not be nil")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("acp: jwks: %w", err)
	}
	resp, err := v.http.Do(req) //nolint:gosec // the URL comes from the operator configuration
	if err != nil {
		return nil, fmt.Errorf("acp: jwks: %w", err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("acp: jwks: status %d", resp.StatusCode)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return nil, fmt.Errorf("acp: jwks: %w", err)
	}
	if len(set.Keys) > maxKeys {
		return nil, fmt.Errorf("acp: jwks: %d keys (max %d)", len(set.Keys), maxKeys)
	}
	out = make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if pub, ok := rsaKey(k); ok {
			out[k.Kid] = pub
		}
	}
	assert.That(len(out) <= maxKeys, "the key map must not be larger than the JWKS")
	return out, nil
}

// rsaKey converts an RSA JWK for signatures. It ignores each other key.
func rsaKey(k jwk) (*rsa.PublicKey, bool) {
	if k.Kty != "RSA" || k.Kid == "" || (k.Use != "" && k.Use != "sig") {
		return nil, false
	}
	n, errN := base64.RawURLEncoding.DecodeString(k.N)
	e, errE := base64.RawURLEncoding.DecodeString(k.E)
	if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
		return nil, false
	}
	exponent := new(big.Int).SetBytes(e).Int64()
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent)}
	if pub.N.BitLen() < minRSABits || exponent < 3 {
		return nil, false
	}
	assert.That(pub.E >= 3, "an RSA exponent must be 3 or more")
	assert.That(pub.N.BitLen() >= minRSABits, "an RSA key must have at least 2048 bits")
	return pub, true
}
