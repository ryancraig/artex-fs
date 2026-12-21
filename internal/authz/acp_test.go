package authz

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestACPAdapterAuthenticateAndDualPrincipalAuthz(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "k1",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			}},
		}
		if eerr := json.NewEncoder(w).Encode(doc); eerr != nil {
			t.Errorf("encode jwks: %v", eerr)
		}
	}))
	defer jwks.Close()

	allowedSubjects := map[string]bool{
		"user:alice":        true,
		"agent:posture-bot": true,
		"agent:revoked-bot": false,
	}
	keto := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SubjectID string `json:"subject_id"`
			Relation  string `json:"relation"`
		}
		if derr := json.NewDecoder(r.Body).Decode(&req); derr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ok := allowedSubjects[req.SubjectID] && req.Relation == string(ActionFindingsExport)
		if eerr := json.NewEncoder(w).Encode(map[string]bool{"allowed": ok}); eerr != nil {
			t.Errorf("encode keto reply: %v", eerr)
		}
	}))
	defer keto.Close()

	adapter, err := NewACPAdapter(ACPConfig{
		JWKSURL:     jwks.URL,
		Issuer:      "https://oathkeeper.tooling.local",
		Audience:    "lantern",
		KetoReadURL: keto.URL,
	})
	if err != nil {
		t.Fatalf("NewACPAdapter failed: %v", err)
	}

	tok := signTestACPJWT(t, priv, "k1", "https://oathkeeper.tooling.local", "lantern", "alice", "posture-bot", "sess-1")
	p, err := adapter.Authenticate(context.Background(), tok)
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}
	if p.Delegator != "alice" || p.Actor != "posture-bot" || p.SessionID != "sess-1" || p.Mode != ModeACP {
		t.Fatalf("unexpected principal: %+v", p)
	}
	ok, err := adapter.Allowed(context.Background(), p, ActionFindingsExport, "sshadowforge-staging")
	if err != nil || !ok {
		t.Fatalf("expected dual-principal allow, got ok=%v err=%v", ok, err)
	}

	revoked := p
	revoked.Actor = "revoked-bot"
	ok, err = adapter.Allowed(context.Background(), revoked, ActionFindingsExport, "sshadowforge-staging")
	if err != nil || ok {
		t.Fatalf("expected revoked agent deny, got ok=%v err=%v", ok, err)
	}

	badAud := signTestACPJWT(t, priv, "k1", "https://oathkeeper.tooling.local", "other-api", "alice", "posture-bot", "sess-2")
	if _, err := adapter.Authenticate(context.Background(), badAud); err == nil {
		t.Fatalf("expected audience mismatch error")
	}
}

func signTestACPJWT(t *testing.T, priv ed25519.PrivateKey, kid, iss, aud, sub, act, sid string) string {
	t.Helper()
	claims := acpClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    iss,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
		SessionID: sid,
	}
	if act != "" {
		claims.Act = &struct {
			Sub string `json:"sub"`
		}{Sub: act}
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return signed
}
