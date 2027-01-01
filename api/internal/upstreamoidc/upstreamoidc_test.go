package upstreamoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func testSigner(t *testing.T, kid string) (*rsa.PrivateKey, jose.Signer, jose.JSONWebKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	jwk := jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig"}
	return key, signer, jwk
}

func signIDToken(t *testing.T, signer jose.Signer, claims map[string]any) string {
	t.Helper()
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return tok
}

func TestVerifyIDToken(t *testing.T) {
	_, signer, jwk := testSigner(t, "k1")
	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}}
	now := time.Now()
	base := func() map[string]any {
		return map[string]any{
			"iss":   "https://idp.example.com",
			"sub":   "user-123",
			"aud":   "client-1",
			"nonce": "nonce-1",
			"exp":   now.Add(time.Hour).Unix(),
			"iat":   now.Unix(),
			"email": "alice@example.com",
		}
	}

	tok := signIDToken(t, signer, base())
	got, err := VerifyIDToken(tok, jwks, "https://idp.example.com", "client-1", "nonce-1", now)
	if err != nil {
		t.Fatalf("VerifyIDToken = %v", err)
	}
	if got.Subject != "user-123" {
		t.Errorf("sub = %q, want user-123", got.Subject)
	}
	if got.Extra["email"] != "alice@example.com" {
		t.Errorf("extra email = %v", got.Extra["email"])
	}

	cases := []struct {
		name      string
		mutate    func(c map[string]any)
		issuer    string
		clientID  string
		nonce     string
		verifyAt  time.Time
		wantError string
	}{
		{"wrong aud", nil, "https://idp.example.com", "other-client", "nonce-1", now, "validate id_token claims"},
		{"wrong issuer", nil, "https://evil.example.com", "client-1", "nonce-1", now, "validate id_token claims"},
		{"wrong nonce", nil, "https://idp.example.com", "client-1", "nonce-2", now, "nonce mismatch"},
		{"expired", func(c map[string]any) { c["exp"] = now.Add(-time.Hour).Unix() }, "https://idp.example.com", "client-1", "nonce-1", now, "validate id_token claims"},
		{"missing exp", func(c map[string]any) { delete(c, "exp") }, "https://idp.example.com", "client-1", "nonce-1", now, "missing exp"},
		{"missing sub", func(c map[string]any) { delete(c, "sub") }, "https://idp.example.com", "client-1", "nonce-1", now, "missing sub"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			if tc.mutate != nil {
				tc.mutate(c)
			}
			tok := signIDToken(t, signer, c)
			_, err := VerifyIDToken(tok, jwks, tc.issuer, tc.clientID, tc.nonce, tc.verifyAt)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantError)
			}
			if !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("error = %v, want containing %q", err, tc.wantError)
			}
		})
	}

	// 未知 kid 必须拒绝（不允许误用其它密钥）。
	_, otherSigner, _ := testSigner(t, "k2")
	underUnknownKid := signIDToken(t, otherSigner, base())
	if _, err := VerifyIDToken(underUnknownKid, jwks, "https://idp.example.com", "client-1", "nonce-1", now); err == nil {
		t.Error("token signed by unknown kid should be rejected")
	}
}

func TestDiscoverAndExchangeCode(t *testing.T) {
	var srv *httptest.Server
	var gotMethod string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"jwks_uri":               srv.URL + "/jwks",
			"userinfo_endpoint":      srv.URL + "/userinfo",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "code-1" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		if r.Form.Get("code_verifier") == "" {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		u, p, ok := r.BasicAuth()
		if ok {
			gotMethod = "basic:" + u + ":" + p
		} else {
			gotMethod = "post:" + r.Form.Get("client_id") + ":" + r.Form.Get("client_secret")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-1", "token_type": "Bearer", "id_token": "id-1",
		})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	for _, method := range []string{"client_secret_post", "client_secret_basic"} {
		t.Run(method, func(t *testing.T) {
			c := New(Config{
				IssuerURL:    srv.URL,
				ClientID:     "cid",
				ClientSecret: "csecret",
				RedirectURL:  "https://rp.example.com/cb",
				AuthMethod:   method,
			})
			ctx := context.Background()
			meta, err := c.Discover(ctx)
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			if meta.TokenEndpoint != srv.URL+"/token" {
				t.Fatalf("token endpoint = %q", meta.TokenEndpoint)
			}
			verifier, challenge := GeneratePKCE()
			if verifier == "" || challenge == "" {
				t.Fatal("GeneratePKCE returned empty values")
			}
			authURL := c.BuildAuthorizeURL(meta, "state-1", "nonce-1", challenge)
			parsed, err := url.Parse(authURL)
			if err != nil {
				t.Fatalf("parse authorize URL: %v", err)
			}
			q := parsed.Query()
			if q.Get("response_type") != "code" || q.Get("state") != "state-1" || q.Get("nonce") != "nonce-1" ||
				q.Get("code_challenge") != challenge || q.Get("code_challenge_method") != "S256" ||
				!strings.Contains(q.Get("scope"), "openid") {
				t.Errorf("unexpected authorize params: %v", q)
			}
			tr, err := c.ExchangeCode(ctx, meta, "code-1", verifier)
			if err != nil {
				t.Fatalf("ExchangeCode: %v", err)
			}
			if tr.IDToken != "id-1" {
				t.Errorf("id_token = %q", tr.IDToken)
			}
			if method == "client_secret_basic" && gotMethod != "basic:cid:csecret" {
				t.Errorf("auth method not basic, got %q", gotMethod)
			}
			if method == "client_secret_post" && gotMethod != "post:cid:csecret" {
				t.Errorf("auth method not post, got %q", gotMethod)
			}
		})
	}
}

func TestFetchUserInfoAndJWKS(t *testing.T) {
	_, _, jwk := testSigner(t, "k1")
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "u1", "preferred_username": "alice"})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := New(Config{IssuerURL: srv.URL, ClientID: "cid", ClientSecret: "sec"})
	meta := &Metadata{JWKSURI: srv.URL + "/jwks", UserinfoEndpoint: srv.URL + "/userinfo"}
	jwks, err := c.FetchJWKS(context.Background(), meta)
	if err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("FetchJWKS = %v, keys=%d", err, len(jwks.Keys))
	}
	ui, err := c.FetchUserInfo(context.Background(), meta, "at-1")
	if err != nil {
		t.Fatalf("FetchUserInfo: %v", err)
	}
	if ui["preferred_username"] != "alice" {
		t.Errorf("userinfo = %v", ui)
	}
}
