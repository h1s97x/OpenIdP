// Package upstreamoidc implements a minimal OIDC Relying Party client used by
// OpenIdP as an SSO broker: discovery, Authorization Code + PKCE, ID Token
// verification via JWKS (go-jose), and optional UserInfo fetch.
package upstreamoidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Metadata is the subset of the OIDC discovery document we need.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

// Config configures an upstream OIDC IdP client.
type Config struct {
	// IssuerURL is either an issuer base URL (discovery appended) or the full
	// discovery document URL.
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	// AuthMethod: "client_secret_post" (default) or "client_secret_basic".
	AuthMethod string
	HTTPClient *http.Client
}

// Client is an upstream OIDC relying party client.
type Client struct {
	cfg Config
}

// New creates a client. httpClient may be nil (10s timeout).
func New(cfg Config) *Client {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if strings.TrimSpace(cfg.AuthMethod) == "" {
		cfg.AuthMethod = "client_secret_post"
	}
	return &Client{cfg: cfg}
}

// DiscoveryURL resolves the discovery document URL from IssuerURL.
func DiscoveryURL(issuerURL string) string {
	v := strings.TrimSpace(issuerURL)
	if v == "" {
		return ""
	}
	if strings.HasSuffix(v, "/.well-known/openid-configuration") {
		return v
	}
	return strings.TrimRight(v, "/") + "/.well-known/openid-configuration"
}

// Discover fetches the upstream discovery document.
func (c *Client) Discover(ctx context.Context) (*Metadata, error) {
	du := DiscoveryURL(c.cfg.IssuerURL)
	if du == "" {
		return nil, errors.New("upstream OIDC issuer URL is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, du, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("discovery endpoint returned HTTP %d", resp.StatusCode)
	}
	var meta Metadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&meta); err != nil {
		return nil, fmt.Errorf("decode discovery: %w", err)
	}
	if meta.Issuer == "" || meta.AuthorizationEndpoint == "" || meta.TokenEndpoint == "" || meta.JWKSURI == "" {
		return nil, errors.New("upstream discovery document is missing required endpoints")
	}
	return &meta, nil
}

// GeneratePKCE returns a random code_verifier and its S256 code_challenge.
func GeneratePKCE() (verifier, challenge string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is unrecoverable; fall back to time-based value.
		return fmt.Sprintf("%d", time.Now().UnixNano()), ""
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// BuildAuthorizeURL builds the upstream authorization endpoint URL.
func (c *Client) BuildAuthorizeURL(meta *Metadata, state, nonce, codeChallenge string) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURL)
	q.Set("scope", strings.Join(c.scopes(), " "))
	q.Set("state", state)
	if nonce != "" {
		q.Set("nonce", nonce)
	}
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	sep := "?"
	if strings.Contains(meta.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return meta.AuthorizationEndpoint + sep + q.Encode()
}

func (c *Client) scopes() []string {
	if len(c.cfg.Scopes) == 0 {
		return []string{"openid", "profile", "email"}
	}
	out := make([]string, 0, len(c.cfg.Scopes)+1)
	hasOpenID := false
	for _, s := range c.cfg.Scopes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if s == "openid" {
			hasOpenID = true
		}
		out = append(out, s)
	}
	if !hasOpenID {
		out = append([]string{"openid"}, out...)
	}
	return out
}

// TokenResponse is the token endpoint response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// ExchangeCode exchanges the authorization code (with PKCE verifier) at the
// upstream token endpoint.
func (c *Client) ExchangeCode(ctx context.Context, meta *Metadata, code, codeVerifier string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.RedirectURL)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	method := strings.ToLower(strings.TrimSpace(c.cfg.AuthMethod))
	if method == "client_secret_basic" {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
		return c.doToken(req)
	}
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.doToken(req)
}

func (c *Client) doToken(req *http.Request) (*TokenResponse, error) {
	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read token response: %w", err)
	}
	var tr TokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tr.Error != "" {
		desc := tr.ErrorDesc
		if desc == "" {
			desc = tr.Error
		}
		if desc == "" {
			desc = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("token endpoint error: %s", desc)
	}
	if tr.IDToken == "" && tr.AccessToken == "" {
		return nil, errors.New("token endpoint returned neither id_token nor access_token")
	}
	return &tr, nil
}

// FetchUserInfo calls the upstream userinfo endpoint.
func (c *Client) FetchUserInfo(ctx context.Context, meta *Metadata, accessToken string) (map[string]any, error) {
	if meta.UserinfoEndpoint == "" || accessToken == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, meta.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("userinfo endpoint returned HTTP %d", resp.StatusCode)
	}
	var claims map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&claims); err != nil {
		return nil, fmt.Errorf("decode userinfo: %w", err)
	}
	return claims, nil
}

// FetchJWKS fetches and parses the upstream JWKS.
func (c *Client) FetchJWKS(ctx context.Context, meta *Metadata) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, meta.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("jwks endpoint returned HTTP %d", resp.StatusCode)
	}
	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	if len(jwks.Keys) == 0 {
		return nil, errors.New("jwks contains no keys")
	}
	return &jwks, nil
}

// IDTokenClaims is the verified ID token payload.
type IDTokenClaims struct {
	jwt.Claims
	Extra map[string]any
}

// VerifyIDToken verifies the upstream id_token signature (against jwks) and
// validates iss / aud / nonce / exp.
func VerifyIDToken(idToken string, jwks *jose.JSONWebKeySet, expectedIssuer, clientID, expectedNonce string, now time.Time) (*IDTokenClaims, error) {
	if strings.TrimSpace(idToken) == "" {
		return nil, errors.New("empty id_token")
	}
	algs := []jose.SignatureAlgorithm{
		jose.RS256, jose.RS384, jose.RS512,
		jose.ES256, jose.ES384, jose.ES512,
		jose.PS256, jose.PS384, jose.PS512,
	}
	parsed, err := jwt.ParseSigned(idToken, algs)
	if err != nil {
		return nil, fmt.Errorf("parse id_token: %w", err)
	}
	if len(parsed.Headers) == 0 {
		return nil, errors.New("id_token has no headers")
	}
	kid := parsed.Headers[0].KeyID
	key := selectKey(jwks, kid)
	if key == nil {
		return nil, errors.New("no matching verification key in upstream jwks")
	}
	var std jwt.Claims
	var extra map[string]any
	if err := parsed.Claims(key.Key, &std, &extra); err != nil {
		return nil, fmt.Errorf("verify id_token signature: %w", err)
	}
	if std.Expiry == nil {
		return nil, errors.New("id_token missing exp")
	}
	expected := jwt.Expected{
		Issuer:      expectedIssuer,
		AnyAudience: jwt.Audience{clientID},
		Time:        now,
	}
	if err := std.ValidateWithLeeway(expected, 30*time.Second); err != nil {
		return nil, fmt.Errorf("validate id_token claims: %w", err)
	}
	if expectedNonce != "" {
		got, _ := extra["nonce"].(string)
		if got != expectedNonce {
			return nil, errors.New("id_token nonce mismatch")
		}
	}
	if std.Subject == "" {
		return nil, errors.New("id_token missing sub")
	}
	return &IDTokenClaims{Claims: std, Extra: extra}, nil
}

func selectKey(jwks *jose.JSONWebKeySet, kid string) *jose.JSONWebKey {
	if jwks == nil {
		return nil
	}
	var sigKeys []jose.JSONWebKey
	for i := range jwks.Keys {
		k := &jwks.Keys[i]
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if kid != "" && k.KeyID == kid {
			return k
		}
		sigKeys = append(sigKeys, *k)
	}
	// 只有未声明 kid 且上游仅提供一把签名密钥时才允许回退。
	if kid == "" && len(sigKeys) == 1 {
		k := sigKeys[0]
		return &k
	}
	return nil
}
