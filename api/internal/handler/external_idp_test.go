package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/h1s97x/openidp/api/internal/models"
)

// mockUpstreamIdP 是用于测试的模拟上游 OIDC 提供商（discovery/JWKS/token/userinfo）。
type mockUpstreamIdP struct {
	srv *httptest.Server

	signer jose.Signer
	jwk    jose.JSONWebKey

	sub   string
	nonce string
	// fallbackClaims 是 id_token 未携带时由 userinfo 补充的 claim。
	userInfoClaims map[string]any

	lastChallenge  string
	lastRedirectUI string
	lastClientID   string
	lastBinding    string

	tokenCalls int
}

func newMockUpstreamIdP(t *testing.T, sub string) *mockUpstreamIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), "mock-key")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	m := &mockUpstreamIdP{
		signer:         signer,
		jwk:            jose.JSONWebKey{Key: &key.PublicKey, KeyID: "mock-key", Algorithm: string(jose.RS256), Use: "sig"},
		sub:            sub,
		userInfoClaims: map[string]any{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 m.srv.URL,
			"authorization_endpoint": m.srv.URL + "/authorize",
			"token_endpoint":         m.srv.URL + "/token",
			"jwks_uri":               m.srv.URL + "/jwks",
			"userinfo_endpoint":      m.srv.URL + "/userinfo",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{m.jwk}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		m.tokenCalls++
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "mock-code" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		if r.Form.Get("redirect_uri") != m.lastRedirectUI {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_redirect_uri"})
			return
		}
		if r.Form.Get("client_id") != m.lastClientID {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
			return
		}
		verifier := r.Form.Get("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != m.lastChallenge {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_pkce"})
			return
		}
		if r.Form.Get("client_secret") != "mock-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
			return
		}
		idToken, err := jwt.Signed(m.signer).Claims(map[string]any{
			"iss":   m.srv.URL,
			"sub":   m.sub,
			"aud":   m.lastClientID,
			"nonce": m.nonce,
			"iat":   time.Now().Unix(),
			"exp":   time.Now().Add(time.Hour).Unix(),
		}).Serialize()
		if err != nil {
			t.Errorf("sign id_token: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     idToken,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mock-access-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(m.userInfoClaims)
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func TestExternalIdPBrokerFullFlow(t *testing.T) {
	h, sessIDAdmin, csrfAdmin := setupAdminSession(t)
	h.cfg.OAuthStateCookieName = "openidp_oauth_state"

	idp := newMockUpstreamIdP(t, "upstream-sub-1")
	idp.userInfoClaims = map[string]any{
		"sub":                "upstream-sub-1",
		"preferred_username": "alice",
		"name":               "Alice Upstream",
		"email":              "alice@example.com",
		"email_verified":     true,
	}

	// 1. 通过管理接口配置上游 OIDC IdP。
	w := call(h, sessIDAdmin, csrfAdmin, "PUT", "/api/v1/admin/external-idp", `{
		"enabled": true,
		"displayName": "企业 SSO 登录",
		"issuerUrl": "`+idp.srv.URL+`",
		"clientId": "broker-client",
		"clientSecret": "mock-secret",
		"authMethod": "client_secret_post",
		"autoProvision": true
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("configure external idp = %d (body=%s)", w.Code, w.Body.String())
	}
	var cfgResp struct {
		Data struct {
			Ready       bool   `json:"ready"`
			SecretSet   bool   `json:"secretSet"`
			CallbackUrl string `json:"callbackUrl"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &cfgResp)
	if !cfgResp.Data.Ready || !cfgResp.Data.SecretSet {
		t.Fatalf("external idp not ready / secret not saved: %s", w.Body.String())
	}
	if !strings.HasSuffix(cfgResp.Data.CallbackUrl, "/api/oauth/callback/external-idp") {
		t.Errorf("unexpected callback url %q", cfgResp.Data.CallbackUrl)
	}

	// 登录页 providers 应出现企业 SSO 入口。
	r := httptest.NewRequest(http.MethodGet, "/api/v1/login/providers", nil)
	w = httptest.NewRecorder()
	h.Router().ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "external-idp") {
		t.Fatalf("login providers missing external-idp entry: %d %s", w.Code, w.Body.String())
	}

	// 2. 发起 SSO 登录，得到上游 authorize 重定向。
	r = httptest.NewRequest(http.MethodGet, "/api/login/provider/external-idp/authorize?returnUrl=/dashboard", nil)
	w = httptest.NewRecorder()
	h.Router().ServeHTTP(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("sso authorize = %d (body=%s)", w.Code, w.Body.String())
	}
	upstreamAuth, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse upstream authorize location: %v", err)
	}
	if !strings.HasPrefix(upstreamAuth.String(), idp.srv.URL+"/authorize") {
		t.Fatalf("unexpected upstream authorize URL %q", upstreamAuth.String())
	}
	aq := upstreamAuth.Query()
	if aq.Get("response_type") != "code" || aq.Get("client_id") != "broker-client" ||
		aq.Get("code_challenge_method") != "S256" || aq.Get("state") == "" || aq.Get("nonce") == "" {
		t.Fatalf("unexpected upstream authorize params: %v", aq)
	}
	idp.nonce = aq.Get("nonce")
	idp.lastChallenge = aq.Get("code_challenge")
	idp.lastRedirectUI = aq.Get("redirect_uri")
	idp.lastClientID = aq.Get("client_id")

	bindingCookie := ""
	for _, c := range w.Result().Cookies() {
		if c.Name == "openidp_oauth_state" {
			bindingCookie = c.Value
		}
	}
	if bindingCookie == "" {
		t.Fatal("missing state binding cookie")
	}
	idp.lastBinding = bindingCookie
	upstreamState := aq.Get("state")

	// 3. 上游回调：校验 state/PKCE/id_token 签名与 nonce，映射并自动建号。
	cbReq := httptest.NewRequest(http.MethodGet,
		"/api/oauth/callback/external-idp?code=mock-code&state="+url.QueryEscape(upstreamState), nil)
	cbReq.AddCookie(&http.Cookie{Name: "openidp_oauth_state", Value: bindingCookie})
	cbW := httptest.NewRecorder()
	h.Router().ServeHTTP(cbW, cbReq)
	if cbW.Code != http.StatusFound {
		t.Fatalf("sso callback = %d (body=%s)", cbW.Code, cbW.Body.String())
	}
	if loc := cbW.Header().Get("Location"); loc != "/dashboard" {
		t.Errorf("callback redirect = %q, want /dashboard", loc)
	}
	if idp.tokenCalls != 1 {
		t.Errorf("token endpoint calls = %d, want 1", idp.tokenCalls)
	}

	var alice models.User
	if err := h.db.NewSelect().Model(&alice).Where("username = ?", "alice").Scan(context.Background()); err != nil {
		t.Fatalf("auto-provisioned user not found: %v", err)
	}
	if alice.Email != "alice@example.com" || alice.DisplayName != "Alice Upstream" {
		t.Errorf("unexpected mapped user: %+v", alice)
	}
	var idn models.Identity
	if err := h.db.NewSelect().Model(&idn).
		Where("provider = ? AND provider_uid = ?", "external-idp", "upstream-sub-1").
		Scan(context.Background()); err != nil {
		t.Fatalf("identity not bound: %v", err)
	}
	if idn.UserID != alice.ID {
		t.Errorf("identity user = %d, want %d", idn.UserID, alice.ID)
	}
	// 审计事件：sso.user_provisioned 与 login.success 落库。
	for _, evType := range []string{"sso.user_provisioned", "login.success"} {
		n, err := h.db.NewSelect().Model((*models.Event)(nil)).
			Where("user_id = ? AND type = ?", alice.ID, evType).Count(context.Background())
		if err != nil || n == 0 {
			t.Errorf("expected event %s for user %d, got n=%d err=%v", evType, alice.ID, n, err)
		}
	}

	// SSO 登录签发的会话应有效。
	ssoSess := ""
	for _, c := range cbW.Result().Cookies() {
		if c.Name == "openidp_session" {
			ssoSess = c.Value
		}
	}
	if ssoSess == "" {
		t.Fatal("sso login did not set session cookie")
	}
	w = call(h, ssoSess, "", "GET", "/api/v1/session", "")
	if w.Code != http.StatusOK {
		t.Fatalf("sso session invalid: %d %s", w.Code, w.Body.String())
	}
	var sessResp struct {
		Data struct {
			CsrfToken string `json:"csrfToken"`
			User      struct {
				Username string `json:"username"`
			} `json:"user"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &sessResp)
	if sessResp.Data.User.Username != "alice" {
		t.Errorf("session user = %q, want alice", sessResp.Data.User.Username)
	}
	aliceCSRF := sessResp.Data.CsrfToken

	// 4. 组管理：建组、加成员、按用户查组。
	w = call(h, sessIDAdmin, csrfAdmin, "POST", "/api/v1/admin/groups", `{"name":"engineering","displayName":"工程组"}`)
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("create group = %d %s", w.Code, w.Body.String())
	}
	var groupResp struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &groupResp)
	groupID := groupResp.Data.ID
	if groupID == 0 {
		t.Fatalf("group id not returned: %s", w.Body.String())
	}
	w = call(h, sessIDAdmin, csrfAdmin, "POST",
		"/api/v1/admin/groups/"+strconv.FormatInt(groupID, 10)+"/members", `{"username":"alice"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("add group member = %d %s", w.Code, w.Body.String())
	}
	// 重复添加应返回冲突。
	w = call(h, sessIDAdmin, csrfAdmin, "POST",
		"/api/v1/admin/groups/"+strconv.FormatInt(groupID, 10)+"/members", `{"username":"alice"}`)
	if w.Code != http.StatusConflict {
		t.Errorf("duplicate member add = %d, want 409", w.Code)
	}
	w = call(h, sessIDAdmin, csrfAdmin, "GET",
		"/api/v1/admin/users/"+strconv.FormatInt(alice.ID, 10)+"/groups", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "engineering") {
		t.Fatalf("user groups = %d %s", w.Code, w.Body.String())
	}
	// 组变更事件应落库。
	for _, evType := range []string{"admin.group_created", "admin.group_member_added"} {
		n, _ := h.db.NewSelect().Model((*models.Event)(nil)).Where("type = ?", evType).Count(context.Background())
		if n == 0 {
			t.Errorf("expected event %s", evType)
		}
	}

	// 5. 每应用角色映射 + 签发带 groups claim 的 id_token / userinfo。
	newOAuthTestClient(t, h, "broker-app", "confidential")
	w = call(h, sessIDAdmin, csrfAdmin, "PUT", "/api/v1/admin/oauth-clients/broker-app/group-mappings",
		`{"mappings":[{"groupId":`+strconv.FormatInt(groupID, 10)+`,"role":"platform-admin"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("save group mappings = %d %s", w.Code, w.Body.String())
	}
	verifier, challenge := pkcePair("sso-broker-verifier")
	q := url.Values{
		"client_id":             {"broker-app"},
		"redirect_uri":          {"http://localhost/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"st-1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	w = authorize(h, ssoSess, q.Encode())
	ticket := strings.TrimPrefix(w.Header().Get("Location"), "/oauth/consent?request=")
	if ticket == w.Header().Get("Location") {
		t.Fatalf("missing consent ticket: %q", w.Header().Get("Location"))
	}
	w = call(h, ssoSess, aliceCSRF, "POST", "/api/v1/oauth/consent",
		`{"request":"`+ticket+`","action":"allow"}`)
	var allow struct {
		Data struct {
			Redirect string `json:"redirect"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &allow)
	red, _ := url.Parse(allow.Data.Redirect)
	code := red.Query().Get("code")
	if code == "" {
		t.Fatalf("missing auth code: %s", w.Body.String())
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {"broker-app"},
		"client_secret": {"test-secret"},
		"code_verifier": {verifier},
		"redirect_uri":  {"http://localhost/cb"},
	}
	r = httptest.NewRequest(http.MethodPost, "/api/login/oauth/access_token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	h.Router().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("token exchange = %d %s", w.Code, w.Body.String())
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &tok)
	if tok.IDToken == "" || tok.AccessToken == "" {
		t.Fatalf("expected id_token and access_token, got %s", w.Body.String())
	}
	payload := decodeJWTPayload(t, tok.IDToken)
	groups, _ := payload["groups"].([]any)
	if len(groups) != 1 || groups[0] != "platform-admin" {
		t.Errorf("id_token groups = %v, want [platform-admin]", payload["groups"])
	}
	if payload["preferred_username"] != "alice" || payload["email"] != "alice@example.com" {
		t.Errorf("id_token profile claims unexpected: %v", payload)
	}
	// userinfo 同样携带 groups。
	uiReq := httptest.NewRequest(http.MethodGet, "/api/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	uiW := httptest.NewRecorder()
	h.Router().ServeHTTP(uiW, uiReq)
	if uiW.Code != http.StatusOK {
		t.Fatalf("userinfo = %d %s", uiW.Code, uiW.Body.String())
	}
	var ui map[string]any
	_ = json.Unmarshal(uiW.Body.Bytes(), &ui)
	uiGroups, _ := ui["groups"].([]any)
	if len(uiGroups) != 1 || uiGroups[0] != "platform-admin" {
		t.Errorf("userinfo groups = %v, want [platform-admin]", ui["groups"])
	}
}

func TestExternalIdPAutoProvisionDisabled(t *testing.T) {
	h, sess, csrf := setupAdminSession(t)
	h.cfg.OAuthStateCookieName = "openidp_oauth_state"
	idp := newMockUpstreamIdP(t, "new-sub")
	idp.userInfoClaims = map[string]any{"sub": "new-sub", "preferred_username": "newuser"}

	w := call(h, sess, csrf, "PUT", "/api/v1/admin/external-idp", `{
		"enabled": true, "issuerUrl": "`+idp.srv.URL+`", "clientId": "broker-client",
		"clientSecret": "mock-secret", "autoProvision": false
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("configure = %d %s", w.Code, w.Body.String())
	}
	cbW := startAndCallback(t, h, idp, "mock-code")
	if cbW.Code != http.StatusForbidden {
		t.Fatalf("callback with autoProvision off = %d, want 403 (body=%s)", cbW.Code, cbW.Body.String())
	}
	n, _ := h.db.NewSelect().Model((*models.User)(nil)).Where("username = ?", "newuser").Count(context.Background())
	if n != 0 {
		t.Errorf("user should not be provisioned when autoProvision=false")
	}
	n, _ = h.db.NewSelect().Model((*models.Event)(nil)).Where("type = ?", "sso.login_failed").Count(context.Background())
	if n == 0 {
		t.Error("expected sso.login_failed audit event")
	}
}

func TestExternalIdPDisabledUserRejected(t *testing.T) {
	h, sess, csrf := setupAdminSession(t)
	h.cfg.OAuthStateCookieName = "openidp_oauth_state"
	createTestUser(t, h.db, "bob", "Str0ngPassw0rd!")
	if _, err := h.db.NewUpdate().Model((*models.User)(nil)).Set("disabled = ?", true).Where("username = ?", "bob").Exec(context.Background()); err != nil {
		t.Fatalf("disable bob: %v", err)
	}
	idp := newMockUpstreamIdP(t, "bob-sub")
	idp.userInfoClaims = map[string]any{"sub": "bob-sub", "preferred_username": "bob", "email": "bob@example.com"}

	w := call(h, sess, csrf, "PUT", "/api/v1/admin/external-idp", `{
		"enabled": true, "issuerUrl": "`+idp.srv.URL+`", "clientId": "broker-client",
		"clientSecret": "mock-secret", "autoProvision": true
	}`)
	if w.Code != http.StatusOK {
		t.Fatalf("configure = %d %s", w.Code, w.Body.String())
	}
	cbW := startAndCallback(t, h, idp, "mock-code")
	if cbW.Code != http.StatusForbidden {
		t.Fatalf("callback for disabled user = %d, want 403 (body=%s)", cbW.Code, cbW.Body.String())
	}
}

// startAndCallback 走完 authorize → 上游回调，返回回调响应。
func startAndCallback(t *testing.T, h *Handler, idp *mockUpstreamIdP, code string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/login/provider/external-idp/authorize", nil)
	w := httptest.NewRecorder()
	h.Router().ServeHTTP(w, r)
	if w.Code != http.StatusFound {
		t.Fatalf("authorize = %d %s", w.Code, w.Body.String())
	}
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse authorize location: %v", err)
	}
	q := u.Query()
	idp.nonce = q.Get("nonce")
	idp.lastChallenge = q.Get("code_challenge")
	idp.lastRedirectUI = q.Get("redirect_uri")
	idp.lastClientID = q.Get("client_id")
	binding := ""
	for _, c := range w.Result().Cookies() {
		if c.Name == "openidp_oauth_state" {
			binding = c.Value
		}
	}
	cbReq := httptest.NewRequest(http.MethodGet,
		"/api/oauth/callback/external-idp?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(q.Get("state")), nil)
	cbReq.AddCookie(&http.Cookie{Name: "openidp_oauth_state", Value: binding})
	cbW := httptest.NewRecorder()
	h.Router().ServeHTTP(cbW, cbReq)
	return cbW
}

func decodeJWTPayload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		t.Fatalf("malformed jwt: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode jwt payload: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal jwt payload: %v", err)
	}
	return m
}
