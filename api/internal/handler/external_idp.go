package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	secretpkg "github.com/h1s97x/openidp/api/internal/appcrypto"
	"github.com/h1s97x/openidp/api/internal/auth"
	"github.com/h1s97x/openidp/api/internal/db"
	"github.com/h1s97x/openidp/api/internal/models"
	"github.com/h1s97x/openidp/api/internal/upstreamoidc"
)

const (
	// externalIdPProviderType 是企业 SSO 上游 OIDC 在登录提供商列表/路由中的标识。
	externalIdPProviderType = "external-idp"
	externalIdPStateKey     = "externalidp:state:"
	externalIdPStateTTL     = 10 * time.Minute
)

// externalIdPState 是一次上游 OIDC 授权中途保存的上下文（按 state 键存于共享缓存）。
type externalIdPState struct {
	Binding   string `json:"b"`
	Verifier  string `json:"v"`
	Nonce     string `json:"n"`
	ReturnURL string `json:"r"`
}

// loadExternalIdP 读取上游 OIDC IdP 配置（单行）。未配置时返回零值结构。
func (h *Handler) loadExternalIdP() *models.ExternalIdP {
	var c models.ExternalIdP
	err := h.db.NewSelect().Model(&c).Order("id ASC").Limit(1).Scan(context.Background())
	if err != nil {
		return &models.ExternalIdP{}
	}
	return &c
}

// externalIdPReady 判断上游 IdP 配置是否可用（启用且必填项齐备）。
func (h *Handler) externalIdPReady(c *models.ExternalIdP) bool {
	if c == nil || !c.Enabled {
		return false
	}
	return h.externalIdPEffectiveIssuer(c) != "" &&
		h.externalIdPEffectiveClientID(c) != "" &&
		strings.TrimSpace(h.externalIdPDecryptedSecret(c)) != ""
}

func (h *Handler) externalIdPEffectiveIssuer(c *models.ExternalIdP) string {
	if env := strings.TrimSpace(h.cfg.UpstreamIdPIssuerURL); env != "" {
		return env
	}
	return strings.TrimSpace(c.IssuerURL)
}

func (h *Handler) externalIdPEffectiveClientID(c *models.ExternalIdP) string {
	if env := strings.TrimSpace(h.cfg.UpstreamIdPClientID); env != "" {
		return env
	}
	return strings.TrimSpace(c.ClientID)
}

func (h *Handler) externalIdPDecryptedSecret(c *models.ExternalIdP) string {
	if env := h.cfg.UpstreamIdPClientSecret; env != "" {
		return env
	}
	return secretpkg.Decrypt(c.ClientSecret)
}

func (h *Handler) externalIdPClient(c *models.ExternalIdP, redirectURI string) *upstreamoidc.Client {
	secret := h.externalIdPDecryptedSecret(c)
	clientID := h.externalIdPEffectiveClientID(c)
	issuer := h.externalIdPEffectiveIssuer(c)
	scopes := c.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	return upstreamoidc.New(upstreamoidc.Config{
		IssuerURL:    issuer,
		ClientID:     clientID,
		ClientSecret: secret,
		RedirectURL:  redirectURI,
		Scopes:       scopes,
		AuthMethod:   c.AuthMethod,
		HTTPClient:   h.proxyClientForProvider(&models.OAuthProvider{UseProxy: c.UseProxy}),
	})
}

// handleExternalIdPAuthorize 发起企业 SSO 登录（标准 OIDC Auth Code + PKCE）。
func (h *Handler) handleExternalIdPAuthorize(w http.ResponseWriter, r *http.Request) {
	cfg := h.loadExternalIdP()
	if !h.externalIdPReady(cfg) {
		providerErrorPage(w, http.StatusBadRequest, "企业 SSO 暂不可用", "企业 SSO 尚未启用或配置不完整，请联系站点管理员。", "/sign-in", "返回登录")
		return
	}
	redirectURI := h.providerRedirectURL(r, externalIdPProviderType)
	client := h.externalIdPClient(cfg, redirectURI)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	meta, err := client.Discover(ctx)
	if err != nil {
		log.Printf("❌ [SSO] 上游 discovery 失败: %v", err)
		h.logEvent(r, 0, &models.Event{
			Type:     "sso.discovery_failed",
			Summary:  "企业 SSO 登录失败：无法获取上游 discovery 文档",
			Metadata: map[string]string{"issuer": cfg.IssuerURL},
		})
		providerErrorPage(w, http.StatusBadGateway, "企业 SSO 暂不可用", "无法连接上游身份提供商，请稍后再试或联系管理员。", "/sign-in", "返回登录")
		return
	}
	state := auth.RandomToken(32)
	nonce := auth.RandomToken(32)
	verifier, challenge := upstreamoidc.GeneratePKCE()
	binding := auth.RandomToken(16)
	payload, _ := json.Marshal(externalIdPState{
		Binding:   binding,
		Verifier:  verifier,
		Nonce:     nonce,
		ReturnURL: parseReturnURL(r.URL.Query().Get("returnUrl")),
	})
	h.cache.Set(r.Context(), externalIdPStateKey+state, string(payload), externalIdPStateTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.OAuthStateCookieName,
		Value:    binding,
		Path:     "/",
		MaxAge:   600,
		Expires:  db.Now().Add(externalIdPStateTTL),
		HttpOnly: true,
		Secure:   h.cookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, client.BuildAuthorizeURL(meta, state, nonce, challenge), http.StatusFound)
}

// handleExternalIdPCallback 处理上游 OIDC 回调：校验 state/nonce/PKCE、验签
// id_token、取 userinfo、映射/创建本地用户并建立既有会话。
func (h *Handler) handleExternalIdPCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		http.Error(w, "missing state", http.StatusBadRequest)
		return
	}
	raw, ok := h.cache.GetDel(r.Context(), externalIdPStateKey+state)
	if !ok {
		providerErrorPage(w, http.StatusBadRequest, "登录已失效", "登录请求已过期或已被使用，请重新发起企业 SSO 登录。", "/sign-in", "返回登录")
		return
	}
	var st externalIdPState
	if err := json.Unmarshal([]byte(raw), &st); err != nil || st.Binding == "" || st.Binding != h.oauthStateBinding(r) {
		providerErrorPage(w, http.StatusBadRequest, "登录校验失败", "登录状态校验失败，请重新发起企业 SSO 登录。", "/sign-in", "返回登录")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: h.cfg.OAuthStateCookieName, Value: "", Path: "/",
		MaxAge: -1, Expires: time.Unix(0, 0), HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	if e := r.URL.Query().Get("error"); e != "" {
		desc := r.URL.Query().Get("error_description")
		h.logEvent(r, 0, &models.Event{
			Type:     "sso.login_failed",
			Summary:  "企业 SSO 上游拒绝授权",
			Metadata: map[string]string{"error": e, "errorDescription": desc},
		})
		providerErrorPage(w, http.StatusForbidden, "企业 SSO 登录未完成", "上游身份提供商未授权本次登录："+e, "/sign-in", "返回登录")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		providerErrorPage(w, http.StatusBadRequest, "登录失败", "上游回调缺少授权码。", "/sign-in", "返回登录")
		return
	}
	cfg := h.loadExternalIdP()
	if !h.externalIdPReady(cfg) {
		providerErrorPage(w, http.StatusBadRequest, "企业 SSO 暂不可用", "企业 SSO 尚未启用或配置不完整，请联系站点管理员。", "/sign-in", "返回登录")
		return
	}
	redirectURI := h.providerRedirectURL(r, externalIdPProviderType)
	client := h.externalIdPClient(cfg, redirectURI)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	meta, err := client.Discover(ctx)
	if err != nil {
		log.Printf("❌ [SSO] 上游 discovery 失败: %v", err)
		h.ssoFailure(w, r, "discovery", "无法获取上游 discovery 文档")
		return
	}
	tr, err := client.ExchangeCode(ctx, meta, code, st.Verifier)
	if err != nil {
		log.Printf("❌ [SSO] 授权码交换失败: %v", err)
		h.ssoFailure(w, r, "token_exchange", "授权码交换失败")
		return
	}
	jwks, err := client.FetchJWKS(ctx, meta)
	if err != nil {
		log.Printf("❌ [SSO] 获取上游 JWKS 失败: %v", err)
		h.ssoFailure(w, r, "jwks", "无法获取上游签名公钥")
		return
	}
	verified, err := upstreamoidc.VerifyIDToken(tr.IDToken, jwks, meta.Issuer, h.externalIdPEffectiveClientID(cfg), st.Nonce, time.Now())
	if err != nil {
		log.Printf("❌ [SSO] id_token 校验失败: %v", err)
		h.ssoFailure(w, r, "id_token_invalid", "id_token 校验失败")
		return
	}
	claims := map[string]any{}
	for k, v := range verified.Extra {
		claims[k] = v
	}
	claims["sub"] = verified.Subject
	// 上游 userinfo 用于补充 id_token 未携带的 claim（失败时若 id_token 已够用则继续）。
	if ui, uiErr := client.FetchUserInfo(ctx, meta, tr.AccessToken); uiErr != nil {
		log.Printf("⚠️ [SSO] 获取上游 userinfo 失败（使用 id_token claims）: %v", uiErr)
	} else {
		for k, v := range ui {
			if _, exists := claims[k]; !exists {
				claims[k] = v
			}
		}
		claims["sub"] = verified.Subject
	}
	// 若管理员在环境变量覆盖了 client id，校验时也应以覆盖值为准。
	u, isNew, bound, denyReason, err := h.resolveExternalIdPUser(r.Context(), cfg, claims)
	if err != nil {
		log.Printf("❌ [SSO] 本地用户映射失败: %v", err)
		h.ssoFailure(w, r, "user_mapping", "用户映射失败")
		return
	}
	if denyReason != "" {
		h.logEvent(r, 0, &models.Event{
			Type:     "sso.login_failed",
			Summary:  "企业 SSO 登录被拒绝",
			Metadata: map[string]string{"reason": denyReason, "sub": verified.Subject},
		})
		h.audit(r, "failure", "auth", "external_sso_login", 0, "拒绝原因="+denyReason)
		providerErrorPage(w, http.StatusForbidden, "无法完成登录", denyReason, "/sign-in", "返回登录")
		return
	}
	if _, err := h.issueSession(w, r, u, "externalIdP"); err != nil {
		providerErrorPage(w, http.StatusInternalServerError, "登录失败", "会话创建失败，请重试。", "/sign-in", "返回登录")
		return
	}
	metaMap := map[string]string{"method": "externalIdP", "provider": externalIdPProviderType, "issuer": meta.Issuer}
	if isNew {
		metaMap["provisioned"] = "true"
	}
	if bound {
		metaMap["bound"] = "true"
	}
	h.logEvent(r, u.ID, &models.Event{
		Type:     "login.success",
		Summary:  "企业 SSO 登录成功",
		Metadata: metaMap,
	})
	if isNew {
		h.logEvent(r, u.ID, &models.Event{
			Type:     "sso.user_provisioned",
			Summary:  "企业 SSO 自动创建本地用户",
			Metadata: map[string]string{"username": u.Username, "sub": verified.Subject},
		})
	}
	if bound {
		h.logEvent(r, u.ID, &models.Event{
			Type:     "sso.identity_bound",
			Summary:  "企业 SSO 身份已绑定到本地用户",
			Metadata: map[string]string{"username": u.Username, "sub": verified.Subject},
		})
	}
	h.audit(r, "success", "auth", "external_sso_login", u.ID, "用户名="+u.Username+" provider="+meta.Issuer)
	returnURL := parseReturnURL(st.ReturnURL)
	http.Redirect(w, r, returnURL, http.StatusFound)
}

func (h *Handler) ssoFailure(w http.ResponseWriter, r *http.Request, stage, detail string) {
	h.logEvent(r, 0, &models.Event{
		Type:     "sso.login_failed",
		Summary:  "企业 SSO 登录失败",
		Metadata: map[string]string{"stage": stage, "detail": detail},
	})
	h.audit(r, "failure", "auth", "external_sso_login", 0, "失败阶段="+stage)
	providerErrorPage(w, http.StatusBadGateway, "企业 SSO 登录失败", detail+"，请重试或联系管理员。", "/sign-in", "返回登录")
}

// resolveExternalIdPUser 按配置的 claim 将上游身份映射到本地用户：
//  1. 已绑定过 (external-idp, sub) → 直接命中；
//  2. 按 username / email claim 匹配本地既有用户 → 绑定身份；
//  3. 未匹配且开启 AutoProvision → 自动建号；否则拒绝。
//
// 返回 isNew（本次新建用户）、bound（本次新绑定到既有用户）、denyReason（业务拒绝原因）。
func (h *Handler) resolveExternalIdPUser(ctx context.Context, cfg *models.ExternalIdP, claims map[string]any) (*models.User, bool, bool, string, error) {
	sub := claimString(claims, "sub")
	if sub == "" {
		return nil, false, false, "上游身份缺少 sub", nil
	}
	usernameClaim := firstNonEmpty(cfg.UsernameClaim, "preferred_username")
	emailClaim := firstNonEmpty(cfg.EmailClaim, "email")
	nameClaim := firstNonEmpty(cfg.NameClaim, "name")
	rawUsername := claimString(claims, usernameClaim)
	if rawUsername == "" {
		rawUsername = claimString(claims, "preferred_username")
	}
	email := strings.TrimSpace(claimString(claims, emailClaim))
	displayName := strings.TrimSpace(claimString(claims, nameClaim))
	if displayName == "" {
		displayName = firstNonEmpty(claimString(claims, "name"), rawUsername, sub)
	}
	avatar := strings.TrimSpace(claimString(claims, "picture"))
	emailVerified := claimBool(claims["email_verified"])

	// 1. 已有 SSO 身份绑定
	var idn models.Identity
	err := h.db.NewSelect().Model(&idn).
		Where("provider = ? AND provider_uid = ?", externalIdPProviderType, sub).
		Order("created_at ASC").Limit(1).Scan(ctx)
	if err == nil {
		var u models.User
		if err := h.db.NewSelect().Model(&u).Where("id = ?", idn.UserID).Scan(ctx); err != nil {
			return nil, false, false, "绑定的本地用户不存在", nil
		}
		if u.Disabled {
			return nil, false, false, "账号已被停用，请联系管理员", nil
		}
		return &u, false, false, "", nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, false, "", err
	}

	// 2. 按配置的 claim 映射到既有本地用户
	var u models.User
	found := false
	if rawUsername != "" {
		if err := h.db.NewSelect().Model(&u).Where("username = ?", rawUsername).Scan(ctx); err == nil {
			found = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, false, "", err
		}
	}
	if !found && email != "" && emailVerified {
		if err := h.db.NewSelect().Model(&u).Where("lower(email) = lower(?)", email).Scan(ctx); err == nil {
			found = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, false, "", err
		}
	}
	if found {
		if u.Disabled {
			return nil, false, false, "账号已被停用，请联系管理员", nil
		}
		// 同一用户已绑定其他上游 subject：拒绝覆盖，避免身份混淆。
		n, err := h.db.NewSelect().Model((*models.Identity)(nil)).
			Where("user_id = ? AND provider = ? AND provider_uid <> ?", u.ID, externalIdPProviderType, sub).
			Count(ctx)
		if err != nil {
			return nil, false, false, "", err
		}
		if n > 0 {
			return nil, false, false, "该本地账号已绑定其他企业 SSO 身份", nil
		}
		idn := &models.Identity{
			ID:          auth.NewID(),
			UserID:      u.ID,
			Provider:    externalIdPProviderType,
			ProviderUID: sub,
			DisplayName: displayName,
			AvatarURL:   avatar,
			Email:       email,
			CreatedAt:   db.Now(),
		}
		if _, err := h.db.NewInsert().Model(idn).Exec(ctx); err != nil {
			return nil, false, false, "", err
		}
		return &u, false, true, "", nil
	}

	// 3. 未匹配：按开关决定自动建号或拒绝
	if !cfg.AutoProvision {
		return nil, false, false, "未找到对应的本地账号，且未开启自动创建账号，请联系管理员", nil
	}
	username := rawUsername
	if validateUsername(username) != "" {
		username = safeUsername("externalidp", sub)
	}
	if n, err := h.db.NewSelect().Model((*models.User)(nil)).Where("username = ?", username).Count(ctx); err == nil && n > 0 {
		username = safeUsername("externalidp", sub)
	}
	if email != "" {
		if n, err := h.db.NewSelect().Model((*models.User)(nil)).Where("lower(email) = lower(?)", email).Count(ctx); err == nil && n > 0 {
			email = ""
		}
	}
	created := models.User{
		Username:      username,
		DisplayName:   auth.FirstNonEmpty(displayName, username),
		Email:         strings.ToLower(email),
		EmailVerified: emailVerified && email != "",
		AvatarURL:     auth.FirstNonEmpty(avatar, defaultAvatarURL),
		PasswordSet:   false,
	}
	if err := h.createUser(ctx, &created); err != nil {
		return nil, false, false, "", err
	}
	newIdentity := &models.Identity{
		ID:          auth.NewID(),
		UserID:      created.ID,
		Provider:    externalIdPProviderType,
		ProviderUID: sub,
		DisplayName: displayName,
		AvatarURL:   avatar,
		Email:       email,
		CreatedAt:   db.Now(),
	}
	if _, err := h.db.NewInsert().Model(newIdentity).Exec(ctx); err != nil {
		return nil, false, false, "", err
	}
	return &created, true, false, "", nil
}

func claimString(claims map[string]any, key string) string {
	if key == "" {
		return ""
	}
	v, ok := claims[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

func claimBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true") || t == "1"
	case float64:
		return t != 0
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
