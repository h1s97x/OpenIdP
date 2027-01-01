package handler

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	secretpkg "github.com/h1s97x/openidp/api/internal/appcrypto"
	"github.com/h1s97x/openidp/api/internal/models"
)

// ---- Admin: 企业 SSO 上游 OIDC IdP 配置 ----

func (h *Handler) externalIdPPayload(r *http.Request, c *models.ExternalIdP) map[string]any {
	secret := h.externalIdPDecryptedSecret(c)
	displayName := c.DisplayName
	if env := strings.TrimSpace(h.cfg.UpstreamIdPDisplayName); env != "" {
		displayName = env
	}
	issuer := h.externalIdPEffectiveIssuer(c)
	return map[string]any{
		"id":            c.ID,
		"enabled":       c.Enabled,
		"displayName":   displayName,
		"logoUrl":       c.LogoURL,
		"issuerUrl":     issuer,
		"discoveryUrl":  upstreamDiscoveryURL(issuer),
		"clientId":      h.externalIdPEffectiveClientID(c),
		"authMethod":    firstNonEmpty(c.AuthMethod, "client_secret_post"),
		"scopes":        externalIdPScopes(c),
		"usernameClaim": firstNonEmpty(c.UsernameClaim, "preferred_username"),
		"emailClaim":    firstNonEmpty(c.EmailClaim, "email"),
		"nameClaim":     firstNonEmpty(c.NameClaim, "name"),
		"groupsClaim":   firstNonEmpty(c.GroupsClaim, "groups"),
		"autoProvision": c.AutoProvision,
		"useProxy":      c.UseProxy,
		"secretSet":     strings.TrimSpace(secret) != "",
		"ready":         h.externalIdPReady(c),
		"callbackUrl":   h.providerRedirectURL(r, externalIdPProviderType),
		"envOverride": map[string]bool{
			"issuerUrl":    strings.TrimSpace(h.cfg.UpstreamIdPIssuerURL) != "",
			"clientId":     strings.TrimSpace(h.cfg.UpstreamIdPClientID) != "",
			"clientSecret": strings.TrimSpace(h.cfg.UpstreamIdPClientSecret) != "",
		},
	}
}

func externalIdPScopes(c *models.ExternalIdP) []string {
	if len(c.Scopes) > 0 {
		return c.Scopes
	}
	return []string{"openid", "profile", "email"}
}

func upstreamDiscoveryURL(issuer string) string {
	v := strings.TrimSpace(issuer)
	if v == "" {
		return ""
	}
	if strings.HasSuffix(v, "/.well-known/openid-configuration") {
		return v
	}
	return strings.TrimRight(v, "/") + "/.well-known/openid-configuration"
}

// GET /api/v1/admin/external-idp
func (h *Handler) handleAdminGetExternalIdP(w http.ResponseWriter, r *http.Request) {
	if _, authorized := h.requireAdmin(r); !authorized {
		adminForbidden(w, r)
		return
	}
	cfg := h.loadExternalIdP()
	ok(w, r, h.externalIdPPayload(r, cfg))
}

// PUT /api/v1/admin/external-idp
// 保存企业 SSO 上游 OIDC IdP 配置。clientSecret 留空表示保持原值不变。
func (h *Handler) handleAdminUpdateExternalIdP(w http.ResponseWriter, r *http.Request) {
	admin, authorized := h.requireAdmin(r)
	if !authorized {
		adminForbidden(w, r)
		return
	}
	cfg := h.loadExternalIdP()
	var req struct {
		Enabled       *bool    `json:"enabled"`
		DisplayName   *string  `json:"displayName"`
		LogoURL       *string  `json:"logoUrl"`
		IssuerURL     *string  `json:"issuerUrl"`
		ClientID      *string  `json:"clientId"`
		ClientSecret  *string  `json:"clientSecret"`
		AuthMethod    *string  `json:"authMethod"`
		Scopes        []string `json:"scopes"`
		UsernameClaim *string  `json:"usernameClaim"`
		EmailClaim    *string  `json:"emailClaim"`
		NameClaim     *string  `json:"nameClaim"`
		GroupsClaim   *string  `json:"groupsClaim"`
		AutoProvision *bool    `json:"autoProvision"`
		UseProxy      *bool    `json:"useProxy"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.DisplayName != nil {
		cfg.DisplayName = strings.TrimSpace(*req.DisplayName)
	}
	if req.LogoURL != nil {
		v, okLogo := sanitizeAssetURL(*req.LogoURL)
		if !okLogo {
			fail(w, r, http.StatusBadRequest, "provider.logo_invalid", "Logo 地址无效，仅支持站内路径或 http/https 绝对地址")
			return
		}
		cfg.LogoURL = v
	}
	if req.IssuerURL != nil {
		v, okURL := sanitizeProviderEndpoint(*req.IssuerURL)
		if !okURL {
			fail(w, r, http.StatusBadRequest, "provider.endpoint_invalid", "Issuer / Discovery 地址无效，仅支持 http/https 绝对地址")
			return
		}
		cfg.IssuerURL = v
	}
	if req.ClientID != nil {
		cfg.ClientID = strings.TrimSpace(*req.ClientID)
	}
	if req.ClientSecret != nil && *req.ClientSecret != "" {
		cfg.ClientSecret = secretpkg.Encrypt(*req.ClientSecret)
	}
	if req.AuthMethod != nil {
		m := strings.ToLower(strings.TrimSpace(*req.AuthMethod))
		switch m {
		case "":
			m = "client_secret_post"
		case "client_secret_post", "client_secret_basic":
		default:
			fail(w, r, http.StatusBadRequest, "provider.auth_method_invalid", "客户端认证方式仅支持 client_secret_post 或 client_secret_basic")
			return
		}
		cfg.AuthMethod = m
	}
	if req.AuthMethod == nil && cfg.AuthMethod == "" {
		cfg.AuthMethod = "client_secret_post"
	}
	if req.Scopes != nil {
		scopes, okScopes := sanitizeProviderScopes(req.Scopes)
		if !okScopes {
			fail(w, r, http.StatusBadRequest, "provider.scopes_invalid", "权限范围含非法字符或条目过多")
			return
		}
		cfg.Scopes = scopes
	}
	if req.UsernameClaim != nil {
		cfg.UsernameClaim = strings.TrimSpace(*req.UsernameClaim)
	}
	if req.EmailClaim != nil {
		cfg.EmailClaim = strings.TrimSpace(*req.EmailClaim)
	}
	if req.NameClaim != nil {
		cfg.NameClaim = strings.TrimSpace(*req.NameClaim)
	}
	if req.GroupsClaim != nil {
		cfg.GroupsClaim = strings.TrimSpace(*req.GroupsClaim)
	}
	if req.AutoProvision != nil {
		cfg.AutoProvision = *req.AutoProvision
	} else if cfg.ID == 0 {
		cfg.AutoProvision = true
	}
	if req.UseProxy != nil {
		if *req.UseProxy && !h.providerProxyReady() {
			fail(w, r, http.StatusBadRequest, "proxy.not_configured", "尚未配置系统代理，请先在系统设置的代理设置中完成配置")
			return
		}
		cfg.UseProxy = *req.UseProxy
	}
	if cfg.DisplayName == "" {
		cfg.DisplayName = "企业 SSO 登录"
	}
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = "preferred_username"
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = "email"
	}
	if cfg.NameClaim == "" {
		cfg.NameClaim = "name"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if cfg.Enabled {
		if h.externalIdPEffectiveIssuer(cfg) == "" || h.externalIdPEffectiveClientID(cfg) == "" || strings.TrimSpace(h.externalIdPDecryptedSecret(cfg)) == "" {
			fail(w, r, http.StatusBadRequest, "provider.not_configured", "启用前需填写 Issuer / Discovery 地址、Client ID 与 Client Secret")
			return
		}
	}
	now := time.Now()
	if cfg.ID == 0 {
		cfg.CreatedAt = now
		cfg.UpdatedAt = now
		if _, err := h.db.NewInsert().Model(cfg).Exec(r.Context()); err != nil {
			internal(w, r, err)
			return
		}
	} else {
		cfg.UpdatedAt = now
		if _, err := h.db.NewUpdate().Model(cfg).WherePK().Exec(r.Context()); err != nil {
			internal(w, r, err)
			return
		}
	}
	h.logEvent(r, admin.ID, &models.Event{
		Type:    "admin.external_idp_updated",
		Summary: "管理员更新企业 SSO（上游 OIDC）配置",
		Metadata: map[string]string{
			"enabled":   strconv.FormatBool(cfg.Enabled),
			"issuerUrl": cfg.IssuerURL,
		},
	})
	h.auditConfigChange(r, "external_idp", "update", admin.ID, []string{"enabled", "issuerUrl", "clientId", "clientSecret", "authMethod", "scopes", "claims", "autoProvision", "useProxy"})
	ok(w, r, h.externalIdPPayload(r, cfg))
}

// ---- Admin: 权限组（groups / memberships / 每应用角色映射） ----

type groupRow struct {
	models.Group
	MemberCount int `bun:"member_count" json:"memberCount"`
}

// GET /api/v1/admin/groups
func (h *Handler) handleAdminGroupsList(w http.ResponseWriter, r *http.Request) {
	if _, authorized := h.requireAdmin(r); !authorized {
		adminForbidden(w, r)
		return
	}
	var groups []models.Group
	if err := h.db.NewSelect().Model(&groups).Order("name ASC").Scan(r.Context()); err != nil {
		internal(w, r, err)
		return
	}
	rows := make([]groupRow, 0, len(groups))
	for _, g := range groups {
		n, _ := h.db.NewSelect().Model((*models.GroupMember)(nil)).Where("group_id = ?", g.ID).Count(r.Context())
		rows = append(rows, groupRow{Group: g, MemberCount: n})
	}
	ok(w, r, rows)
}

type groupReq struct {
	Name        *string `json:"name"`
	DisplayName *string `json:"displayName"`
	Description *string `json:"description"`
}

// POST /api/v1/admin/groups
func (h *Handler) handleAdminCreateGroup(w http.ResponseWriter, r *http.Request) {
	admin, authorized := h.requireAdmin(r)
	if !authorized {
		adminForbidden(w, r)
		return
	}
	var req groupReq
	if !decodeJSON(w, r, &req) {
		return
	}
	name := ""
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if msg := validateGroupName(name); msg != "" {
		fail(w, r, http.StatusBadRequest, "group.invalid_name", msg)
		return
	}
	n, _ := h.db.NewSelect().Model((*models.Group)(nil)).Where("name = ?", name).Count(r.Context())
	if n > 0 {
		fail(w, r, http.StatusConflict, "group.exists", "同名权限组已存在")
		return
	}
	now := time.Now()
	g := &models.Group{
		Name:        name,
		DisplayName: strings.TrimSpace(derefString(req.DisplayName)),
		Description: strings.TrimSpace(derefString(req.Description)),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if g.DisplayName == "" {
		g.DisplayName = g.Name
	}
	if _, err := h.db.NewInsert().Model(g).Exec(r.Context()); err != nil {
		internal(w, r, err)
		return
	}
	h.logEvent(r, admin.ID, &models.Event{
		Type:     "admin.group_created",
		Summary:  "管理员创建权限组",
		Metadata: map[string]string{"groupId": strconv.FormatInt(g.ID, 10), "name": g.Name},
	})
	ok(w, r, g)
}

// PATCH /api/v1/admin/groups/{id}
func (h *Handler) handleAdminUpdateGroup(w http.ResponseWriter, r *http.Request) {
	admin, authorized := h.requireAdmin(r)
	if !authorized {
		adminForbidden(w, r)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		fail(w, r, http.StatusBadRequest, "request.invalid_path", "无效的组 ID")
		return
	}
	var g models.Group
	if err := h.db.NewSelect().Model(&g).Where("id = ?", id).Scan(r.Context()); err != nil {
		fail(w, r, http.StatusNotFound, "group.not_found", "权限组不存在")
		return
	}
	var req groupReq
	if !decodeJSON(w, r, &req) {
		return
	}
	oldName := g.Name
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if msg := validateGroupName(name); msg != "" {
			fail(w, r, http.StatusBadRequest, "group.invalid_name", msg)
			return
		}
		if name != g.Name {
			n, _ := h.db.NewSelect().Model((*models.Group)(nil)).Where("name = ? AND id <> ?", name, id).Count(r.Context())
			if n > 0 {
				fail(w, r, http.StatusConflict, "group.exists", "同名权限组已存在")
				return
			}
			g.Name = name
		}
	}
	if req.DisplayName != nil {
		g.DisplayName = strings.TrimSpace(*req.DisplayName)
	}
	if req.Description != nil {
		g.Description = strings.TrimSpace(*req.Description)
	}
	g.UpdatedAt = time.Now()
	if _, err := h.db.NewUpdate().Model(&g).WherePK().Exec(r.Context()); err != nil {
		internal(w, r, err)
		return
	}
	h.logEvent(r, admin.ID, &models.Event{
		Type:     "admin.group_updated",
		Summary:  "管理员更新权限组",
		Metadata: map[string]string{"groupId": strconv.FormatInt(g.ID, 10), "name": g.Name, "oldName": oldName},
	})
	ok(w, r, g)
}

// DELETE /api/v1/admin/groups/{id}
func (h *Handler) handleAdminDeleteGroup(w http.ResponseWriter, r *http.Request) {
	admin, authorized := h.requireAdmin(r)
	if !authorized {
		adminForbidden(w, r)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		fail(w, r, http.StatusBadRequest, "request.invalid_path", "无效的组 ID")
		return
	}
	var g models.Group
	if err := h.db.NewSelect().Model(&g).Where("id = ?", id).Scan(r.Context()); err != nil {
		fail(w, r, http.StatusNotFound, "group.not_found", "权限组不存在")
		return
	}
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		internal(w, r, err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.NewDelete().Model((*models.GroupMember)(nil)).Where("group_id = ?", id).Exec(r.Context()); err != nil {
		internal(w, r, err)
		return
	}
	if _, err := tx.NewDelete().Model((*models.GroupRoleMapping)(nil)).Where("group_id = ?", id).Exec(r.Context()); err != nil {
		internal(w, r, err)
		return
	}
	if _, err := tx.NewDelete().Model((*models.Group)(nil)).Where("id = ?", id).Exec(r.Context()); err != nil {
		internal(w, r, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internal(w, r, err)
		return
	}
	h.logEvent(r, admin.ID, &models.Event{
		Type:     "admin.group_deleted",
		Summary:  "管理员删除权限组",
		Metadata: map[string]string{"groupId": strconv.FormatInt(id, 10), "name": g.Name},
	})
	ok(w, r, map[string]any{"success": true})
}

// GET /api/v1/admin/groups/{id}/members
func (h *Handler) handleAdminGroupMembers(w http.ResponseWriter, r *http.Request) {
	if _, authorized := h.requireAdmin(r); !authorized {
		adminForbidden(w, r)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		fail(w, r, http.StatusBadRequest, "request.invalid_path", "无效的组 ID")
		return
	}
	if n, _ := h.db.NewSelect().Model((*models.Group)(nil)).Where("id = ?", id).Count(r.Context()); n == 0 {
		fail(w, r, http.StatusNotFound, "group.not_found", "权限组不存在")
		return
	}
	type memberRow struct {
		UserID      int64     `bun:"user_id" json:"userId"`
		Username    string    `bun:"username" json:"username"`
		DisplayName string    `bun:"display_name" json:"displayName"`
		Email       string    `bun:"email" json:"email"`
		CreatedAt   time.Time `bun:"created_at" json:"createdAt"`
	}
	var rows []memberRow
	err = h.db.NewSelect().
		Model((*models.GroupMember)(nil)).
		ColumnExpr("gm.user_id AS user_id").
		ColumnExpr("COALESCE(u.username, '') AS username").
		ColumnExpr("COALESCE(u.display_name, '') AS display_name").
		ColumnExpr("COALESCE(u.email, '') AS email").
		ColumnExpr("gm.created_at AS created_at").
		Join("LEFT JOIN users AS u ON u.id = gm.user_id").
		Where("gm.group_id = ?", id).
		Order("gm.created_at ASC").
		Scan(r.Context(), &rows)
	if err != nil {
		internal(w, r, err)
		return
	}
	if rows == nil {
		rows = []memberRow{}
	}
	ok(w, r, rows)
}

// POST /api/v1/admin/groups/{id}/members  {userId} 或 {username}
func (h *Handler) handleAdminAddGroupMember(w http.ResponseWriter, r *http.Request) {
	admin, authorized := h.requireAdmin(r)
	if !authorized {
		adminForbidden(w, r)
		return
	}
	groupID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		fail(w, r, http.StatusBadRequest, "request.invalid_path", "无效的组 ID")
		return
	}
	var g models.Group
	if err := h.db.NewSelect().Model(&g).Where("id = ?", groupID).Scan(r.Context()); err != nil {
		fail(w, r, http.StatusNotFound, "group.not_found", "权限组不存在")
		return
	}
	var req struct {
		UserID   int64  `json:"userId"`
		Username string `json:"username"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	var u models.User
	if req.UserID > 0 {
		if err := h.db.NewSelect().Model(&u).Where("id = ?", req.UserID).Scan(r.Context()); err != nil {
			fail(w, r, http.StatusNotFound, "admin.user_not_found", "用户不存在")
			return
		}
	} else if uname := strings.TrimSpace(req.Username); uname != "" {
		if err := h.db.NewSelect().Model(&u).Where("username = ?", uname).Scan(r.Context()); err != nil {
			fail(w, r, http.StatusNotFound, "admin.user_not_found", "用户不存在")
			return
		}
	} else {
		fail(w, r, http.StatusBadRequest, "group.member_required", "请指定 userId 或 username")
		return
	}
	n, _ := h.db.NewSelect().Model((*models.GroupMember)(nil)).
		Where("group_id = ? AND user_id = ?", groupID, u.ID).Count(r.Context())
	if n > 0 {
		fail(w, r, http.StatusConflict, "group.member_exists", "该用户已在组内")
		return
	}
	m := &models.GroupMember{GroupID: groupID, UserID: u.ID, CreatedAt: time.Now()}
	if _, err := h.db.NewInsert().Model(m).Exec(r.Context()); err != nil {
		internal(w, r, err)
		return
	}
	h.logEvent(r, admin.ID, &models.Event{
		Type:    "admin.group_member_added",
		Summary: "管理员添加权限组成员",
		Metadata: map[string]string{
			"groupId":   strconv.FormatInt(groupID, 10),
			"groupName": g.Name,
			"userId":    strconv.FormatInt(u.ID, 10),
			"username":  u.Username,
		},
	})
	ok(w, r, map[string]any{"success": true, "groupId": groupID, "userId": u.ID})
}

// DELETE /api/v1/admin/groups/{id}/members/{userId}
func (h *Handler) handleAdminRemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	admin, authorized := h.requireAdmin(r)
	if !authorized {
		adminForbidden(w, r)
		return
	}
	groupID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		fail(w, r, http.StatusBadRequest, "request.invalid_path", "无效的组 ID")
		return
	}
	userID, err := strconv.ParseInt(chi.URLParam(r, "userId"), 10, 64)
	if err != nil {
		fail(w, r, http.StatusBadRequest, "request.invalid_path", "无效的用户 ID")
		return
	}
	res, err := h.db.NewDelete().Model((*models.GroupMember)(nil)).
		Where("group_id = ? AND user_id = ?", groupID, userID).Exec(r.Context())
	if err != nil {
		internal(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		fail(w, r, http.StatusNotFound, "group.member_not_found", "该用户不在组内")
		return
	}
	h.logEvent(r, admin.ID, &models.Event{
		Type:    "admin.group_member_removed",
		Summary: "管理员移除权限组成员",
		Metadata: map[string]string{
			"groupId": strconv.FormatInt(groupID, 10),
			"userId":  strconv.FormatInt(userID, 10),
		},
	})
	ok(w, r, map[string]any{"success": true})
}

// GET /api/v1/admin/users/{id}/groups  按用户查其所属组（含角色映射）
func (h *Handler) handleAdminUserGroups(w http.ResponseWriter, r *http.Request) {
	if _, authorized := h.requireAdmin(r); !authorized {
		adminForbidden(w, r)
		return
	}
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		fail(w, r, http.StatusBadRequest, "request.invalid_path", "无效的用户 ID")
		return
	}
	if n, _ := h.db.NewSelect().Model((*models.User)(nil)).Where("id = ?", userID).Count(r.Context()); n == 0 {
		fail(w, r, http.StatusNotFound, "admin.user_not_found", "用户不存在")
		return
	}
	rows, err := h.userGroupRows(r.Context(), userID)
	if err != nil {
		internal(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		items = append(items, map[string]any{
			"groupId":     row.GroupID,
			"name":        row.Name,
			"displayName": row.DisplayName,
		})
	}
	ok(w, r, items)
}

// GET /api/v1/admin/oauth-clients/{id}/group-mappings
func (h *Handler) handleAdminClientGroupMappings(w http.ResponseWriter, r *http.Request) {
	if _, authorized := h.requireAdmin(r); !authorized {
		adminForbidden(w, r)
		return
	}
	clientID := chi.URLParam(r, "id")
	if n, _ := h.db.NewSelect().Model((*models.OAuthClient)(nil)).Where("id = ?", clientID).Count(r.Context()); n == 0 {
		fail(w, r, http.StatusNotFound, "admin.client_not_found", "应用不存在")
		return
	}
	type mappingRow struct {
		GroupID     int64  `bun:"group_id" json:"groupId"`
		Role        string `bun:"role" json:"role"`
		GroupName   string `bun:"group_name" json:"groupName"`
		DisplayName string `bun:"display_name" json:"displayName"`
	}
	var rows []mappingRow
	err := h.db.NewSelect().
		Model((*models.GroupRoleMapping)(nil)).
		ColumnExpr("grm.group_id AS group_id").
		ColumnExpr("grm.role AS role").
		ColumnExpr("COALESCE(g.name, '') AS group_name").
		ColumnExpr("COALESCE(g.display_name, '') AS display_name").
		Join("LEFT JOIN groups AS g ON g.id = grm.group_id").
		Where("grm.client_id = ?", clientID).
		Order("grm.group_id ASC").
		Scan(r.Context(), &rows)
	if err != nil {
		internal(w, r, err)
		return
	}
	if rows == nil {
		rows = []mappingRow{}
	}
	ok(w, r, rows)
}

// PUT /api/v1/admin/oauth-clients/{id}/group-mappings
// 以整体替换方式保存某应用的组→角色映射：{ "mappings": [ {"groupId":1,"role":"admin"} ] }
func (h *Handler) handleAdminUpdateClientGroupMappings(w http.ResponseWriter, r *http.Request) {
	admin, authorized := h.requireAdmin(r)
	if !authorized {
		adminForbidden(w, r)
		return
	}
	clientID := chi.URLParam(r, "id")
	if n, _ := h.db.NewSelect().Model((*models.OAuthClient)(nil)).Where("id = ?", clientID).Count(r.Context()); n == 0 {
		fail(w, r, http.StatusNotFound, "admin.client_not_found", "应用不存在")
		return
	}
	var req struct {
		Mappings []struct {
			GroupID int64  `json:"groupId"`
			Role    string `json:"role"`
		} `json:"mappings"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	seen := map[int64]bool{}
	now := time.Now()
	items := make([]*models.GroupRoleMapping, 0, len(req.Mappings))
	for _, m := range req.Mappings {
		role := strings.TrimSpace(m.Role)
		if m.GroupID <= 0 || role == "" {
			fail(w, r, http.StatusBadRequest, "group.mapping_invalid", "映射项需提供有效的 groupId 与非空 role")
			return
		}
		if seen[m.GroupID] {
			fail(w, r, http.StatusBadRequest, "group.mapping_duplicate", "同一个组不能重复映射")
			return
		}
		seen[m.GroupID] = true
		if n, _ := h.db.NewSelect().Model((*models.Group)(nil)).Where("id = ?", m.GroupID).Count(r.Context()); n == 0 {
			fail(w, r, http.StatusBadRequest, "group.not_found", "映射的权限组不存在")
			return
		}
		items = append(items, &models.GroupRoleMapping{
			GroupID: m.GroupID, ClientID: clientID, Role: role, CreatedAt: now,
		})
	}
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		internal(w, r, err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.NewDelete().Model((*models.GroupRoleMapping)(nil)).Where("client_id = ?", clientID).Exec(r.Context()); err != nil {
		internal(w, r, err)
		return
	}
	for _, it := range items {
		if _, err := tx.NewInsert().Model(it).Exec(r.Context()); err != nil {
			internal(w, r, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		internal(w, r, err)
		return
	}
	h.logEvent(r, admin.ID, &models.Event{
		Type:     "admin.group_mappings_updated",
		Summary:  "管理员更新应用组角色映射",
		Metadata: map[string]string{"clientId": clientID, "count": strconv.Itoa(len(items))},
	})
	ok(w, r, map[string]any{"success": true, "count": len(items)})
}

// ---- 供 OIDC 签发 claims 使用的组查询 ----

type userGroupRow struct {
	GroupID     int64  `bun:"id"`
	Name        string `bun:"name"`
	DisplayName string `bun:"display_name"`
	Role        string `bun:"role"`
}

func (h *Handler) userGroupRows(ctx context.Context, userID int64) ([]userGroupRow, error) {
	var rows []userGroupRow
	err := h.db.NewSelect().
		Model((*models.GroupMember)(nil)).
		ColumnExpr("g.id AS id").
		ColumnExpr("g.name AS name").
		ColumnExpr("g.display_name AS display_name").
		ColumnExpr("'' AS role").
		Join("JOIN groups AS g ON g.id = gm.group_id").
		Where("gm.user_id = ?", userID).
		Order("g.name ASC").
		Scan(ctx, &rows)
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// groupsForUser 返回某用户在指定应用下应下发的组/角色列表：
// 有该应用的角色映射时用映射后的 role，否则用组名；去重并排序。
func (h *Handler) groupsForUser(ctx context.Context, userID int64, clientID string) []string {
	if userID <= 0 {
		return nil
	}
	rows, err := h.userGroupRows(ctx, userID)
	if err != nil || len(rows) == 0 {
		return nil
	}
	roleByGroup := map[int64]string{}
	if clientID != "" {
		var mappings []models.GroupRoleMapping
		if err := h.db.NewSelect().Model(&mappings).Where("client_id = ?", clientID).Scan(ctx); err == nil {
			for _, m := range mappings {
				roleByGroup[m.GroupID] = m.Role
			}
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		val := r.Name
		if role, ok := roleByGroup[r.GroupID]; ok && strings.TrimSpace(role) != "" {
			val = role
		}
		if val == "" || seen[val] {
			continue
		}
		seen[val] = true
		out = append(out, val)
	}
	sort.Strings(out)
	return out
}

func (h *Handler) groupsClaimName() string {
	if h.cfg != nil && strings.TrimSpace(h.cfg.GroupsClaimName) != "" {
		return strings.TrimSpace(h.cfg.GroupsClaimName)
	}
	return "groups"
}

func validateGroupName(name string) string {
	if name == "" {
		return "请填写组名"
	}
	if len(name) > 64 {
		return "组名最多 64 个字符"
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return "组名只能包含字母、数字、短横线、下划线与点"
	}
	return ""
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
