# 作为上游 SSO 代理（Broker）的部署与配置

OpenIdP 除了自身作为 IdP 对外提供 OIDC 认证外，也可以充当 **SSO Broker（身份代理）**：
用一个已接入企业上游 OIDC 身份提供商（IdP）的账号登录 OpenIdP，再由 OpenIdP 以既有
OIDC 授权码流程向各下游业务应用签发 id_token / UserInfo。典型用法是：

```
浏览器 ──▶ 企业上游 OIDC IdP（行内统一认证门户等）
             │  OIDC Auth Code + PKCE
             ▼
           OpenIdP（Broker）
             │  OIDC Auth Code（下游应用）
             ▼
          下游业务应用（用 groups claim 做授权）
```

> **协议范围**：上游仅支持 **OIDC（OpenID Connect）**，具体为 Discovery +
> Authorization Code + PKCE(S256) + JWKS 验签 + UserInfo。**不支持 SAML 2.0 上游**
> （也不支持下上游 SAML 联邦）；若上游只提供 SAML，需要额外部署协议转换网关（如
> Keycloak/Authelia 等将 SAML 转为 OIDC 后再作为 OpenIdP 的上游）。

## 1. 配置项

### 1.1 管理 API（推荐）

管理员登录后调用以下接口配置上游 IdP（所有接口在 `/api/v1/admin` 下，需管理员会话 + CSRF）：

| 方法与路径 | 说明 |
|---|---|
| `GET /api/v1/admin/external-idp` | 读取当前配置（`clientSecret` 不回显，仅返回 `secretSet` 与 `ready`） |
| `PUT /api/v1/admin/external-idp` | 创建/更新配置（`clientSecret` 留空表示保持原值） |

`PUT` 请求体字段（均可用占位符理解，实际部署请填入真实值且不要提交到仓库）：

```json
{
  "enabled": true,
  "displayName": "企业 SSO 登录",
  "logoUrl": "/images/logo.svg",
  "issuerUrl": "https://idp.example.com/realms/corp",
  "clientId": "openidp-broker",
  "clientSecret": "<UPSTREAM_CLIENT_SECRET>",
  "authMethod": "client_secret_post",
  "scopes": ["openid", "profile", "email"],
  "usernameClaim": "preferred_username",
  "emailClaim": "email",
  "nameClaim": "name",
  "groupsClaim": "groups",
  "autoProvision": true,
  "useProxy": false
}
```

字段说明：

- `issuerUrl`：上游 issuer 基址（OpenIdP 自动拼接 `/.well-known/openid-configuration`），
  也可直接填写完整的 discovery 文档地址。
- `authMethod`：令牌端点客户端认证方式，支持 `client_secret_post`（默认，form 表单）
  或 `client_secret_basic`（HTTP Basic）。
- `usernameClaim` / `emailClaim` / `nameClaim`：把上游 id_token / userinfo 的哪些 claim
  映射到本地用户（默认 `preferred_username` / `email` / `name`）。
- `autoProvision`：上游身份映射不到本地既有用户时，是否自动创建本地账号。关闭后未
  匹配的用户会被拒绝登录。
- `useProxy`：上游请求是否走系统代理（需先在「系统设置 → 代理」中配置）。
- `enabled`：启用开关；启用前必须填齐 `issuerUrl`、`clientId`、`clientSecret`。

配置保存后，登录页的「第三方登录」列表中会自动出现 **企业 SSO 登录** 入口，
前端无需额外改动。

### 1.2 环境变量

除管理 API 外，可用 `OPENIDP_` 前缀的环境变量覆盖（适合容器化/编排部署，避免把
secret 写入数据库配置或仓库文件）：

| 环境变量 | 说明 |
|---|---|
| `OPENIDP_UPSTREAM_OIDC_ISSUER_URL` | 覆盖上游 issuer / discovery 地址 |
| `OPENIDP_UPSTREAM_OIDC_CLIENT_ID` | 覆盖上游 Client ID |
| `OPENIDP_UPSTREAM_OIDC_CLIENT_SECRET` | 覆盖上游 Client Secret |
| `OPENIDP_UPSTREAM_OIDC_DISPLAY_NAME` | 覆盖登录页入口显示名 |
| `OPENIDP_GROUPS_CLAIM` | 向下游下发的组 claim 字段名，默认 `groups` |

环境变量优先级高于数据库配置；`GET /api/v1/admin/external-idp` 返回的 `envOverride`
会标记哪些字段当前被环境变量覆盖。

### 1.3 在上游 IdP 登记回调地址

在企业上游 OIDC IdP 中为 OpenIdP 创建一个客户端（confidential client），并登记回调地址：

```
https://<OpenIdP 对外地址>/api/oauth/callback/external-idp
```

- 若使用 `client_secret_post`，上游需启用「client_secret_post」令牌端点认证；
- 若使用 `client_secret_basic`，开启标准 HTTP Basic 客户端认证；
- 上游需提供 `openid` scope；如需本地用户属性，再追加 `profile`、`email`。
- 上游需暴露 Discovery 文档（`/.well-known/openid-configuration`）与 JWKS。

## 2. 联邦登录流程

1. 用户点击登录页「企业 SSO 登录」，OpenIdP 跳转到
   `/api/login/provider/external-idp/authorize`。
2. OpenIdP 拉取上游 Discovery，生成 `state`、`nonce` 与 PKCE
   （`code_verifier` / `code_challenge` S256），把 `state` 与本次浏览器绑定 Cookie
   关联后重定向到上游 `authorization_endpoint`。
3. 上游认证完成后回调 `/api/oauth/callback/external-idp?code=...&state=...`：
   - 校验 `state` 一次性消费且与浏览器绑定 Cookie 一致（防登录 CSRF）；
   - 用授权码 + `code_verifier` 在令牌端点换取 `id_token` / `access_token`；
   - 从上游 JWKS 取公钥，用 go-jose 校验 `id_token` 签名与
     `iss` / `aud` / `nonce` / `exp`；
   - 如有 `userinfo_endpoint`，用 `access_token` 拉取补充 claim（失败时回退到
     id_token claim）。
4. 用户映射与本地建号/绑定：
   - 先按已绑定的 `(provider=external-idp, provider_uid=sub)` 命中本地用户；
   - 否则按配置的 `usernameClaim`（匹配本地用户名）或 `emailClaim`（忽略大小写匹配邮箱）
     绑定既有本地用户；同一本地用户已绑定过其他上游 `sub` 时拒绝，避免身份混淆；
   - 仍未匹配时，`autoProvision=true` 自动创建本地用户（`PasswordSet=false`，仅可 SSO 登录），
     否则拒绝；
   - **停用账号（`disabled=true`）一律拒绝登录**。
5. 使用 OpenIdP 既有的会话机制建立登录态，并写入审计事件（见第 5 节）。

## 3. 组织 / 权限组与 claims 下发

Broker 场景下，下游应用通常需要知道用户在组织里的组/角色，而不是各自维护名单。
OpenIdP 提供轻量的「权限组」模型（不做完整 RBAC）：

- `groups`：组（`name` 唯一、`displayName`、`description`）。
- `group_members`：用户与组的成员关系。
- `group_role_mappings`：某个应用（OAuth Client）下，把组映射为一个角色名。

### 3.1 管理 API

| 方法与路径 | 说明 |
|---|---|
| `GET /api/v1/admin/groups` | 组列表（附带成员数） |
| `POST /api/v1/admin/groups` | 创建组 `{name, displayName?, description?}` |
| `PATCH /api/v1/admin/groups/{id}` | 修改组名 / 显示名 / 描述 |
| `DELETE /api/v1/admin/groups/{id}` | 删除组（同时清理成员与映射） |
| `GET /api/v1/admin/groups/{id}/members` | 组成员列表 |
| `POST /api/v1/admin/groups/{id}/members` | 添加成员：`{userId}` 或 `{username}`，重复添加返回 409 |
| `DELETE /api/v1/admin/groups/{id}/members/{userId}` | 移除成员 |
| `GET /api/v1/admin/users/{id}/groups` | 按用户查询其所属组 |
| `GET /api/v1/admin/oauth-clients/{id}/group-mappings` | 查询应用的组→角色映射 |
| `PUT /api/v1/admin/oauth-clients/{id}/group-mappings` | 整体替换映射：`{"mappings":[{"groupId":1,"role":"admin"}]}` |

### 3.2 claims 下发规则

- 签发 id_token 与 UserInfo 时，若用户在所属应用下存在组/角色，则下发
  `groups` claim（字段名可由 `OPENIDP_GROUPS_CLAIM` 配置）；
- 某应用的组有角色映射时，该组下发映射后的 `role`；没有映射时下发组 `name`；
  结果去重并排序；
- 基本属性仍按既有 scope 门控：`profile` → `preferred_username` / `name` / `picture`，
  `email` → `email` / `email_verified`，`phone` → `phone` / `phone_number_verified`；
- 无组关系的用户不附带空 `groups` claim。

示例：用户属于 `engineering` 组，应用 A 将其映射为 `platform-admin`，则应用 A 拿到的
id_token 中：

```json
{
  "sub": "u_xxx",
  "preferred_username": "alice",
  "name": "Alice",
  "email": "alice@example.com",
  "groups": ["platform-admin"]
}
```

## 4. 典型配置示例：行内 OIDC 门户作为上游

假设行内统一认证门户支持标准 OIDC，issuer 为 `https://sso.corp.example/oidc`，
在门户中为 OpenIdP 注册客户端 `openidp-broker`，回调地址
`https://idp.example.com/api/oauth/callback/external-idp`。

1. 在 OpenIdP 管理后台配置上游（示意）：

   ```http
   PUT /api/v1/admin/external-idp
   Content-Type: application/json
   X-OpenIdP-CSRF: <admin-csrf>

   {
     "enabled": true,
     "displayName": "企业统一登录",
     "issuerUrl": "https://sso.corp.example/oidc",
     "clientId": "openidp-broker",
     "clientSecret": "<UPSTREAM_CLIENT_SECRET>",
     "authMethod": "client_secret_basic",
     "scopes": ["openid", "profile", "email"],
     "usernameClaim": "preferred_username",
     "emailClaim": "email",
     "nameClaim": "name",
     "autoProvision": true
   }
   ```

   或在容器启动环境中设置等价变量：

   ```dotenv
   OPENIDP_UPSTREAM_OIDC_ISSUER_URL=https://sso.corp.example/oidc
   OPENIDP_UPSTREAM_OIDC_CLIENT_ID=openidp-broker
   OPENIDP_UPSTREAM_OIDC_CLIENT_SECRET=<UPSTREAM_CLIENT_SECRET>
   OPENIDP_UPSTREAM_OIDC_DISPLAY_NAME=企业统一登录
   OPENIDP_GROUPS_CLAIM=groups
   ```

2. 登录页出现「企业统一登录」；员工点击后完成行内门户认证，回到 OpenIdP 并自动
   创建/绑定本地账号。
3. 在下游应用（OAuth Client）上配置组角色映射（行内门户不传组时，由管理员在 OpenIdP
   后台按组维护成员）：

   ```http
   POST /api/v1/admin/groups
   {"name": "platform-ops", "displayName": "平台运维"}

   POST /api/v1/admin/groups/{groupId}/members
   {"username": "alice"}

   PUT /api/v1/admin/oauth-clients/{clientId}/group-mappings
   {"mappings": [{"groupId": <groupId>, "role": "platform-admin"}]}
   ```

4. 下游应用按标准 OIDC 接入 OpenIdP，从 id_token / UserInfo 读取 `groups` 做授权。

> 注意：上游若只支持 SAML 2.0，当前版本不支持直接对接，请先在行内网关（如
> Keycloak）将 SAML 代理为 OIDC，再把 OIDC issuer 填到 `issuerUrl`。

## 5. 审计事件

以下操作都会写入既有 `events` 表并参与「审计日志 / 登录安全事件」：

| 事件类型 | 触发时机 |
|---|---|
| `sso.discovery_failed` | 获取上游 discovery 失败 |
| `sso.login_failed` | 上游拒绝授权 / 换码失败 / JWKS 或 id_token 校验失败 / 用户被拒绝（自动建号关闭、账号停用等） |
| `sso.user_provisioned` | 上游用户自动创建本地账号 |
| `sso.identity_bound` | 上游身份绑定到既有本地账号 |
| `login.success` | SSO 登录成功（`metadata.method=externalIdP`） |
| `admin.external_idp_updated` | 管理员更新上游配置 |
| `admin.group_created/updated/deleted` | 组变更 |
| `admin.group_member_added/removed` | 组成员变更 |
| `admin.group_mappings_updated` | 应用组角色映射变更 |

`sso.*` 已纳入登录/安全事件前缀，开启「仅记录登录/安全事件」后仍会保留。

## 6. 安全注意事项

- 上游 `clientSecret` 与其它提供商密钥一致，经应用层加密（`appcrypto`）后落库，
  API 不回显；示例、文档与提交中仅使用占位符。
- 回调强制校验 `state` 绑定 Cookie 与 `nonce`、PKCE S256、id_token 签名与
  `iss/aud/exp`，不满足即拒绝。
- 首次联邦登录默认 **不会** 按未验证邮箱直接接管既有本地账号：只有当上游显式声明
  `email_verified` 或仅按 `preferred_username` 精确匹配时才会绑定，且一个本地账号
  不能同时绑定多个上游 subject；已绑定关系按 `(external-idp, sub)` 重用。
- 账号停用（`disabled=true`）后：SSO 联邦登录拒绝，既有会话失效，密码登录拒绝。
