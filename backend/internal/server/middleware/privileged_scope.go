package middleware

import (
	"context"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/service"

	"github.com/gin-gonic/gin"
)

// ResourceOwnerLookup 按资源 ID 返回其归属用户（owner_user_id）。
// 返回 (nil, nil) 表示资源不存在或未指定归属（均视为特权用户不可访问）。
type ResourceOwnerLookup func(ctx context.Context, id int64) (*int64, error)

// PrivilegedUserScopeDeps 提供 /accounts 与 /groups 资源的归属查询。
type PrivilegedUserScopeDeps struct {
	AccountOwner ResourceOwnerLookup
	GroupOwner   ResourceOwnerLookup
}

// privilegedPathDecision 描述特权用户对某个管理路由的访问判定。
type privilegedPathDecision int

const (
	privilegedPathAllow privilegedPathDecision = iota
	privilegedPathDeny
	privilegedPathCheckAccountOwner
	privilegedPathCheckGroupOwner
)

// PrivilegedUserScope 特权用户（privileged_user）管理面板访问控制中间件。
//
// 设计要点：
//   - 完整管理员（admin）与管理 API Key 直接放行，行为不变；
//   - 特权用户仅可访问：仪表盘（只读）、账号与分组相关路由；
//   - 带路径参数 :id 的账号/分组路由会做归属校验：资源不存在、未指定归属
//     或归属不是调用者本人时，统一返回 404（避免资源存在性泄露）；
//   - 其余管理路由（用户、设置、运维、卡密、批量操作、数据导入导出等）
//     一律 404。
//
// 必须挂在 adminAuth 之后。
func PrivilegedUserScope(deps PrivilegedUserScopeDeps) gin.HandlerFunc {
	return func(c *gin.Context) {
		role, ok := GetUserRoleFromContext(c)
		if !ok {
			AbortWithError(c, 401, "UNAUTHORIZED", "User not found in context")
			return
		}
		// 完整管理员（含 admin API key 认证路径注入的 admin 角色）不受限。
		if role == service.RoleAdmin {
			c.Next()
			return
		}
		if role != service.RolePrivilegedUser {
			AbortWithError(c, 403, "FORBIDDEN", "Admin access required")
			return
		}
		subject, ok := GetAuthSubjectFromContext(c)
		if !ok || subject.UserID <= 0 {
			AbortWithError(c, 403, "FORBIDDEN", "Admin access required")
			return
		}
		// 把特权用户归属标记写入 request context：handler 透传 ctx 到 service 后，
		// service 层据此做 owner 过滤（列表）与 owner 标记（创建）。
		c.Request = c.Request.WithContext(service.WithOwnerScope(c.Request.Context(), subject.UserID))

		decision, idParam := classifyPrivilegedAdminPath(c.FullPath())
		switch decision {
		case privilegedPathAllow:
			c.Next()
			return
		case privilegedPathDeny:
			AbortWithError(c, 404, "INSUFFICIENT_PERMISSIONS", "Resource not available for privileged user")
			return
		case privilegedPathCheckAccountOwner:
			if !requireOwnedResource(c, deps.AccountOwner, subject.UserID, idParam) {
				return
			}
		case privilegedPathCheckGroupOwner:
			if !requireOwnedResource(c, deps.GroupOwner, subject.UserID, idParam) {
				return
			}
		}
		c.Next()
	}
}

// requireOwnedResource 校验路径参数 id 指向的资源是否归属调用者本人。
// 未命中（不存在/未指定归属/归属他人）统一 404，避免存在性泄露。
func requireOwnedResource(c *gin.Context, lookup ResourceOwnerLookup, userID int64, idParam string) bool {
	if lookup == nil {
		AbortWithError(c, 404, "NOT_FOUND", "Resource not found")
		return false
	}
	rawID := c.Param(idParam)
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		AbortWithError(c, 404, "NOT_FOUND", "Resource not found")
		return false
	}
	ownerID, err := lookup(c.Request.Context(), id)
	if err != nil {
		AbortWithError(c, 500, "INTERNAL_ERROR", "Internal server error")
		return false
	}
	if ownerID == nil || *ownerID != userID {
		AbortWithError(c, 404, "NOT_FOUND", "Resource not found")
		return false
	}
	return true
}

// classifyPrivilegedAdminPath 依据注册的路由模板（如 /api/v1/admin/accounts/:id/usage）
// 判定特权用户的访问级别。
func classifyPrivilegedAdminPath(routePattern string) (privilegedPathDecision, string) {
	const adminPrefix = "/api/v1/admin/"
	trimmed := strings.TrimPrefix(routePattern, adminPrefix)
	if trimmed == routePattern {
		// 非管理路由（防御分支）：交由后续权限体系处理。
		return privilegedPathAllow, ""
	}
	segments := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(segments) == 0 || segments[0] == "" {
		return privilegedPathDeny, ""
	}

	switch segments[0] {
	case "dashboard":
		// 仪表盘只读聚合数据，允许访问。
		return privilegedPathAllow, ""
	case "usage":
		// 用量记录按约定对特权用户全量可见（只读查询类路由）。
		// cleanup-tasks 会删除用量数据，属于运维写操作，仍然拒绝。
		if len(segments) > 1 && segments[1] == "cleanup-tasks" {
			return privilegedPathDeny, ""
		}
		return privilegedPathAllow, ""
	case "accounts":
		return classifyPrivilegedSubPath(segments[1:], "id", privilegedPathCheckAccountOwner, privilegedAccountStaticSubPaths)
	case "groups":
		return classifyPrivilegedSubPath(segments[1:], "id", privilegedPathCheckGroupOwner, privilegedGroupStaticSubPaths)
	case "proxies":
		// 代理只读可见：账号创建/编辑表单下拉依赖 GET /admin/proxies/all，
		// 代理无归属概念，全部可见。集合级创建（POST /proxies）、:id 增删改查、
		// /data 导入导出、/:id/test 等运维写操作保持仅管理员。
		if len(segments) == 2 && segments[1] == "all" {
			return privilegedPathAllow, ""
		}
		return privilegedPathDeny, ""
	case "openai":
		return classifyPrivilegedPlatformSubPath(segments[1:], privilegedOpenAIStaticSubPaths)
	case "gemini":
		return classifyPrivilegedPlatformSubPath(segments[1:], privilegedGeminiStaticSubPaths)
	case "antigravity":
		return classifyPrivilegedPlatformSubPath(segments[1:], privilegedAntigravityStaticSubPaths)
	case "grok":
		return classifyPrivilegedPlatformSubPath(segments[1:], privilegedGrokStaticSubPaths)
	case "cn-providers":
		return classifyPrivilegedPlatformSubPath(segments[1:], privilegedCNProviderStaticSubPaths)
	default:
		return privilegedPathDeny, ""
	}
}

// classifyPrivilegedPlatformSubPath 判定平台专属管理路由（openai/gemini/antigravity/grok/cn-providers）。
//
//   - `accounts/:id/...` 账号级子路由做归属校验（与 /admin/accounts/:id/* 行为一致，
//     不存在/未指定归属/归属他人统一 404）；
//   - 白名单内的会话级 OAuth 端点（授权、重新授权、由 OAuth/SSO/PAT 创建账号——
//     创建走 CreateAccount，会打上调用者的 owner_user_id）放行；
//   - 其余平台级端点（grok oauth/reconcile、runtime-sanity 等）一律 404。
func classifyPrivilegedPlatformSubPath(rest []string, staticAllow map[string]bool) (privilegedPathDecision, string) {
	if len(rest) == 0 {
		return privilegedPathDeny, ""
	}
	// 账号级平台端点（如 /admin/openai/accounts/:id/refresh）：按账号归属校验。
	if len(rest) >= 2 && rest[0] == "accounts" && strings.HasPrefix(rest[1], ":") {
		return privilegedPathCheckAccountOwner, strings.TrimPrefix(rest[1], ":")
	}
	joined := strings.Join(rest, "/")
	if staticAllow[joined] {
		return privilegedPathAllow, ""
	}
	return privilegedPathDeny, ""
}

func classifyPrivilegedSubPath(rest []string, idParam string, ownerCheck privilegedPathDecision, staticAllow map[string]bool) (privilegedPathDecision, string) {
	if len(rest) == 0 {
		// 资源集合本身（列表/创建）。
		return privilegedPathAllow, ""
	}
	if strings.HasPrefix(rest[0], ":") {
		return ownerCheck, strings.TrimPrefix(rest[0], ":")
	}
	joined := strings.Join(rest, "/")
	if staticAllow[joined] {
		return privilegedPathAllow, ""
	}
	return privilegedPathDeny, ""
}

// privilegedAccountStaticSubPaths 允许特权用户访问的账号静态子路由：
// 创建/导入类入口（新账号归属由 handler 标记为调用者）、只读聚合与用量查询。
var privilegedAccountStaticSubPaths = map[string]bool{
	// OAuth 授权/导入入口：最终创建的账号会打上 owner_user_id。
	"generate-auth-url":                 true,
	"generate-setup-token-url":          true,
	"exchange-code":                     true,
	"exchange-setup-token-code":         true,
	"cookie-auth":                       true,
	"setup-token-cookie-auth":           true,
	"import/codex-session":              true,
	"sync/crs":                          true,
	"sync/crs/preview":                  true,
	"check-mixed-channel":               true,
	"antigravity/default-model-mapping": true,
	// 只读全局信息。
	"upstream-billing-rates": true,
	// 用量批量查询（请求体 ID 未过滤，用量数据按约定对特权用户可见）。
	"usage/batch":       true,
	"today-stats/batch": true,
}

// privilegedGroupStaticSubPaths 允许特权用户访问的分组静态子路由。
// 列表/下拉数据由 handler 按 owner 过滤；用量/容量为全局聚合（按约定可见）。
var privilegedGroupStaticSubPaths = map[string]bool{
	"all":              true,
	"usage-summary":    true,
	"capacity-summary": true,
	"live-capability":  true,
}

// privilegedOpenAIStaticSubPaths 允许特权用户访问的 OpenAI 平台静态子路由：
// OAuth 授权/换码/刷新令牌校验入口（账号创建/重新授权均依赖），
// 以及由 OAuth / Codex PAT 创建账号（CreateAccount 会打上 owner_user_id）。
// 账号级子路由（accounts/:id/refresh、quota、reset-quota、referrals 等）
// 走 classifyPrivilegedPlatformSubPath 的归属校验分支。
var privilegedOpenAIStaticSubPaths = map[string]bool{
	"generate-auth-url":     true,
	"exchange-code":         true,
	"refresh-token":         true,
	"create-from-oauth":     true,
	"create-from-codex-pat": true,
}

// privilegedGeminiStaticSubPaths 允许特权用户访问的 Gemini 平台静态子路由（OAuth 授权流程）。
var privilegedGeminiStaticSubPaths = map[string]bool{
	"oauth/auth-url":      true,
	"oauth/exchange-code": true,
	"oauth/capabilities":  true,
}

// privilegedAntigravityStaticSubPaths 允许特权用户访问的 Antigravity 平台静态子路由（OAuth 授权流程）。
var privilegedAntigravityStaticSubPaths = map[string]bool{
	"oauth/auth-url":      true,
	"oauth/exchange-code": true,
	"oauth/refresh-token": true,
}

// privilegedGrokStaticSubPaths 允许特权用户访问的 Grok 平台静态子路由：
// OAuth 授权/换码/刷新令牌/SSO/密码换令牌入口，以及由 OAuth/SSO 创建账号。
// 平台级运维端点（oauth/reconcile、runtime-sanity）保持仅管理员。
var privilegedGrokStaticSubPaths = map[string]bool{
	"oauth/capabilities":      true,
	"oauth/auth-url":          true,
	"oauth/exchange-code":     true,
	"oauth/refresh-token":     true,
	"oauth/sso-token":         true,
	"oauth/password":          true,
	"oauth/create-from-oauth": true,
	"sso-to-oauth":            true,
}

// privilegedCNProviderStaticSubPaths 国产供应商（kimi/zhipu/deepseek）管理子路由。
// 仅有账号级只读额度/余额查询（accounts/:id/quota|balance），全部走归属校验分支；
// 目前没有需要放行的静态子路由。
var privilegedCNProviderStaticSubPaths = map[string]bool{}
