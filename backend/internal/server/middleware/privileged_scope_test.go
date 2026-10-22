//go:build unit

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestClassifyPrivilegedAdminPath(t *testing.T) {
	tests := []struct {
		name         string
		routePattern string
		wantDecision privilegedPathDecision
		wantIDParam  string
	}{
		// 既有行为回归保护。
		{name: "accounts_collection_allowed", routePattern: "/api/v1/admin/accounts", wantDecision: privilegedPathAllow},
		{name: "accounts_oauth_entry_allowed", routePattern: "/api/v1/admin/accounts/generate-auth-url", wantDecision: privilegedPathAllow},
		{name: "accounts_id_owner_check", routePattern: "/api/v1/admin/accounts/:id/apply-oauth-credentials", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "groups_id_owner_check", routePattern: "/api/v1/admin/groups/:id", wantDecision: privilegedPathCheckGroupOwner, wantIDParam: "id"},
		{name: "groups_all_allowed", routePattern: "/api/v1/admin/groups/all", wantDecision: privilegedPathAllow},
		{name: "proxies_all_allowed", routePattern: "/api/v1/admin/proxies/all", wantDecision: privilegedPathAllow},
		{name: "proxies_collection_denied", routePattern: "/api/v1/admin/proxies", wantDecision: privilegedPathDeny},
		{name: "proxies_id_denied", routePattern: "/api/v1/admin/proxies/:id", wantDecision: privilegedPathDeny},
		{name: "proxies_id_test_denied", routePattern: "/api/v1/admin/proxies/:id/test", wantDecision: privilegedPathDeny},
		{name: "proxies_data_denied", routePattern: "/api/v1/admin/proxies/data", wantDecision: privilegedPathDeny},
		{name: "batch_ops_denied", routePattern: "/api/v1/admin/accounts/batch-delete", wantDecision: privilegedPathDeny},
		{name: "users_denied", routePattern: "/api/v1/admin/users", wantDecision: privilegedPathDeny},
		{name: "non_admin_route_passthrough", routePattern: "/api/v1/user/keys", wantDecision: privilegedPathAllow},

		// OpenAI 平台 OAuth 端点（授权/重新授权/创建）。
		{name: "openai_generate_auth_url_allowed", routePattern: "/api/v1/admin/openai/generate-auth-url", wantDecision: privilegedPathAllow},
		{name: "openai_exchange_code_allowed", routePattern: "/api/v1/admin/openai/exchange-code", wantDecision: privilegedPathAllow},
		{name: "openai_refresh_token_allowed", routePattern: "/api/v1/admin/openai/refresh-token", wantDecision: privilegedPathAllow},
		{name: "openai_create_from_oauth_allowed", routePattern: "/api/v1/admin/openai/create-from-oauth", wantDecision: privilegedPathAllow},
		{name: "openai_create_from_codex_pat_allowed", routePattern: "/api/v1/admin/openai/create-from-codex-pat", wantDecision: privilegedPathAllow},
		{name: "openai_unknown_path_denied", routePattern: "/api/v1/admin/openai/something-else", wantDecision: privilegedPathDeny},
		{name: "openai_account_refresh_owner_check", routePattern: "/api/v1/admin/openai/accounts/:id/refresh", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "openai_account_quota_owner_check", routePattern: "/api/v1/admin/openai/accounts/:id/quota", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "openai_account_quota_refresh_owner_check", routePattern: "/api/v1/admin/openai/accounts/:id/quota/refresh", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "openai_account_reset_quota_owner_check", routePattern: "/api/v1/admin/openai/accounts/:id/reset-quota", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "openai_referrals_refresh_owner_check", routePattern: "/api/v1/admin/openai/accounts/:id/referrals/refresh", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},

		// Gemini 平台 OAuth 端点。
		{name: "gemini_oauth_auth_url_allowed", routePattern: "/api/v1/admin/gemini/oauth/auth-url", wantDecision: privilegedPathAllow},
		{name: "gemini_oauth_exchange_code_allowed", routePattern: "/api/v1/admin/gemini/oauth/exchange-code", wantDecision: privilegedPathAllow},
		{name: "gemini_oauth_capabilities_allowed", routePattern: "/api/v1/admin/gemini/oauth/capabilities", wantDecision: privilegedPathAllow},
		{name: "gemini_unknown_oauth_path_denied", routePattern: "/api/v1/admin/gemini/oauth/other", wantDecision: privilegedPathDeny},

		// Antigravity 平台 OAuth 端点。
		{name: "antigravity_oauth_auth_url_allowed", routePattern: "/api/v1/admin/antigravity/oauth/auth-url", wantDecision: privilegedPathAllow},
		{name: "antigravity_oauth_exchange_code_allowed", routePattern: "/api/v1/admin/antigravity/oauth/exchange-code", wantDecision: privilegedPathAllow},
		{name: "antigravity_oauth_refresh_token_allowed", routePattern: "/api/v1/admin/antigravity/oauth/refresh-token", wantDecision: privilegedPathAllow},

		// Grok 平台 OAuth/SSO 端点。
		{name: "grok_oauth_capabilities_allowed", routePattern: "/api/v1/admin/grok/oauth/capabilities", wantDecision: privilegedPathAllow},
		{name: "grok_oauth_auth_url_allowed", routePattern: "/api/v1/admin/grok/oauth/auth-url", wantDecision: privilegedPathAllow},
		{name: "grok_oauth_exchange_code_allowed", routePattern: "/api/v1/admin/grok/oauth/exchange-code", wantDecision: privilegedPathAllow},
		{name: "grok_oauth_refresh_token_allowed", routePattern: "/api/v1/admin/grok/oauth/refresh-token", wantDecision: privilegedPathAllow},
		{name: "grok_oauth_sso_token_allowed", routePattern: "/api/v1/admin/grok/oauth/sso-token", wantDecision: privilegedPathAllow},
		{name: "grok_oauth_password_allowed", routePattern: "/api/v1/admin/grok/oauth/password", wantDecision: privilegedPathAllow},
		{name: "grok_oauth_create_from_oauth_allowed", routePattern: "/api/v1/admin/grok/oauth/create-from-oauth", wantDecision: privilegedPathAllow},
		{name: "grok_sso_to_oauth_allowed", routePattern: "/api/v1/admin/grok/sso-to-oauth", wantDecision: privilegedPathAllow},
		{name: "grok_account_refresh_owner_check", routePattern: "/api/v1/admin/grok/accounts/:id/refresh", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "grok_account_quota_owner_check", routePattern: "/api/v1/admin/grok/accounts/:id/quota", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "grok_account_reset_quota_owner_check", routePattern: "/api/v1/admin/grok/accounts/:id/reset-quota", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "grok_oauth_reconcile_denied", routePattern: "/api/v1/admin/grok/oauth/reconcile", wantDecision: privilegedPathDeny},
		{name: "grok_runtime_sanity_denied", routePattern: "/api/v1/admin/grok/runtime-sanity", wantDecision: privilegedPathDeny},

		// 国产供应商账号级只读查询。
		{name: "cn_provider_quota_owner_check", routePattern: "/api/v1/admin/cn-providers/accounts/:id/quota", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "cn_provider_balance_owner_check", routePattern: "/api/v1/admin/cn-providers/accounts/:id/balance", wantDecision: privilegedPathCheckAccountOwner, wantIDParam: "id"},
		{name: "cn_provider_unknown_denied", routePattern: "/api/v1/admin/cn-providers/status", wantDecision: privilegedPathDeny},

		// 其余管理面保持拒绝。
		{name: "settings_denied", routePattern: "/api/v1/admin/settings/panel-rate-limit", wantDecision: privilegedPathDeny},
		{name: "ops_denied", routePattern: "/api/v1/admin/ops/maintenance", wantDecision: privilegedPathDeny},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			decision, idParam := classifyPrivilegedAdminPath(tc.routePattern)
			require.Equal(t, tc.wantDecision, decision)
			require.Equal(t, tc.wantIDParam, idParam)
		})
	}
}

func TestPrivilegedUserScopePlatformOAuthRoutes(t *testing.T) {
	const (
		privilegedUserID int64 = 7
		ownedAccountID   int64 = 101
		orphanAccountID  int64 = 202 // 管理员创建（未指定归属）
	)

	ownedBy := func(owner int64) *int64 { return &owner }
	owners := map[int64]*int64{
		ownedAccountID:  ownedBy(privilegedUserID),
		orphanAccountID: nil,
	}

	lookup := func(_ context.Context, id int64) (*int64, error) {
		return owners[id], nil
	}

	newRouter := func(role string, userID int64) *gin.Engine {
		gin.SetMode(gin.TestMode)
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set(string(ContextKeyUserRole), role)
			c.Set(string(ContextKeyUser), AuthSubject{UserID: userID})
		})
		r.Use(PrivilegedUserScope(PrivilegedUserScopeDeps{AccountOwner: lookup}))

		handle := func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) }
		r.POST("/api/v1/admin/openai/generate-auth-url", handle)
		r.POST("/api/v1/admin/openai/refresh-token", handle)
		r.POST("/api/v1/admin/openai/accounts/:id/refresh", handle)
		r.POST("/api/v1/admin/gemini/oauth/exchange-code", handle)
		r.POST("/api/v1/admin/antigravity/oauth/exchange-code", handle)
		r.POST("/api/v1/admin/grok/oauth/sso-token", handle)
		r.GET("/api/v1/admin/grok/accounts/:id/quota", handle)
		r.POST("/api/v1/admin/grok/oauth/reconcile", handle)
		r.GET("/api/v1/admin/cn-providers/accounts/:id/quota", handle)
		r.GET("/api/v1/admin/proxies/all", handle)
		r.POST("/api/v1/admin/proxies", handle)
		r.GET("/api/v1/admin/proxies/:id", handle)
		r.GET("/api/v1/admin/groups/all", handle)
		return r
	}

	tests := []struct {
		name       string
		role       string
		userID     int64
		method     string
		path       string
		wantStatus int
	}{
		{name: "openai_oauth_entry_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/openai/generate-auth-url", wantStatus: http.StatusOK},
		{name: "openai_refresh_token_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/openai/refresh-token", wantStatus: http.StatusOK},
		{name: "openai_owned_account_refresh_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/openai/accounts/101/refresh", wantStatus: http.StatusOK},
		{name: "openai_orphan_account_refresh_denied", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/openai/accounts/202/refresh", wantStatus: http.StatusNotFound},
		{name: "openai_missing_account_refresh_denied", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/openai/accounts/999/refresh", wantStatus: http.StatusNotFound},
		{name: "gemini_exchange_code_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/gemini/oauth/exchange-code", wantStatus: http.StatusOK},
		{name: "antigravity_exchange_code_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/antigravity/oauth/exchange-code", wantStatus: http.StatusOK},
		{name: "grok_sso_token_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/grok/oauth/sso-token", wantStatus: http.StatusOK},
		{name: "grok_owned_account_quota_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodGet, path: "/api/v1/admin/grok/accounts/101/quota", wantStatus: http.StatusOK},
		{name: "grok_orphan_account_quota_denied", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodGet, path: "/api/v1/admin/grok/accounts/202/quota", wantStatus: http.StatusNotFound},
		{name: "grok_reconcile_still_denied", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/grok/oauth/reconcile", wantStatus: http.StatusNotFound},
		{name: "cn_provider_owned_quota_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodGet, path: "/api/v1/admin/cn-providers/accounts/101/quota", wantStatus: http.StatusOK},
		{name: "cn_provider_orphan_quota_denied", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodGet, path: "/api/v1/admin/cn-providers/accounts/202/quota", wantStatus: http.StatusNotFound},
		{name: "proxies_all_dropdown_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodGet, path: "/api/v1/admin/proxies/all", wantStatus: http.StatusOK},
		{name: "proxies_create_denied", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodPost, path: "/api/v1/admin/proxies", wantStatus: http.StatusNotFound},
		{name: "proxies_get_by_id_denied", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodGet, path: "/api/v1/admin/proxies/3", wantStatus: http.StatusNotFound},
		{name: "groups_all_dropdown_allowed", role: service.RolePrivilegedUser, userID: privilegedUserID, method: http.MethodGet, path: "/api/v1/admin/groups/all", wantStatus: http.StatusOK},
		{name: "admin_role_unaffected_for_grok_reconcile", role: service.RoleAdmin, userID: 1, method: http.MethodPost, path: "/api/v1/admin/grok/oauth/reconcile", wantStatus: http.StatusOK},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			r := newRouter(tc.role, tc.userID)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, nil)
			r.ServeHTTP(w, req)
			require.Equal(t, tc.wantStatus, w.Code)
		})
	}
}
