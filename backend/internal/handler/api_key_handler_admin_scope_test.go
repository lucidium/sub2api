//go:build unit

package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/pagination"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// adminScopeAPIKeyRepoStub 以属主 user 2 的 Key 为 fixture，
// 验证 /keys 系列接口对管理员放开、对普通/特权用户维持本人范围。
type adminScopeAPIKeyRepoStub struct {
	key *service.APIKey

	listByUserIDCalls  []int64
	listAllCalls       int
	updateCalls        int
	deleteWithAuditIDs []int64
}

func newAdminScopeAPIKeyRepoStub() *adminScopeAPIKeyRepoStub {
	return &adminScopeAPIKeyRepoStub{
		key: &service.APIKey{
			ID:     11,
			UserID: 2,
			Key:    "sk-admin-scope-fixture",
			Name:   "privileged key",
			Status: service.StatusActive,
		},
	}
}

// newAdminScopeAPIKeyService 构造仅挂载 API Key 仓储的最小服务实例；
// 本文件覆盖的路径不会触达 user/group 等其它依赖。
func newAdminScopeAPIKeyService(repo *adminScopeAPIKeyRepoStub) *service.APIKeyService {
	return service.NewAPIKeyService(repo, nil, nil, nil, nil, nil, nil)
}

func (s *adminScopeAPIKeyRepoStub) GetByID(_ context.Context, _ int64) (*service.APIKey, error) {
	clone := *s.key
	return &clone, nil
}

func (s *adminScopeAPIKeyRepoStub) GetKeyAndOwnerID(_ context.Context, _ int64) (string, int64, error) {
	return s.key.Key, s.key.UserID, nil
}

func (s *adminScopeAPIKeyRepoStub) Update(_ context.Context, key *service.APIKey, _ service.APIKeyUpdateFields) error {
	s.updateCalls++
	clone := *key
	s.key = &clone
	return nil
}

func (s *adminScopeAPIKeyRepoStub) DeleteWithAudit(_ context.Context, id int64) error {
	s.deleteWithAuditIDs = append(s.deleteWithAuditIDs, id)
	return nil
}

func (s *adminScopeAPIKeyRepoStub) ListByUserID(_ context.Context, userID int64, _ pagination.PaginationParams, _ service.APIKeyListFilters) ([]service.APIKey, *pagination.PaginationResult, error) {
	s.listByUserIDCalls = append(s.listByUserIDCalls, userID)
	return []service.APIKey{}, &pagination.PaginationResult{Total: 0, Page: 1, PageSize: 10, Pages: 1}, nil
}

func (s *adminScopeAPIKeyRepoStub) ListAll(_ context.Context, _ pagination.PaginationParams, _ service.APIKeyListFilters) ([]service.APIKey, *pagination.PaginationResult, error) {
	s.listAllCalls++
	return []service.APIKey{}, &pagination.PaginationResult{Total: 0, Page: 1, PageSize: 10, Pages: 1}, nil
}

// 其余接口方法本测试不关心，触发即失败。

func (s *adminScopeAPIKeyRepoStub) Create(context.Context, *service.APIKey) error { panic("unexpected") }
func (s *adminScopeAPIKeyRepoStub) GetByKey(context.Context, string) (*service.APIKey, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) GetByKeyForAuth(context.Context, string) (*service.APIKey, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) Delete(context.Context, int64) error { panic("unexpected") }
func (s *adminScopeAPIKeyRepoStub) VerifyOwnership(context.Context, int64, []int64) ([]int64, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) CountByUserID(context.Context, int64) (int64, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) ExistsByKey(context.Context, string) (bool, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) ListByGroupID(context.Context, int64, pagination.PaginationParams) ([]service.APIKey, *pagination.PaginationResult, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) SearchAPIKeys(context.Context, int64, string, int) ([]service.APIKey, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) ClearGroupIDByGroupID(context.Context, int64) (int64, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) UpdateGroupIDByUserAndGroup(context.Context, int64, int64, int64) (int64, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) CountByGroupID(context.Context, int64) (int64, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) ListKeysByUserID(context.Context, int64) ([]string, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) ListKeysByGroupID(context.Context, int64) ([]string, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) IncrementQuotaUsed(context.Context, int64, float64) (float64, error) {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) UpdateLastUsed(context.Context, int64, time.Time) error {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) IncrementRateLimitUsage(context.Context, int64, float64) error {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) ResetRateLimitWindows(context.Context, int64) error {
	panic("unexpected")
}
func (s *adminScopeAPIKeyRepoStub) GetRateLimitData(context.Context, int64) (*service.APIKeyRateLimitData, error) {
	panic("unexpected")
}

func newAdminScopeTestContext(t *testing.T, method, path, body string, userID int64, role string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)

	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	c.Request = req

	c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: userID})
	if role != "" {
		c.Set(string(middleware2.ContextKeyUserRole), role)
	}
	return c, recorder
}

func TestAPIKeyList_AdminSeesAllUsersKeys(t *testing.T) {
	repo := newAdminScopeAPIKeyRepoStub()
	h := NewAPIKeyHandler(newAdminScopeAPIKeyService(repo))

	c, rec := newAdminScopeTestContext(t, http.MethodGet, "/keys", "", 1, service.RoleAdmin)
	h.List(c)

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, 1, repo.listAllCalls, "admin list should hit the cross-user ListAll path")
	require.Empty(t, repo.listByUserIDCalls)
}

func TestAPIKeyList_PrivilegedUserStillScopedToSelf(t *testing.T) {
	repo := newAdminScopeAPIKeyRepoStub()
	h := NewAPIKeyHandler(newAdminScopeAPIKeyService(repo))

	c, rec := newAdminScopeTestContext(t, http.MethodGet, "/keys", "", 2, service.RolePrivilegedUser)
	h.List(c)

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, []int64{2}, repo.listByUserIDCalls)
	require.Equal(t, 0, repo.listAllCalls, "privileged user must not see other users' keys")
}

func TestAPIKeyGetByID_AdminCanReadOthersKeys(t *testing.T) {
	repo := newAdminScopeAPIKeyRepoStub()
	h := NewAPIKeyHandler(newAdminScopeAPIKeyService(repo))

	c, rec := newAdminScopeTestContext(t, http.MethodGet, "/keys/11", "", 1, service.RoleAdmin)
	c.Params = gin.Params{{Key: "id", Value: "11"}}
	h.GetByID(c)

	require.Equal(t, http.StatusOK, rec.Code, "admin should read a privileged user's key (owner=2)")
}

func TestAPIKeyGetByID_NonAdminCannotReadOthersKeys(t *testing.T) {
	repo := newAdminScopeAPIKeyRepoStub()
	h := NewAPIKeyHandler(newAdminScopeAPIKeyService(repo))

	c, rec := newAdminScopeTestContext(t, http.MethodGet, "/keys/11", "", 1, service.RolePrivilegedUser)
	c.Params = gin.Params{{Key: "id", Value: "11"}}
	h.GetByID(c)

	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestAPIKeyUpdate_AdminCanUpdateOthersKeys(t *testing.T) {
	repo := newAdminScopeAPIKeyRepoStub()
	h := NewAPIKeyHandler(newAdminScopeAPIKeyService(repo))

	c, rec := newAdminScopeTestContext(t, http.MethodPut, "/keys/11", `{"status":"inactive"}`, 1, service.RoleAdmin)
	c.Params = gin.Params{{Key: "id", Value: "11"}}
	h.Update(c)

	require.Equal(t, http.StatusOK, rec.Code, "admin should disable a privileged user's key even when that user has 2FA")
	require.Equal(t, 1, repo.updateCalls)
}

func TestAPIKeyUpdate_NonAdminCannotUpdateOthersKeys(t *testing.T) {
	repo := newAdminScopeAPIKeyRepoStub()
	h := NewAPIKeyHandler(newAdminScopeAPIKeyService(repo))

	c, rec := newAdminScopeTestContext(t, http.MethodPut, "/keys/11", `{"status":"inactive"}`, 1, service.RolePrivilegedUser)
	c.Params = gin.Params{{Key: "id", Value: "11"}}
	h.Update(c)

	require.NotEqual(t, http.StatusOK, rec.Code)
	require.Equal(t, 0, repo.updateCalls)
}

func TestAPIKeyDelete_AdminCanDeleteOthersKeys(t *testing.T) {
	repo := newAdminScopeAPIKeyRepoStub()
	h := NewAPIKeyHandler(newAdminScopeAPIKeyService(repo))

	c, rec := newAdminScopeTestContext(t, http.MethodDelete, "/keys/11", "", 1, service.RoleAdmin)
	c.Params = gin.Params{{Key: "id", Value: "11"}}
	h.Delete(c)

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, []int64{11}, repo.deleteWithAuditIDs)
}

func TestAPIKeyDelete_NonAdminCannotDeleteOthersKeys(t *testing.T) {
	repo := newAdminScopeAPIKeyRepoStub()
	h := NewAPIKeyHandler(newAdminScopeAPIKeyService(repo))

	c, rec := newAdminScopeTestContext(t, http.MethodDelete, "/keys/11", "", 1, service.RolePrivilegedUser)
	c.Params = gin.Params{{Key: "id", Value: "11"}}
	h.Delete(c)

	require.NotEqual(t, http.StatusOK, rec.Code)
	require.Empty(t, repo.deleteWithAuditIDs)
}
