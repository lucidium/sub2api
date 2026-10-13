package service

import (
	"context"
	"fmt"

	"github.com/Wei-Shaw/sub2api/internal/pkg/pagination"
)

// OwnerScope 标记特权用户（privileged_user）自助管理上下文。
// 由 PrivilegedUserScope 中间件注入到 request context；admin 调用不带该标记。
type OwnerScope struct {
	UserID int64
}

type ownerScopeContextKey struct{}

// WithOwnerScope 把特权用户归属标记写入 context。
// 仅特权用户路径应调用；admin / 内部任务不应设置（保持平台级资源语义）。
func WithOwnerScope(ctx context.Context, userID int64) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ownerScopeContextKey{}, OwnerScope{UserID: userID})
}

// OwnerScopeFromContext 读取特权用户归属标记；不存在时返回 false。
func OwnerScopeFromContext(ctx context.Context) (OwnerScope, bool) {
	if ctx == nil {
		return OwnerScope{}, false
	}
	scope, ok := ctx.Value(ownerScopeContextKey{}).(OwnerScope)
	return scope, ok && scope.UserID > 0
}

// ownerScope 返回当前请求的特权用户归属标记（无则 nil）。
func (s *adminServiceImpl) ownerScope(ctx context.Context) *OwnerScope {
	scope, ok := OwnerScopeFromContext(ctx)
	if !ok {
		return nil
	}
	return &scope
}

// ---- repo 能力接口（owner 过滤由 repository 层实现，service 通过类型断言按需使用） ----

type accountOwnerScopeRepo interface {
	ListWithFiltersOwnerScoped(ctx context.Context, params pagination.PaginationParams, platform, accountType, status, search string, groupID int64, privacyMode string, ownerUserID int64) ([]Account, *pagination.PaginationResult, error)
	GetOwnerID(ctx context.Context, id int64) (*int64, error)
}

type groupOwnerScopeRepo interface {
	ListWithFiltersOwnerScoped(ctx context.Context, params pagination.PaginationParams, platform, status, search string, isExclusive *bool, ownerUserID int64) ([]Group, *pagination.PaginationResult, error)
	ListActiveOwnerScoped(ctx context.Context, ownerUserID int64) ([]Group, error)
	ListActiveByPlatformOwnerScoped(ctx context.Context, platform string, ownerUserID int64) ([]Group, error)
	GetOwnerID(ctx context.Context, id int64) (*int64, error)
}

type apiKeyOwnerScopeRepo interface {
	ListByGroupIDOwnerScoped(ctx context.Context, groupID int64, params pagination.PaginationParams, ownerUserID int64) ([]APIKey, *pagination.PaginationResult, error)
}

// GetAccountOwnerID 返回账号归属用户 ID（privileged_user 自助管理用）。
// 资源不存在（含软删）时返回 (nil, nil)。
func (s *adminServiceImpl) GetAccountOwnerID(ctx context.Context, id int64) (*int64, error) {
	if s.accountRepo == nil {
		return nil, fmt.Errorf("account repository not configured")
	}
	repo, ok := s.accountRepo.(accountOwnerScopeRepo)
	if !ok {
		return nil, fmt.Errorf("account repository does not support owner lookup")
	}
	return repo.GetOwnerID(ctx, id)
}

// GetGroupOwnerID 返回分组归属用户 ID（privileged_user 自助管理用）。
// 资源不存在（含软删）时返回 (nil, nil)。
func (s *adminServiceImpl) GetGroupOwnerID(ctx context.Context, id int64) (*int64, error) {
	if s.groupRepo == nil {
		return nil, fmt.Errorf("group repository not configured")
	}
	repo, ok := s.groupRepo.(groupOwnerScopeRepo)
	if !ok {
		return nil, fmt.Errorf("group repository does not support owner lookup")
	}
	return repo.GetOwnerID(ctx, id)
}

// validateOwnedGroups 特权用户场景下校验每个分组都归属调用者本人，
// 不存在或归属他人统一按 GROUP_NOT_FOUND 报错（避免存在性泄露）。
func (s *adminServiceImpl) validateOwnedGroups(ctx context.Context, ownerID int64, groupIDs []int64) error {
	if len(groupIDs) == 0 {
		return nil
	}
	repo, ok := s.groupRepo.(groupOwnerScopeRepo)
	if !ok || s.groupRepo == nil {
		return fmt.Errorf("group repository does not support owner lookup")
	}
	seen := make(map[int64]struct{}, len(groupIDs))
	for _, groupID := range groupIDs {
		if groupID <= 0 {
			return fmt.Errorf("get group: %w", ErrGroupNotFound)
		}
		if _, dup := seen[groupID]; dup {
			continue
		}
		seen[groupID] = struct{}{}
		ownerIDOfGroup, err := repo.GetOwnerID(ctx, groupID)
		if err != nil {
			return fmt.Errorf("get group: %w", err)
		}
		if ownerIDOfGroup == nil || *ownerIDOfGroup != ownerID {
			return fmt.Errorf("get group: %w", ErrGroupNotFound)
		}
	}
	return nil
}

// filterOwnedAccountIDs 特权用户场景下过滤出归属本人的账号 ID。
// 查询失败的账号视为未拥有（fail-closed）。
func (s *adminServiceImpl) filterOwnedAccountIDs(ctx context.Context, ownerID int64, accountIDs []int64) []int64 {
	if len(accountIDs) == 0 {
		return accountIDs
	}
	owned := make([]int64, 0, len(accountIDs))
	for _, accountID := range accountIDs {
		if s.accountOwnedBy(ctx, ownerID, accountID) == nil {
			owned = append(owned, accountID)
		}
	}
	return owned
}

// accountOwnedBy 特权用户场景下校验账号归属；不归属或不存在返回 ACCOUNT_NOT_FOUND。
func (s *adminServiceImpl) accountOwnedBy(ctx context.Context, ownerID, accountID int64) error {
	if accountID <= 0 {
		return ErrAccountNotFound
	}
	ownerIDOfAccount, err := s.GetAccountOwnerID(ctx, accountID)
	if err != nil {
		return fmt.Errorf("get account owner: %w", err)
	}
	if ownerIDOfAccount == nil || *ownerIDOfAccount != ownerID {
		return ErrAccountNotFound
	}
	return nil
}

// groupOwnedBy 特权用户场景下校验分组归属；不归属或不存在返回 GROUP_NOT_FOUND。
func (s *adminServiceImpl) groupOwnedBy(ctx context.Context, ownerID, groupID int64) error {
	if groupID <= 0 {
		return ErrGroupNotFound
	}
	ownerIDOfGroup, err := s.GetGroupOwnerID(ctx, groupID)
	if err != nil {
		return fmt.Errorf("get group owner: %w", err)
	}
	if ownerIDOfGroup == nil || *ownerIDOfGroup != ownerID {
		return ErrGroupNotFound
	}
	return nil
}
