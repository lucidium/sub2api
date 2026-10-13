//go:build unit

package service

import (
	"context"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// simple_mode.respect_group_scheduling = true
// 有分组 API Key 在 simple 模式下也应只调度其分组内的账号；
// 无分组 API Key 保持 simple 模式的全平台共享池。
// ============================================================================

func simpleModeRespectConfig() *config.Config {
	return &config.Config{
		RunMode: config.RunModeSimple,
		SimpleMode: config.SimpleModeConfig{
			RespectGroupScheduling: true,
		},
	}
}

func TestSimpleModeRespectGroupScheduling_GroupedKeyScopesToGroup(t *testing.T) {
	ctx := context.Background()
	groupID := int64(100)

	accounts := []Account{
		{ID: 1, Platform: PlatformOpenAI, Priority: 1, Status: StatusActive, Schedulable: true,
			AccountGroups: []AccountGroup{{GroupID: 200}}}, // 优先级最高但不在分组 100，不应被选中
		{ID: 2, Platform: PlatformOpenAI, Priority: 2, Status: StatusActive, Schedulable: true,
			AccountGroups: nil}, // 未分组，不应被选中
		{ID: 3, Platform: PlatformOpenAI, Priority: 3, Status: StatusActive, Schedulable: true,
			AccountGroups: []AccountGroup{{GroupID: 100}}}, // 分组 100 内，应被选中
	}
	repo := newGroupAwareMockRepo(accounts)
	cache := &mockGatewayCacheForPlatform{}

	svc := &GatewayService{
		accountRepo: repo,
		cache:       cache,
		cfg:         simpleModeRespectConfig(),
	}

	acc, err := svc.selectAccountForModelWithPlatform(ctx, &groupID, "", "", nil, PlatformOpenAI)
	require.NoError(t, err, "simple+respect 模式应成功调度分组内账号")
	require.NotNil(t, acc)
	require.Equal(t, int64(3), acc.ID, "应选中分组 100 内的账号 ID=3，即使其优先级最低")
}

func TestSimpleModeRespectGroupScheduling_GroupedKeyGroupEmptyReturnsError(t *testing.T) {
	ctx := context.Background()
	groupID := int64(300)

	accounts := []Account{
		{ID: 1, Platform: PlatformOpenAI, Priority: 1, Status: StatusActive, Schedulable: true,
			AccountGroups: []AccountGroup{{GroupID: 100}}},
		{ID: 2, Platform: PlatformOpenAI, Priority: 2, Status: StatusActive, Schedulable: true,
			AccountGroups: nil},
	}
	repo := newGroupAwareMockRepo(accounts)
	cache := &mockGatewayCacheForPlatform{}

	svc := &GatewayService{
		accountRepo: repo,
		cache:       cache,
		cfg:         simpleModeRespectConfig(),
	}

	acc, err := svc.selectAccountForModelWithPlatform(ctx, &groupID, "", "", nil, PlatformOpenAI)
	require.Error(t, err, "分组内无账号时不应回退到全平台查询")
	require.Nil(t, acc)
}

func TestSimpleModeRespectGroupScheduling_UngroupedKeyKeepsPlatformPool(t *testing.T) {
	ctx := context.Background()

	accounts := []Account{
		{ID: 1, Platform: PlatformOpenAI, Priority: 1, Status: StatusActive, Schedulable: true,
			AccountGroups: []AccountGroup{{GroupID: 100}}}, // 已分组但优先级最高
		{ID: 2, Platform: PlatformOpenAI, Priority: 2, Status: StatusActive, Schedulable: true,
			AccountGroups: nil},
	}
	repo := newGroupAwareMockRepo(accounts)
	cache := &mockGatewayCacheForPlatform{}

	svc := &GatewayService{
		accountRepo: repo,
		cache:       cache,
		cfg:         simpleModeRespectConfig(),
	}

	acc, err := svc.selectAccountForModelWithPlatform(ctx, nil, "", "", nil, PlatformOpenAI)
	require.NoError(t, err, "无分组 Key 在 simple 模式下应保持全平台共享池")
	require.NotNil(t, acc)
	require.Equal(t, int64(1), acc.ID, "无分组 Key 应仍可调度已分组账号（共享池语义）")
}

// ============================================================================
// simple_mode.respect_group_scheduling = false（默认，上游兼容）
// 有分组 API Key 在 simple 模式下仍使用全平台共享池。
// ============================================================================

func TestSimpleModeSharedPool_BackwardCompatible(t *testing.T) {
	ctx := context.Background()
	groupID := int64(100)

	accounts := []Account{
		{ID: 1, Platform: PlatformOpenAI, Priority: 1, Status: StatusActive, Schedulable: true,
			AccountGroups: []AccountGroup{{GroupID: 200}}}, // 优先级最高，共享池语义下应被选中
		{ID: 3, Platform: PlatformOpenAI, Priority: 3, Status: StatusActive, Schedulable: true,
			AccountGroups: []AccountGroup{{GroupID: 100}}},
	}
	repo := newGroupAwareMockRepo(accounts)
	cache := &mockGatewayCacheForPlatform{}

	svc := &GatewayService{
		accountRepo: repo,
		cache:       cache,
		cfg:         &config.Config{RunMode: config.RunModeSimple},
	}

	acc, err := svc.selectAccountForModelWithPlatform(ctx, &groupID, "", "", nil, PlatformOpenAI)
	require.NoError(t, err, "默认 simple 模式（共享池）应保持上游行为")
	require.NotNil(t, acc)
	require.Equal(t, int64(1), acc.ID, "默认 simple 模式下分组 Key 仍可调度分组外账号")
}

// ============================================================================
// OpenAI 粘性会话分组匹配
// ============================================================================

func TestOpenAIAccountMatchesSchedulingGroup_RespectMode(t *testing.T) {
	svc := &OpenAIGatewayService{cfg: simpleModeRespectConfig()}
	groupID := int64(100)

	require.True(t, svc.openAIAccountMatchesSchedulingGroup(
		&Account{ID: 1, AccountGroups: []AccountGroup{{GroupID: 100}}}, &groupID))
	require.False(t, svc.openAIAccountMatchesSchedulingGroup(
		&Account{ID: 2, AccountGroups: []AccountGroup{{GroupID: 200}}}, &groupID))
	require.False(t, svc.openAIAccountMatchesSchedulingGroup(
		&Account{ID: 3, AccountGroups: nil}, &groupID))
	require.True(t, svc.openAIAccountMatchesSchedulingGroup(
		&Account{ID: 4, AccountGroups: nil}, nil))
	require.False(t, svc.openAIAccountMatchesSchedulingGroup(nil, &groupID))
}

func TestOpenAIAccountMatchesSchedulingGroup_SharedPool(t *testing.T) {
	svc := &OpenAIGatewayService{cfg: &config.Config{RunMode: config.RunModeSimple}}
	groupID := int64(100)

	require.True(t, svc.openAIAccountMatchesSchedulingGroup(
		&Account{ID: 1, AccountGroups: []AccountGroup{{GroupID: 200}}}, &groupID),
		"共享池模式下任意账号都匹配")
	require.False(t, svc.openAIAccountMatchesSchedulingGroup(nil, &groupID))
}

// ============================================================================
// 调度快照桶拓扑
// ============================================================================

func TestSchedulerSnapshotService_NormalizeGroupID_RespectMode(t *testing.T) {
	groupID := int64(100)

	sharedPool := &SchedulerSnapshotService{cfg: &config.Config{RunMode: config.RunModeSimple}}
	require.Equal(t, int64(0), sharedPool.normalizeGroupID(&groupID), "共享池模式下分组应归一化为 0")

	respect := &SchedulerSnapshotService{cfg: simpleModeRespectConfig()}
	require.Equal(t, int64(100), respect.normalizeGroupID(&groupID), "respect 模式下应保留真实分组 ID")
	require.Equal(t, int64(0), respect.normalizeGroupID(nil))

	standard := &SchedulerSnapshotService{cfg: testConfig()}
	require.Equal(t, int64(100), standard.normalizeGroupID(&groupID))
}

func TestSchedulerSnapshotService_LoadAccountsFromDB_RespectMode(t *testing.T) {
	ctx := context.Background()

	accounts := []Account{
		{ID: 1, Platform: PlatformOpenAI, Priority: 1, Status: StatusActive, Schedulable: true,
			AccountGroups: []AccountGroup{{GroupID: 100}}},
		{ID: 2, Platform: PlatformOpenAI, Priority: 2, Status: StatusActive, Schedulable: true,
			AccountGroups: []AccountGroup{{GroupID: 200}}},
		{ID: 3, Platform: PlatformOpenAI, Priority: 3, Status: StatusActive, Schedulable: true,
			AccountGroups: nil},
	}
	repo := newGroupAwareMockRepo(accounts)
	svc := &SchedulerSnapshotService{
		cfg:         simpleModeRespectConfig(),
		accountRepo: repo,
	}

	// 分组桶（group=100）应只包含分组 100 内的账号
	groupBucket := SchedulerBucket{GroupID: 100, Platform: PlatformOpenAI, Mode: SchedulerModeSingle}
	loaded, err := svc.loadAccountsFromDB(ctx, groupBucket, false)
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.Equal(t, int64(1), loaded[0].ID)

	// 桶 0（无分组 Key）在 respect 模式下仍承载全平台共享池
	zeroBucket := SchedulerBucket{GroupID: 0, Platform: PlatformOpenAI, Mode: SchedulerModeSingle}
	loaded, err = svc.loadAccountsFromDB(ctx, zeroBucket, false)
	require.NoError(t, err)
	require.Len(t, loaded, 3, "桶 0 应包含平台全部可调度账号（含已分组）")
}
