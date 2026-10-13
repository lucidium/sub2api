//go:build unit

package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// simple 模式下分组输入归一化：基础字段与图片生成权限开关保留，计费字段丢弃。
func TestNormalizeCreateGroupInputForSimpleMode_PreservesImagePermissions(t *testing.T) {
	input := &CreateGroupInput{
		Name:                      "g",
		Description:               "d",
		Platform:                  PlatformGemini,
		RateMultiplier:            0.5,
		AllowImageGeneration:      true,
		AllowBatchImageGeneration: true,
		ImageRateMultiplier:       func() *float64 { v := 2.0; return &v }(),
	}
	normalizeCreateGroupInputForSimpleMode(input)

	require.Equal(t, "g", input.Name)
	require.Equal(t, "d", input.Description)
	require.Equal(t, PlatformGemini, input.Platform)
	require.Equal(t, float64(1), input.RateMultiplier, "计费相关字段应被重置")
	require.True(t, input.AllowImageGeneration, "图片生成开关应保留")
	require.True(t, input.AllowBatchImageGeneration, "批量图片生成开关应保留")
	require.Zero(t, input.ImageRateMultiplier, "图片倍率属计费配置，应丢弃")
}

func TestNormalizeUpdateGroupInputForSimpleMode_PreservesImagePermissions(t *testing.T) {
	desc := "d"
	yes, no := true, false
	input := &UpdateGroupInput{
		Name:                      "g",
		Description:               &desc,
		AllowImageGeneration:      &no,
		AllowBatchImageGeneration: &yes,
		RateMultiplier:            func() *float64 { v := 0.5; return &v }(),
	}
	normalizeUpdateGroupInputForSimpleMode(input)

	require.Equal(t, "g", input.Name)
	require.NotNil(t, input.AllowImageGeneration)
	require.False(t, *input.AllowImageGeneration, "图片生成开关应保留")
	require.NotNil(t, input.AllowBatchImageGeneration)
	require.True(t, *input.AllowBatchImageGeneration)
	require.Nil(t, input.RateMultiplier, "计费相关字段应被丢弃")
}

// 未提交（nil）时开关不应改变现值（UpdateGroup 内 nil 跳过）。
func TestNormalizeUpdateGroupInputForSimpleMode_NilPermissionsStayNil(t *testing.T) {
	input := &UpdateGroupInput{Name: "g"}
	normalizeUpdateGroupInputForSimpleMode(input)
	require.Nil(t, input.AllowImageGeneration)
	require.Nil(t, input.AllowBatchImageGeneration)
}
