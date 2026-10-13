-- 特权用户（privileged_user）自助管理：为 accounts / groups 增加归属用户列。
-- NULL = 平台公共资源（仅完整管理员可见/可管理）。

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS owner_user_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_accounts_owner_user_id ON accounts(owner_user_id);

COMMENT ON COLUMN accounts.owner_user_id IS
    'Owning user id for privileged_user self-service management; NULL = platform account';

ALTER TABLE groups
    ADD COLUMN IF NOT EXISTS owner_user_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_groups_owner_user_id ON groups(owner_user_id);

COMMENT ON COLUMN groups.owner_user_id IS
    'Owning user id for privileged_user self-service management; NULL = platform group';
