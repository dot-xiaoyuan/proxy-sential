-- 为 shared_access_findings 建立按认证账号与观测时间倒序的部分索引，
-- 支撑 Open API / MCP 按账号查询近 N 天共享上网发现时毫秒级命中索引，
-- 避免在数十万行表上按 observed_at 全窗口扫描或超时。
-- 现场大表升级前请先在独立会话以 CREATE INDEX CONCURRENTLY 预建同名索引，本迁移保证幂等落账。

CREATE INDEX IF NOT EXISTS shared_findings_account_observed_idx
  ON shared_access_findings (account_id, observed_at DESC, observation_id DESC)
  WHERE account_id <> '';
