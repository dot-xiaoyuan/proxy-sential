-- 为 shared_access_findings 建立按出口 IP 与观测时间倒序的部分索引，
-- 支撑 Open API / MCP 按 IP 单表直查近 N 天有效共享上网发现记录，
-- 避免回查 32GB 级 shared_behavior_observations 巨表触发机械盘冷读超时。
-- 现场大表升级前可先在独立会话以 CREATE INDEX CONCURRENTLY 预建同名索引，本迁移保证幂等落账。

CREATE INDEX IF NOT EXISTS shared_findings_ip_observed_idx
  ON shared_access_findings (ip, observed_at DESC, observation_id DESC)
  WHERE outcome IN ('confirmed', 'candidate', 'router_pending');
