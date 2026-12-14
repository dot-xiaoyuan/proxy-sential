-- 身份快照投影与终端活跃会话刷新性能优化迁移：
-- 1. 为 account_identity_session_projection 建立活跃未结束会话覆盖部分索引，
--    使快照对账关闭已下线会话的反连接走纯 Index Only Scan，避免每轮快照随机回表扫描近万页；
-- 2. 为 account_sessions 建立按 endpoint_id 的活跃会话部分索引，
--    使终端台账投影（endpointStateSQL）仅点查当前批次 50 个终端，避免扫描全校近期会话。

SET LOCAL lock_timeout = '5s';
SET LOCAL synchronous_commit = off;

CREATE INDEX IF NOT EXISTS account_identity_projection_open_reconcile_idx
  ON account_identity_session_projection (source, sensor_id, campus_id, access_domain, confirmed_at)
  INCLUDE (session_id, ip)
  WHERE COALESCE(document->>'ended_at', '') = '';

CREATE INDEX IF NOT EXISTS account_sessions_active_endpoint_lookup_idx
  ON account_sessions (endpoint_id, last_confirmed_at, updated_at)
  WHERE ended_at IS NULL AND endpoint_id IS NOT NULL AND endpoint_id <> '';
