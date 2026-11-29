-- 261_account_sessions_direct_read_indexes.sql
--
-- 为权威主表 account_sessions 补齐直读与中继游标索引：
-- 1. 支撑关闭 PROXY_SENTINEL_IDENTITY_EVENTBUS_READ 回环后，控制面与识别链路直接读取主表活跃会话；
-- 2. 为 identity-event-relay 的 (updated_at, session_id) 增量扫描及回看窗口查询提供索引支撑。

CREATE INDEX IF NOT EXISTS account_sessions_active_endpoint_updated_idx
  ON account_sessions (endpoint_id, updated_at DESC, session_id)
  WHERE ended_at IS NULL AND endpoint_id IS NOT NULL AND endpoint_id <> '';

CREATE INDEX IF NOT EXISTS account_sessions_active_account_updated_idx
  ON account_sessions (account_id, updated_at DESC, session_id)
  WHERE ended_at IS NULL;

CREATE INDEX IF NOT EXISTS account_sessions_updated_session_cursor_idx
  ON account_sessions (updated_at, session_id);
