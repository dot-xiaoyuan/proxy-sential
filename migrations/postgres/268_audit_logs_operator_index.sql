-- 为人工操作与业务治理审计日志建立部分索引，过滤采集心跳与身份同步等高频背景记录，
-- 确保操作日志分页查询毫秒级响应。
CREATE INDEX IF NOT EXISTS idx_audit_logs_operator_created
  ON audit_logs (created_at DESC, audit_id DESC)
  WHERE action NOT IN ('collector.run', 'identity.snapshot.commit', 'integration.identity.groups');
