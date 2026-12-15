-- 开放查询 API 与 MCP 服务调用可观测性扩展：
-- 1. 为 api_tokens 增加累计调用与错误计数；
-- 2. 新增 api_token_call_logs 表记录近期外部调用流水（不保存明文密钥）。

ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS total_requests BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS error_requests BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS api_token_call_logs (
    id BIGSERIAL PRIMARY KEY,
    token_id TEXT NOT NULL,
    token_name TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    tool_name TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    status_code INT NOT NULL,
    duration_ms INT NOT NULL DEFAULT 0,
    client_ip TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_token_call_logs_created_at
    ON api_token_call_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_api_token_call_logs_token_created
    ON api_token_call_logs (token_id, created_at DESC);
