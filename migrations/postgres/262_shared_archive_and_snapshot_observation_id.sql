-- 262_shared_archive_and_snapshot_observation_id.sql
--
-- 1. 为 risk_case_evidence_snapshots 增加结构化存储生成列 observation_id 及部分索引，
--    消除共享归档清理时对大 JSONB 字段执行 evidence::text LIKE '%...%' 的全表 TOAST 扫描。
-- 2. 新增 shared_observation_archive_failures 退避表，防止单条坏记录在归档队列队头永久卡死。

ALTER TABLE risk_case_evidence_snapshots
  ADD COLUMN IF NOT EXISTS observation_id TEXT
    GENERATED ALWAYS AS (COALESCE(evidence->>'observation_id', '')) STORED;

CREATE INDEX IF NOT EXISTS risk_case_evidence_snapshots_observation_id_idx
  ON risk_case_evidence_snapshots (observation_id)
  WHERE observation_id <> '';

CREATE TABLE IF NOT EXISTS shared_observation_archive_failures (
  decision_id TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 1,
  next_attempt_at TIMESTAMPTZ NOT NULL,
  last_error TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS shared_observation_archive_failures_next_idx
  ON shared_observation_archive_failures (next_attempt_at, decision_id);
