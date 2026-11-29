-- 264_fix_snapshot_observation_id_path.sql
--
-- 修复迁移 262 中 risk_case_evidence_snapshots.observation_id 生成列的 JSON 路径：
-- 生产写入 risk_case_evidence_snapshots.evidence 的结构是 ProxyReviewCase，
-- 共享访问观测 ID 位于 evidence->'shared_access'->>'observation_id'（兼容顶层 observation_id）。
-- 重建生成列与部分索引，确保 30 天共享归档清理严格保护所有被案件引用的观测证据。

DROP INDEX IF EXISTS risk_case_evidence_snapshots_observation_id_idx;

ALTER TABLE risk_case_evidence_snapshots
  DROP COLUMN IF EXISTS observation_id;

ALTER TABLE risk_case_evidence_snapshots
  ADD COLUMN observation_id TEXT
    GENERATED ALWAYS AS (
      COALESCE(
        NULLIF(evidence->'shared_access'->>'observation_id', ''),
        COALESCE(evidence->>'observation_id', '')
      )
    ) STORED;

CREATE INDEX IF NOT EXISTS risk_case_evidence_snapshots_observation_id_idx
  ON risk_case_evidence_snapshots (observation_id)
  WHERE observation_id <> '';
