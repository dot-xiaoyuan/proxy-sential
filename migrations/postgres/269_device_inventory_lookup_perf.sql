-- 终端台账查询性能优化迁移：
-- 1. 在 endpoint_inventory_lookup 物化高频筛选与识别度列，消除列表/metadata/汇总三表 JOIN 及逐行 JSONB 解析；
-- 2. 建立覆盖索引与部分索引，使 metadata、position、识别度筛选、身份状态与共享今日汇总走索引扫描；
-- 3. 生产大库可在上线前先在独立 psql 会话中使用 CREATE INDEX CONCURRENTLY IF NOT EXISTS 预建同名索引并分批回填，
--    迁移内所有 DDL 均带 IF NOT EXISTS，回填仅处理 filter_brand = '' 的未回填行，支持幂等秒级通过。

SET LOCAL lock_timeout = '5s';
SET LOCAL synchronous_commit = off;

ALTER TABLE endpoint_inventory_lookup
  ADD COLUMN IF NOT EXISTS filter_brand text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS filter_os_family text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS device_role text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS ecosystem_hint text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS confidence_score double precision NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS confidence_tier smallint NOT NULL DEFAULT 0;

-- 清理非终端角色及无主孤儿残留投影行，确保单表查询 endpoint_inventory_lookup 严格等价于 JOIN endpoint_entities(entity_role='endpoint')。
DELETE FROM endpoint_inventory_lookup i
WHERE NOT EXISTS (
  SELECT 1
  FROM endpoint_entities e
  WHERE e.endpoint_id = i.endpoint_id
    AND e.entity_role = 'endpoint'
);

-- 幂等回填尚未物化的存量行（已回填行 filter_brand 非空，跳过零写入）。
WITH src AS (
  SELECT
    i.endpoint_id,
    COALESCE(
      NULLIF(r.filter_brand, ''),
      CASE
        WHEN coalesce((i.list_item->>'recognition_conflict')::boolean, false) THEN
          CASE WHEN i.list_item#>>'{brand_inference,status}' = 'inferred'
            THEN coalesce(nullif(i.list_item#>>'{brand_inference,brand}', ''), 'unknown')
            ELSE 'unknown'
          END
        WHEN coalesce(nullif(lower(i.list_item->>'brand'), ''), 'unknown') NOT IN ('unknown', '未知', '未识别')
          THEN i.list_item->>'brand'
        WHEN i.list_item#>>'{brand_inference,status}' = 'inferred'
          THEN coalesce(nullif(i.list_item#>>'{brand_inference,brand}', ''), 'unknown')
        WHEN coalesce(i.list_item#>>'{brand_inference,status}', 'insufficient') = 'insufficient'
          THEN coalesce(nullif(i.list_item#>>'{brand_reference,brand}', ''), 'unknown')
        ELSE 'unknown'
      END,
      'unknown'
    ) AS filter_brand,
    COALESCE(
      NULLIF(r.filter_os_family, ''),
      CASE
        WHEN coalesce((i.list_item->>'recognition_conflict')::boolean, false) THEN 'unknown'
        WHEN coalesce(nullif(lower(i.list_item->>'os_family'), ''), 'unknown') IN ('unknown', '未知', '未识别') THEN 'unknown'
        ELSE i.list_item->>'os_family'
      END,
      'unknown'
    ) AS filter_os_family,
    COALESCE(
      NULLIF(lower(r.role), ''),
      NULLIF(lower(i.list_item->>'device_type'), ''),
      'unknown'
    ) AS device_role,
    COALESCE(r.ecosystem_hint, '') AS ecosystem_hint,
    (CASE
      WHEN coalesce(nullif(lower(i.list_item->>'device_type'), ''), 'unknown') NOT IN ('unknown', '未知', '未识别')
        AND coalesce(NULLIF(i.list_item->>'device_type_confidence', '')::double precision, 0) > 0
        THEN (i.list_item->>'device_type_confidence')::double precision
      WHEN coalesce(nullif(lower(i.list_item->>'brand'), ''), 'unknown') NOT IN ('unknown', '未知', '未识别')
        AND coalesce(NULLIF(i.list_item->>'brand_confidence', '')::double precision, 0) > 0
        THEN (i.list_item->>'brand_confidence')::double precision
      WHEN coalesce(NULLIF(i.list_item->'brand_inference'->>'confidence', '')::double precision, 0) > 0
        THEN (i.list_item->'brand_inference'->>'confidence')::double precision
      WHEN coalesce(nullif(lower(i.list_item->>'os_family'), ''), 'unknown') NOT IN ('unknown', '未知', '未识别')
        AND coalesce(NULLIF(i.list_item->>'os_family_confidence', '')::double precision, 0) > 0
        THEN (i.list_item->>'os_family_confidence')::double precision
      ELSE 0
    END) AS confidence_score
  FROM endpoint_inventory_lookup i
  LEFT JOIN endpoint_recognition_summary r ON r.endpoint_id = i.endpoint_id
  WHERE i.filter_brand = ''
)
UPDATE endpoint_inventory_lookup i
SET
  filter_brand = src.filter_brand,
  filter_os_family = src.filter_os_family,
  device_role = src.device_role,
  ecosystem_hint = src.ecosystem_hint,
  confidence_score = src.confidence_score,
  confidence_tier = (CASE
    WHEN src.confidence_score >= 0.85 THEN 3
    WHEN src.confidence_score >= 0.65 THEN 2
    WHEN src.confidence_score > 0 THEN 1
    ELSE 0
  END)::smallint
FROM src
WHERE i.endpoint_id = src.endpoint_id;

-- 终端台账排序与筛选覆盖索引：支持 metadata、position 与高频条件筛选走纯 Index Only Scan。
CREATE INDEX IF NOT EXISTS inventory_lookup_seen_cov
  ON endpoint_inventory_lookup (last_seen DESC NULLS LAST, endpoint_id)
  INCLUDE (filter_brand, filter_os_family, device_role, ecosystem_hint, confidence_score, confidence_tier);

-- 有效路由器部分索引：加速置信度筛选中的有效路由器集合提取，避免扫描数万条无效/过期评估。
CREATE INDEX IF NOT EXISTS router_assessments_active_role_idx
  ON router_assessments (role, expires_at)
  INCLUDE (assessment_id, endpoint_id, mac, status, brand, model, confidence)
  WHERE NOT brand_reference_only AND NOT infrastructure AND NOT ambiguous;

-- 身份接入批次非完成状态部分索引：加速 /integrations/identity/status 失败与待处理计数，避免全表扫大表。
CREATE INDEX IF NOT EXISTS idx_identity_ingest_batches_non_completed
  ON identity_ingest_batches (status)
  WHERE status <> 'completed';

-- 共享上网发现窗口统计覆盖索引：加速 /shared-access/observations/summary?window=today，避免重度回表。
CREATE INDEX IF NOT EXISTS shared_findings_report_cov
  ON shared_access_findings (observed_at)
  INCLUDE (sensor_id, campus_id, access_domain, ip, account_id, outcome, basis, reason, case_id, action_id);
