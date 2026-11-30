-- 修正迁移 260 在 shared_behavior_observations 上建立的两个部分索引的排序键，
-- 使其与 ListSharedBehavior 实际使用的 (last_seen DESC, observation_id DESC) 游标排序一致，
-- 并设置短 lock_timeout 防止在线迁移阻塞业务写入。

SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS shared_behavior_structured_current_idx;
DROP INDEX IF EXISTS shared_behavior_structured_history_strong_idx;

CREATE INDEX IF NOT EXISTS shared_behavior_structured_current_v2_idx
  ON shared_behavior_observations (last_seen DESC, observation_id DESC)
  WHERE current = true;

CREATE INDEX IF NOT EXISTS shared_behavior_structured_history_strong_v2_idx
  ON shared_behavior_observations (last_seen DESC, observation_id DESC)
  WHERE NOT current
    AND status IN ('confirmed', 'candidate')
    AND (
      (coverage_state = 'verified' AND strong_anchor = 'ieee1905_association' AND device_lower_bound >= 2 AND NOT has_conflicts)
      OR (status = 'confirmed' AND confirmation_basis = 'authenticated_router')
    );
