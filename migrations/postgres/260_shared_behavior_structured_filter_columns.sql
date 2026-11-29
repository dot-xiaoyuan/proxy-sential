-- Add structured generated columns and partial indexes on shared_behavior_observations
-- so frequent current/history queries avoid repeated JSONB regex and path evaluation
-- on hot paths while keeping existing INSERT/UPDATE statements 100% forward-compatible.

ALTER TABLE shared_behavior_observations
  ADD COLUMN IF NOT EXISTS confirmation_basis text
    GENERATED ALWAYS AS (COALESCE(observation->>'confirmation_basis', '')) STORED,
  ADD COLUMN IF NOT EXISTS strong_anchor text
    GENERATED ALWAYS AS (COALESCE(observation->>'strong_anchor', '')) STORED,
  ADD COLUMN IF NOT EXISTS device_lower_bound integer
    GENERATED ALWAYS AS (
      CASE
        WHEN (observation->>'device_lower_bound') ~ '^[0-9]{1,9}$'
        THEN (observation->>'device_lower_bound')::integer
        ELSE 0
      END
    ) STORED,
  ADD COLUMN IF NOT EXISTS has_conflicts boolean
    GENERATED ALWAYS AS (
      COALESCE(NULLIF(observation->'conflicts', 'null'::jsonb), '[]'::jsonb) <> '[]'::jsonb
    ) STORED;

CREATE INDEX IF NOT EXISTS shared_behavior_structured_current_idx
  ON shared_behavior_observations (sensor_id, generation_id, window_end DESC)
  WHERE current = true;

CREATE INDEX IF NOT EXISTS shared_behavior_structured_history_strong_idx
  ON shared_behavior_observations (window_end DESC, observation_id DESC)
  WHERE NOT current
    AND status IN ('confirmed', 'candidate')
    AND (
      (coverage_state = 'verified' AND strong_anchor = 'ieee1905_association' AND device_lower_bound >= 2 AND NOT has_conflicts)
      OR (status = 'confirmed' AND confirmation_basis = 'authenticated_router')
    );
