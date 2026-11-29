-- Retire dead write-amplifying materialized view application_connection_dirty_log_mv
-- (verified zero consumers in both 184 and 204 codebases; v2 uses
-- application_recognized_connection_dirty_log). Keep the underlying historical
-- table untouched for forward-compatible rollback safety.
DROP VIEW IF EXISTS application_connection_dirty_log_mv;

-- Add minmax skipping indexes on stream_risk_features_v1 time columns so
-- account_id-based incremental risk lookups prune granules outside the 10m
-- rolling window before reading account bloom filters or feature_json.
-- Note: shared_observation_events_v2 and shared_association_events_v1 remain
-- authoritative single-copy stores whose retirement is gated on verified
-- archival in shared_observation_archive_v1 (no destructive blind TTL).
ALTER TABLE stream_risk_features_v1
  ADD INDEX IF NOT EXISTS risk_feature_observed_minmax observed_at TYPE minmax GRANULARITY 1;
ALTER TABLE stream_risk_features_v1
  ADD INDEX IF NOT EXISTS risk_feature_accepted_minmax accepted_at TYPE minmax GRANULARITY 1;
