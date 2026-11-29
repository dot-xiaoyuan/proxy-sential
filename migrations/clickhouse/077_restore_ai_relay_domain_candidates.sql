-- Restore ai_relay_domain_candidates_v1 retired in 076. Although Go code does
-- not SELECT directly from this table, active materialized views
-- (ai_relay_domain_candidates_stream_v2_mv on stream_event_body_evidence_v2,
-- ai_relay_domain_candidates_v1_mv on normalized_events, and
-- ai_relay_domain_matches_v1_mv into ai_relay_domain_matches_v1) depend on it
-- as an intermediate 7-day projection table. Dropping it breaks handshake
-- stream archive writes into stream_event_body_evidence_v2 with UNKNOWN_TABLE.
CREATE TABLE IF NOT EXISTS ai_relay_domain_candidates_v1 (
 timestamp DateTime64(6,'UTC'), event_id String, sensor_id LowCardinality(String),
 campus_id LowCardinality(String), subject_ip String, event_type LowCardinality(String),
 dns_query String, sni String, http_host String, snis Array(String), hosts Array(String)
) ENGINE=MergeTree
PARTITION BY toDate(timestamp)
ORDER BY (timestamp,sensor_id,subject_ip,event_id)
TTL toDateTime(timestamp)+INTERVAL 7 DAY DELETE;
