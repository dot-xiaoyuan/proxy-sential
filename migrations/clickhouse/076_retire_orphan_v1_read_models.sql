-- Retire 2 verified zero-reference legacy v1 ClickHouse read-model tables across
-- both 184 (anti-proxy) and 204 (device-discovery) worktrees.

DROP TABLE IF EXISTS activity_chart_bucket_facts;
DROP TABLE IF EXISTS ai_relay_domain_candidates_v1;
