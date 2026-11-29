-- Retire 15 verified zero-reference legacy/orphan tables across both 184 (anti-proxy)
-- and 204 (device-discovery) worktrees. None of these tables hold unique raw event
-- bodies, case evidence, or active projections. Forward-compatible DROP IF EXISTS only.

DROP TABLE IF EXISTS account_tag_assessments;
DROP TABLE IF EXISTS account_tag_evidence;
DROP TABLE IF EXISTS account_tag_history;
DROP TABLE IF EXISTS account_tag_rules;
DROP TABLE IF EXISTS account_tag_snapshots;
DROP TABLE IF EXISTS activity_chart_read_model_cursor;
DROP TABLE IF EXISTS application_connection_read_model_cursor;
DROP TABLE IF EXISTS application_observation_read_model_cursor;
DROP TABLE IF EXISTS decision_actions;
DROP TABLE IF EXISTS rulesets;
DROP TABLE IF EXISTS violation_scan_evaluations;
DROP TABLE IF EXISTS identity_projection_cleanup;
DROP TABLE IF EXISTS identity_scope_statistics;
DROP TABLE IF EXISTS shared_identity_snapshot_indexes;
DROP TABLE IF EXISTS shared_identity_snapshot_members;
