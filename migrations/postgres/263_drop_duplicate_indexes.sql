-- 263_drop_duplicate_indexes.sql
--
-- Drop 100% duplicate or strictly-subsumed indexes on high-write tables to
-- reduce WAL volume and B-Tree maintenance overhead on mechanical disks.
-- Verified zero direct references in both 184 and 204 codebases.
--
-- 1. idx_action_page_order: exact duplicate of enforcement_actions_page_idx
--    on enforcement_actions(created_at DESC, action_id DESC).
-- 2. idx_sessions_endpoint_started: strictly subsumed by covering index
--    idx_sessions_endpoint_list_cover ON account_sessions(endpoint_id, started_at DESC, session_id)
--    INCLUDE(account_id, ended_at).
-- 3. idx_access_history_endpoint_observed: strictly subsumed by covering index
--    idx_access_history_endpoint_list_cover ON identity_access_history(endpoint_id, last_seen DESC, event_id)
--    INCLUDE(account_id, access_id, first_seen).
-- 4. account_sessions_current_endpoint_lookup: strictly subsumed by
--    account_sessions_active_endpoint_updated_idx ON account_sessions(endpoint_id, updated_at DESC, session_id)
--    WHERE ended_at IS NULL AND endpoint_id IS NOT NULL AND endpoint_id <> ''.

DROP INDEX IF EXISTS idx_action_page_order;
DROP INDEX IF EXISTS idx_sessions_endpoint_started;
DROP INDEX IF EXISTS idx_access_history_endpoint_observed;
DROP INDEX IF EXISTS account_sessions_current_endpoint_lookup;
