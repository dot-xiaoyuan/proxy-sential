CREATE TABLE IF NOT EXISTS system_license_state (
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL DEFAULT 'srun-dpi',
  machine_id TEXT NOT NULL DEFAULT '',
  license_code TEXT NOT NULL DEFAULT '',
  algorithm TEXT NOT NULL DEFAULT '',
  license_type TEXT NOT NULL DEFAULT '',
  revoked BOOLEAN NOT NULL DEFAULT FALSE,
  revoked_reason TEXT NOT NULL DEFAULT '',
  clock_stamp TEXT NOT NULL DEFAULT '',
  activated_at TEXT NOT NULL DEFAULT '',
  activated_by TEXT NOT NULL DEFAULT '',
  last_online_sync TEXT NOT NULL DEFAULT '',
  last_online_state TEXT NOT NULL DEFAULT '',
  last_online_error TEXT NOT NULL DEFAULT '',
  last_server_unix BIGINT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
