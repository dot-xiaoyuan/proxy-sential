CREATE TABLE IF NOT EXISTS behavior_anomaly_config (
  id TEXT PRIMARY KEY,
  config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS behavior_anomaly_rules (
  rule_id TEXT PRIMARY KEY,
  rule_type TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  value TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'custom',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_behavior_anomaly_rules_type_value
  ON behavior_anomaly_rules (rule_type, lower(value));

CREATE TABLE IF NOT EXISTS behavior_anomaly_findings (
  finding_id TEXT PRIMARY KEY,
  bucket_date TEXT NOT NULL,
  subject_ip TEXT NOT NULL,
  account_id TEXT NOT NULL DEFAULT '',
  campus_id TEXT NOT NULL DEFAULT '',
  sensor_id TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  rule_key TEXT NOT NULL,
  rule_name TEXT NOT NULL,
  severity TEXT NOT NULL,
  score INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open',
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  primary_value TEXT NOT NULL DEFAULT '',
  evidence_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  metrics_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  reviewed_by TEXT NOT NULL DEFAULT '',
  review_note TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_behavior_anomaly_findings_list
  ON behavior_anomaly_findings (status, severity, score DESC, last_seen DESC);

CREATE INDEX IF NOT EXISTS idx_behavior_anomaly_findings_category
  ON behavior_anomaly_findings (category, last_seen DESC);

CREATE INDEX IF NOT EXISTS idx_behavior_anomaly_findings_subject
  ON behavior_anomaly_findings (subject_ip, bucket_date DESC);

CREATE TABLE IF NOT EXISTS behavior_anomaly_runs (
  run_id TEXT PRIMARY KEY,
  trigger TEXT NOT NULL DEFAULT 'scheduled',
  status TEXT NOT NULL DEFAULT 'completed',
  lookback_hours INTEGER NOT NULL DEFAULT 24,
  findings_count INTEGER NOT NULL DEFAULT 0,
  high_risk_count INTEGER NOT NULL DEFAULT 0,
  duration_ms BIGINT NOT NULL DEFAULT 0,
  error_message TEXT NOT NULL DEFAULT '',
  started_at TIMESTAMPTZ NOT NULL,
  finished_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_behavior_anomaly_runs_started
  ON behavior_anomaly_runs (started_at DESC);
