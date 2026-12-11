package store

import (
	"context"
	"encoding/json"
	"proxy-sentinel/internal/sharedaccess"
	"time"
)

// Scalar primary-key lookups run only for the returned page. Links to a
// case appear when its normal synchronization transaction has committed.
const sharedFindingDocument = `observation || coalesce((SELECT jsonb_strip_nulls(jsonb_build_object('case_id',c.case_id,'action_id',a.action_id,
 'account_id',CASE WHEN NOT current AND coalesce(observation->>'account_id','')='' THEN nullif(f.account_id,'') END,
 'review_reason',CASE WHEN NOT current AND coalesce(observation->>'review_reason','')='' THEN nullif(f.reason,'') END)) FROM shared_access_findings f
 LEFT JOIN risk_cases c ON c.case_id=f.case_id LEFT JOIN enforcement_actions a ON a.action_id=f.action_id
 WHERE f.observation_id=shared_behavior_observations.observation_id),'{}'::jsonb)`

func findingFilter(value string) (string, bool) {
	switch value {
	case "", "outlets":
		return "true", true
	case "accounts":
		return "f.account_id<>''", true
	case "router_pending", "unattributed", "exempt", "confirmed":
		return "f.outcome='" + value + "'", true
	case "router":
		return "f.outcome='confirmed' AND f.basis='authenticated_router'", true
	case "multiple":
		return "f.outcome='confirmed' AND f.basis='ieee1905_association'", true
	case "cases":
		return "EXISTS(SELECT 1 FROM risk_cases c WHERE c.case_id=f.case_id)", true
	case "actions":
		return "EXISTS(SELECT 1 FROM enforcement_actions a WHERE a.action_id=f.action_id AND a.mode='record_only')", true
	}
	return "", false
}

func (s *DBStore) PendingSharedFindings(ctx context.Context) ([]sharedaccess.BehaviorAssessment, error) {
	rows, err := s.pg.backgroundDB().QueryContext(ctx, `SELECT o.observation,f.case_id FROM shared_access_findings f JOIN shared_behavior_observations o USING(observation_id)
 WHERE f.case_pending ORDER BY f.observed_at,f.observation_id LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []sharedaccess.BehaviorAssessment
	for rows.Next() {
		var raw []byte
		var id string
		var item sharedaccess.BehaviorAssessment
		if err = rows.Scan(&raw, &id); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &item); err != nil {
			return nil, err
		}
		item.CaseID = id
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *DBStore) SharedFindingReport(ctx context.Context, from, to time.Time) (SharedBehaviorReport, error) {
	return s.pg.sharedFindingReport(ctx, from, to)
}
func (s *PostgresStore) sharedFindingReport(ctx context.Context, from, to time.Time) (SharedBehaviorReport, error) {
	r := SharedBehaviorReport{From: from, AsOf: to}
	// 先在时间窗口内单次扫描 shared_access_findings（命中 shared_findings_report_cov 覆盖索引），
	// 按出口与账号两阶段聚合替代 3 个全局窗口函数 + 14 个 count(DISTINCT) 与全量 LEFT JOIN，
	// 数学语义与原口径严格等价，彻底消除 window=today 撞穿 8s 超时。
	err := s.db.QueryRowContext(ctx, `WITH base AS MATERIALIZED (
 SELECT sensor_id,campus_id,access_domain,ip,account_id,outcome,basis,reason,case_id,action_id
 FROM shared_access_findings
 WHERE observed_at >= $1 AND observed_at < $2
),
outlet_agg AS (
 SELECT
  bool_or(account_id<>'') AS attributed,
  bool_or(outcome='confirmed') AS has_confirmed,
  bool_or(outcome='exempt') AS has_exempt,
  bool_or(outcome='unattributed') AS has_unattributed,
  bool_or(outcome IN ('candidate','unattributed','router_pending')) AS has_pending_outcome,
  bool_or(outcome='unattributed' AND reason IN ('`+outletUncovered+`','`+outletChangesPending+`','`+outletIndexPending+`')) AS has_coverage_gap,
  bool_or(outcome='unattributed' AND reason IN ('`+outletMissingBinding+`','`+outletBindingConflict+`')) AS has_missing_binding,
  bool_or(outcome='unattributed' AND reason='`+outletMirrorMismatch+`') AS has_mirror_mismatch
 FROM base
 GROUP BY sensor_id,campus_id,access_domain,ip
),
account_agg AS (
 SELECT
  account_id,
  bool_or(outcome='router_pending') AS has_router_pending,
  bool_or(outcome='exempt') AS has_exempt,
  bool_or(outcome='confirmed') AS has_confirmed,
  bool_or(outcome='confirmed' AND basis='authenticated_router') AS has_router,
  bool_or(outcome='confirmed' AND basis='ieee1905_association') AS has_multiple
 FROM base
 GROUP BY account_id
),
outlet_stats AS (
 SELECT
  count(*) AS outlets,
  count(*) FILTER (WHERE has_unattributed) AS unattributed,
  count(*) FILTER (WHERE NOT has_confirmed AND NOT has_exempt AND has_pending_outcome) AS pending_review,
  count(*) FILTER (WHERE NOT attributed AND has_coverage_gap) AS coverage_gap_outlets,
  count(*) FILTER (WHERE NOT attributed AND has_missing_binding) AS missing_binding_outlets,
  count(*) FILTER (WHERE NOT attributed AND has_mirror_mismatch) AS mirror_mismatch_outlets
 FROM outlet_agg
),
account_stats AS (
 SELECT
  count(*) FILTER (WHERE account_id<>'') AS accounts,
  count(*) FILTER (WHERE has_router_pending) AS router_pending,
  count(*) FILTER (WHERE has_exempt) AS exempt,
  count(*) FILTER (WHERE has_confirmed) AS confirmed,
  count(*) FILTER (WHERE has_router) AS router,
  count(*) FILTER (WHERE has_multiple) AS multiple
 FROM account_agg
)
SELECT
 o.outlets,
 a.accounts,
 o.unattributed,
 a.router_pending,
 a.exempt,
 a.confirmed,
 a.router,
 a.multiple,
 (SELECT count(*) FROM (SELECT DISTINCT case_id FROM base WHERE case_id<>'') d JOIN risk_cases c ON c.case_id=d.case_id),
 (SELECT count(*) FROM (SELECT DISTINCT action_id FROM base WHERE action_id<>'') d JOIN enforcement_actions ea ON ea.action_id=d.action_id AND ea.mode='record_only'),
 o.pending_review,
 o.coverage_gap_outlets,
 o.missing_binding_outlets,
 o.mirror_mismatch_outlets
FROM outlet_stats o CROSS JOIN account_stats a`, from, to).Scan(&r.Outlets, &r.Accounts, &r.Unattributed, &r.RouterPending, &r.Exempt, &r.Confirmed, &r.Router, &r.Multiple, &r.Cases, &r.Actions, &r.PendingReview, &r.CoverageGapOutlets, &r.MissingBindingOutlets, &r.MirrorMismatchOutlets)
	return r, err
}
