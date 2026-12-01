package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// RouterBrandCount 表示在当前观测到的路由器中某个品牌的去重数量统计。
type RouterBrandCount struct {
	Brand string `json:"brand"`
	Count int64  `json:"count"`
}

type RouterObservationReport struct {
	AsOf      time.Time          `json:"as_of"`
	Candidate int64              `json:"candidate"`
	Likely    int64              `json:"likely"`
	Confirmed int64              `json:"confirmed"`
	TopBrands []RouterBrandCount `json:"top_brands,omitempty"`
}

func (s *DBStore) GetRouterObservationReport(ctx context.Context) (RouterObservationReport, error) {
	if s == nil || s.pg == nil {
		return RouterObservationReport{}, errors.New("router observation store unavailable")
	}
	return s.pg.GetRouterObservationReport(ctx)
}

func (s *PostgresStore) GetRouterObservationReport(ctx context.Context) (RouterObservationReport, error) {
	where, args, err := routerWhere(RouterQuery{Role: "router", IncludeCandidates: true})
	if err != nil {
		return RouterObservationReport{}, err
	}
	// 与无筛选路由器列表保持完全一致的设备去重口径，一次扫描同时产出状态汇总与 Top 8 品牌分布。
	var report RouterObservationReport
	var topBrandsRaw []byte
	err = s.db.QueryRowContext(ctx, `WITH current_routers AS MATERIALIZED (
 SELECT DISTINCT ON (device_key) status, COALESCE(NULLIF(trim(assessment->>'brand'), ''), '') AS brand
 FROM router_assessments `+where+`
 ORDER BY device_key,status_rank DESC,confidence DESC,(endpoint_id<>'') DESC,last_seen DESC,assessment_id
)
SELECT now(),
 count(*) FILTER(WHERE status='candidate'),count(*) FILTER(WHERE status='likely'),
 count(*) FILTER(WHERE status='confirmed'),
 COALESCE((SELECT json_agg(t) FROM (
   SELECT brand, count(*)::bigint AS count
   FROM current_routers
   WHERE brand <> ''
   GROUP BY brand
   ORDER BY count DESC, brand ASC
   LIMIT 8
 ) t), '[]'::json)
FROM current_routers`, args...).Scan(&report.AsOf, &report.Candidate, &report.Likely, &report.Confirmed, &topBrandsRaw)
	if err != nil {
		return RouterObservationReport{}, err
	}
	if len(topBrandsRaw) > 0 {
		var brands []RouterBrandCount
		if unmarshalErr := json.Unmarshal(topBrandsRaw, &brands); unmarshalErr == nil && len(brands) > 0 {
			report.TopBrands = brands
		}
	}
	return report, nil
}
