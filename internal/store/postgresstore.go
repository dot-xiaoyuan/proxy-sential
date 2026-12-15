package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/ingest"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/risk"
)

const PostgresDDLPath = "migrations/postgres/001_production_schema.sql"

type PostgresOptions struct {
	DSN                     string
	SensorID                string
	CollectorKind           string
	CollectorVer            string
	InterfaceName           string
	InteractiveMaxOpenConns int
	BackgroundMaxOpenConns  int
}

type backgroundPoolContextKey struct{}

// WithBackgroundPool 标记当前上下文应路由至后台/写入隔离连接池，
// 用于预热、对账与后台巡检任务，避免占用前台交互读/鉴权连接池。
func WithBackgroundPool(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, backgroundPoolContextKey{}, true)
}

// IsBackgroundPoolContext 判断上下文是否声明使用后台/写入隔离连接池。
func IsBackgroundPoolContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(backgroundPoolContextKey{}).(bool)
	return v
}

type PostgresStore struct {
	identityDerivedCutoverID string
	identityDerivedAfter     time.Time
	identityDeltaSnapshot    *IdentitySnapshot
	identityDeltaSnapshotRun int64
	identityDeltaEnabled     bool
	sharedObservationEnabled bool
	inventoryStatus          inventoryStatusCache
	profileBeacon            sharedProfileBeacon
	authPressure             authenticationPressureCache
	recognitionCatalog       recognitionCatalogCache
	onlineAccounts           onlineAccountCache
	networkZones             networkZoneCache
	identityAccept           identityAcceptCache
	db                       *sql.DB
	bgDB                     *sql.DB
	dsn                      string
	sensorID                 string
	collectorKind            string
	collectorVer             string
	interfaceName            string
}

func NewPostgresStore(opts PostgresOptions) (*PostgresStore, error) {
	if err := dbRequired("postgres dsn", opts.DSN); err != nil {
		return nil, err
	}
	db, err := sql.Open("pgx", opts.DSN)
	if err != nil {
		return nil, err
	}
	interactiveMax := 16
	if opts.InteractiveMaxOpenConns > 0 {
		interactiveMax = opts.InteractiveMaxOpenConns
	}
	interactiveIdle := min(interactiveMax, 8)
	db.SetMaxOpenConns(PostgresPoolLimit(interactiveMax))
	db.SetMaxIdleConns(PostgresPoolLimit(interactiveIdle))
	db.SetConnMaxIdleTime(5 * time.Minute)
	db.SetConnMaxLifetime(30 * time.Minute)

	var bgDB *sql.DB
	if opts.BackgroundMaxOpenConns > 0 {
		bgDB, err = sql.Open("pgx", opts.DSN)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		bgMax := opts.BackgroundMaxOpenConns
		bgIdle := min(bgMax, 5)
		bgDB.SetMaxOpenConns(PostgresPoolLimit(bgMax))
		bgDB.SetMaxIdleConns(PostgresPoolLimit(bgIdle))
		bgDB.SetConnMaxIdleTime(5 * time.Minute)
		bgDB.SetConnMaxLifetime(30 * time.Minute)
	}

	sensorID := opts.SensorID
	if sensorID == "" {
		sensorID = "office-30"
	}
	// Collector kind, version and interface stay empty unless the caller
	// declares them. Defaulting them to suricata/ens1f1 made every deployment
	// report a collector and a NIC it never ran; status reads prefer the
	// registered sensors row, and an undeclared field is left blank.
	return &PostgresStore{
		db:                   db,
		bgDB:                 bgDB,
		identityDeltaEnabled: LoadRuntimeFlags().IdentityDeltaEnabled,
		dsn:                  opts.DSN,
		sensorID:             sensorID,
		collectorKind:        strings.TrimSpace(opts.CollectorKind),
		collectorVer:         strings.TrimSpace(opts.CollectorVer),
		interfaceName:        strings.TrimSpace(opts.InterfaceName),
	}, nil
}

// SensorMetadata is the collector identity registered for a sensor. Only the
// process that owns the capture path should declare it, so status reads prefer
// this row over the reader's own process options.
type SensorMetadata struct {
	SensorID      string
	DisplayName   string
	CollectorKind string
	CollectorVer  string
	InterfaceName string
}

// SensorMetadata returns the registered collector identity for one sensor. A
// sensor that never registered is reported as zero metadata, not as an error.
func (s *PostgresStore) SensorMetadata(ctx context.Context, sensorID string) (SensorMetadata, error) {
	if strings.TrimSpace(sensorID) == "" {
		return SensorMetadata{}, nil
	}
	var metadata SensorMetadata
	err := s.db.QueryRowContext(ctx, `
SELECT sensor_id,display_name,collector_kind,COALESCE(collector_version,''),COALESCE(interface_name,'')
FROM sensors WHERE sensor_id=$1`, sensorID).
		Scan(&metadata.SensorID, &metadata.DisplayName, &metadata.CollectorKind, &metadata.CollectorVer, &metadata.InterfaceName)
	if errors.Is(err, sql.ErrNoRows) {
		return SensorMetadata{}, nil
	}
	if err != nil {
		return SensorMetadata{}, err
	}
	return metadata, nil
}

func (s *PostgresStore) DSN() string {
	return s.dsn
}

func (s *PostgresStore) Close() error {
	var firstErr error
	if s.bgDB != nil && s.bgDB != s.db {
		if err := s.bgDB.Close(); err != nil {
			firstErr = err
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *PostgresStore) DB() *sql.DB {
	return s.db
}

// BackgroundDB 返回后台/写入隔离连接池；未开启拆池时回退至默认主连接池。
func (s *PostgresStore) BackgroundDB() *sql.DB {
	if s == nil {
		return nil
	}
	if s.bgDB != nil {
		return s.bgDB
	}
	return s.db
}

// backgroundDB 为包内后台任务与写入路径提供隔离连接池。
func (s *PostgresStore) backgroundDB() *sql.DB {
	return s.BackgroundDB()
}

// queryDB 按上下文池路由标记选择查询连接池：后台预热/巡检走后台池，交互读走主读池。
func (s *PostgresStore) queryDB(ctx context.Context) *sql.DB {
	if IsBackgroundPoolContext(ctx) {
		return s.backgroundDB()
	}
	return s.db
}

func (s *PostgresStore) Health(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *PostgresStore) collector() ingest.Collector {
	return ingest.Collector{Kind: s.collectorKind, Version: s.collectorVer, Interface: s.interfaceName}
}

func (s *PostgresStore) Overview(ctx context.Context) (Overview, error) {
	runs, err := s.ListRuns(ctx, 1)
	if err != nil {
		return Overview{}, err
	}
	counts := map[string]int{"normal": 0, "suspicious": 0, "high": 0, "confirmed": 0}
	rows, err := s.db.QueryContext(ctx, `SELECT level, count(*) FROM risk_snapshots GROUP BY level`)
	if err != nil {
		return Overview{}, fmt.Errorf("query risk level counts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var level string
		var count int
		if err := rows.Scan(&level, &count); err != nil {
			return Overview{}, err
		}
		if _, ok := counts[level]; ok {
			counts[level] = count
		}
	}
	topEvidence, err := s.topEvidence(ctx)
	if err != nil {
		return Overview{}, err
	}
	pendingReviews, err := s.countPendingReviewRisks(ctx)
	if err != nil {
		return Overview{}, err
	}
	latest := Run{SensorID: s.sensorID, Normalized: NormalizedCounts{ByType: map[string]int{}}}
	if len(runs) > 0 {
		latest = runs[0]
	}
	return Overview{
		LevelCounts:    counts,
		PendingReviews: pendingReviews,
		LatestRun:      latest,
		Throughput: map[string]int{
			"events":   latest.Normalized.Emitted,
			"evidence": latest.EvidenceCount,
			"risks":    latest.RiskCount,
		},
		TopEvidence: topEvidence,
	}, nil
}

func (s *PostgresStore) countPendingReviewRisks(ctx context.Context) (int, error) {
	var pending int
	err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM risk_snapshots rs
LEFT JOIN LATERAL (
	SELECT label
	FROM labels
	WHERE lower(trim(target_type)) = 'ip' AND trim(target_id) = host(rs.ip)
	ORDER BY created_at DESC, label_id DESC
	LIMIT 1
) latest_label ON TRUE
WHERE rs.level IN ('high', 'confirmed')
  AND (latest_label.label IS NULL OR latest_label.label = '' OR latest_label.label = $1)`, ReviewStatusUnreviewed).Scan(&pending)
	return pending, err
}

func (s *PostgresStore) ListRisks(ctx context.Context, query Query) (RiskPage, error) {
	limit := query.Limit
	if limit == 0 {
		limit = 50
	}
	if query.SensorID != "" && query.SensorID != s.sensorID {
		return RiskPage{Items: []risk.Snapshot{}, Page: Page{Limit: limit}}, nil
	}
	if query.Level != "" {
		if _, ok := levelRank(query.Level); !ok {
			return RiskPage{}, fmt.Errorf("unknown level: %s", query.Level)
		}
	}
	baseQuery := query
	baseQuery.Level = ""
	baseQuery.Limit = 0
	baseQuery.Cursor = 0
	where, args, err := riskWhere(baseQuery)
	if err != nil {
		return RiskPage{}, err
	}
	// Fast path: when no review-dependent level filter is requested,
	// push pagination directly into SQL and fetch latest labels only for the returned page.
	if query.Level == "" {
		var total int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM risk_snapshots`+where, args...).Scan(&total); err != nil {
			return RiskPage{}, err
		}
		cursor := query.Cursor
		if cursor > total {
			cursor = total
		}
		pageArgs := append(append([]any{}, args...), limit, cursor)
		rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT host(ip), score, level, confidence, "window", evidence_ids, summary, recommended_action, updated_at,
       COALESCE(assessment_level, level), COALESCE(review_disposition, ''), automation_eligible, automation_blockers, detection_basis, independent_signal_groups
FROM risk_snapshots%s
ORDER BY
  CASE level WHEN 'confirmed' THEN 3 WHEN 'high' THEN 2 WHEN 'suspicious' THEN 1 ELSE 0 END DESC,
  score DESC,
  ip ASC
LIMIT $%d OFFSET $%d`, where, len(args)+1, len(args)+2), pageArgs...)
		if err != nil {
			return RiskPage{}, err
		}
		defer rows.Close()
		items, err := scanRiskRows(rows)
		if err != nil {
			return RiskPage{}, err
		}
		ips := make([]string, 0, len(items))
		for _, item := range items {
			ips = append(ips, item.IP)
		}
		labels, err := s.latestLabelsForIPs(ctx, ips)
		if err != nil {
			return RiskPage{}, err
		}
		items = applyLatestReviewLabels(items, labels)
		var next *string
		if cursor+len(items) < total {
			value := fmt.Sprintf("%d", cursor+len(items))
			next = &value
		}
		return RiskPage{Items: items, Page: Page{Limit: limit, NextCursor: next, Total: total}}, nil
	}
	levelWhere := where
	switch query.Level {
	case "confirmed":
		levelWhere = appendSQLWhere(levelWhere, `level = 'confirmed'`)
	case "high":
		levelWhere = appendSQLWhere(levelWhere, `level IN ('high', 'confirmed')`)
	case "suspicious":
		levelWhere = appendSQLWhere(levelWhere, `level IN ('suspicious', 'high', 'confirmed')`)
	}
	// 按有界批次从数据库分页扫描并应用最新复核标签过滤，避免无 LIMIT 全量加载与超大 ANY 数组。
	cursor := query.Cursor
	if cursor < 0 {
		cursor = 0
	}
	batchSize := limit * 4
	if batchSize < 200 {
		batchSize = 200
	}
	if batchSize > 1000 {
		batchSize = 1000
	}
	pageItems := make([]risk.Snapshot, 0, limit)
	matchedTotal := 0
	hasMore := false
	for sqlOffset := 0; ; sqlOffset += batchSize {
		if err := ctx.Err(); err != nil {
			return RiskPage{}, err
		}
		batchArgs := append(append([]any{}, args...), batchSize, sqlOffset)
		rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT host(ip), score, level, confidence, "window", evidence_ids, summary, recommended_action, updated_at,
       COALESCE(assessment_level, level), COALESCE(review_disposition, ''), automation_eligible, automation_blockers, detection_basis, independent_signal_groups
FROM risk_snapshots%s
ORDER BY
  CASE level WHEN 'confirmed' THEN 3 WHEN 'high' THEN 2 WHEN 'suspicious' THEN 1 ELSE 0 END DESC,
  score DESC,
  ip ASC
LIMIT $%d OFFSET $%d`, levelWhere, len(args)+1, len(args)+2), batchArgs...)
		if err != nil {
			return RiskPage{}, err
		}
		batch, scanErr := scanRiskRows(rows)
		rows.Close()
		if scanErr != nil {
			return RiskPage{}, scanErr
		}
		if len(batch) == 0 {
			break
		}
		ips := make([]string, 0, len(batch))
		for _, item := range batch {
			ips = append(ips, item.IP)
		}
		labels, err := s.latestLabelsForIPs(ctx, ips)
		if err != nil {
			return RiskPage{}, err
		}
		batch = applyLatestReviewLabels(batch, labels)
		filtered, err := filterRisks(batch, query)
		if err != nil {
			return RiskPage{}, err
		}
		for _, item := range filtered {
			if matchedTotal >= cursor && len(pageItems) < limit {
				pageItems = append(pageItems, item)
			} else if matchedTotal >= cursor+limit {
				hasMore = true
			}
			matchedTotal++
		}
		if hasMore || len(batch) < batchSize {
			break
		}
	}
	var next *string
	if hasMore {
		value := fmt.Sprintf("%d", cursor+len(pageItems))
		next = &value
	}
	return RiskPage{Items: pageItems, Page: Page{Limit: limit, NextCursor: next, Total: matchedTotal}}, nil
}

func (s *PostgresStore) GetIPRisk(ctx context.Context, ip string) (risk.Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT host(ip), score, level, confidence, "window", evidence_ids, summary, recommended_action, updated_at,
       COALESCE(assessment_level, level), COALESCE(review_disposition, ''), automation_eligible, automation_blockers, detection_basis, independent_signal_groups
FROM risk_snapshots WHERE ip = $1::inet`, ip)
	if err != nil {
		return risk.Snapshot{}, err
	}
	defer rows.Close()
	items, err := scanRiskRows(rows)
	if err != nil {
		return risk.Snapshot{}, err
	}
	labels, err := s.latestLabelsForIPs(ctx, []string{ip})
	if err != nil {
		return risk.Snapshot{}, err
	}
	if len(items) == 0 {
		return applyLatestReviewLabel(normalRisk(ip), labels), nil
	}
	return applyLatestReviewLabel(items[0], labels), nil
}

func (s *PostgresStore) RiskSnapshotMap(ctx context.Context) (map[string]risk.Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT host(ip), score, level, confidence, "window", evidence_ids, summary, recommended_action, updated_at,
       COALESCE(assessment_level, level), COALESCE(review_disposition, ''), automation_eligible, automation_blockers, detection_basis, independent_signal_groups
FROM risk_snapshots`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanRiskRows(rows)
	if err != nil {
		return nil, err
	}
	return riskSnapshotMap(items), nil
}

func appendSQLWhere(where, clause string) string {
	if strings.TrimSpace(where) == "" {
		return " WHERE " + clause
	}
	return where + " AND " + clause
}

func (s *PostgresStore) NonNormalRiskSnapshotMap(ctx context.Context) (map[string]risk.Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT host(ip), score, level, confidence, "window", evidence_ids, summary, recommended_action, updated_at,
       COALESCE(assessment_level, level), COALESCE(review_disposition, ''), automation_eligible, automation_blockers, detection_basis, independent_signal_groups
FROM risk_snapshots
WHERE level <> 'normal' AND level <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanRiskRows(rows)
	if err != nil {
		return nil, err
	}
	return riskSnapshotMap(items), nil
}

// RiskSnapshotsByIPs loads risk snapshots only for a bounded set of IPs instead
// of scanning the entire risk_snapshots table on request paths.
func (s *PostgresStore) RiskSnapshotsByIPs(ctx context.Context, ips []string) (map[string]risk.Snapshot, error) {
	cleaned := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		trimmed := strings.TrimSpace(ip)
		parsed := net.ParseIP(trimmed)
		if parsed == nil {
			continue
		}
		canonical := parsed.String()
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		cleaned = append(cleaned, canonical)
	}
	if len(cleaned) == 0 {
		return map[string]risk.Snapshot{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT host(ip), score, level, confidence, "window", evidence_ids, summary, recommended_action, updated_at,
       COALESCE(assessment_level, level), COALESCE(review_disposition, ''), automation_eligible, automation_blockers, detection_basis, independent_signal_groups
FROM risk_snapshots
WHERE ip = ANY($1::inet[])`, cleaned)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanRiskRows(rows)
	if err != nil {
		return nil, err
	}
	return riskSnapshotMap(items), nil
}

func (s *PostgresStore) GetIPEvidence(ctx context.Context, ip string, limit int) ([]evidence.Evidence, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT evidence_id, host(ip), type, "window", score, confidence, severity, reason, samples, created_at, metadata
FROM evidence WHERE ip = $1::inet ORDER BY created_at DESC, evidence_id ASC LIMIT $2`, ip, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []evidence.Evidence{}
	for rows.Next() {
		var item evidence.Evidence
		var samples, metadata []byte
		var created time.Time
		if err := rows.Scan(&item.EvidenceID, &item.IP, &item.Type, &item.Window, &item.Score, &item.Confidence, &item.Severity, &item.Reason, &samples, &created, &metadata); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(samples, &item.Samples); err != nil {
			return nil, err
		}
		var extra evidence.Evidence
		if err := json.Unmarshal(metadata, &extra); err != nil {
			return nil, err
		}
		item.SharedAccess = extra.SharedAccess
		item.CreatedAt = created.Format(time.RFC3339Nano)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *PostgresStore) GetAccountIdentity(ctx context.Context, accountID string, query Query) (AccountIdentityProfile, bool, error) {
	limit := identityLimit(query.Limit)
	state := IdentityState{
		Endpoints:      []EndpointEntity{},
		Infrastructure: []InfrastructureEntity{},
		Sessions:       []AccountSession{},
		IPMACHistory:   []IdentityIPMACHistory{},
		AccessHistory:  []IdentityAccessHistory{},
	}
	endpointIDs := map[string]struct{}{}
	sessions, err := s.queryAccountSessions(ctx, "account_id = $1", []any{accountID}, limit)
	if err != nil {
		return AccountIdentityProfile{}, false, err
	}
	projected, err := s.projectedAccountSessions(ctx, accountID, limit)
	if err != nil {
		return AccountIdentityProfile{}, false, err
	}
	seen := map[string]bool{}
	for _, session := range projected {
		seen[accountSessionScopeKey(session)] = true
	}
	for _, session := range sessions {
		if !seen[accountSessionScopeKey(session)] {
			projected = append(projected, session)
		}
	}
	sessions = projected
	state.Sessions = sessions
	for _, session := range sessions {
		if session.EndpointID != "" {
			endpointIDs[session.EndpointID] = struct{}{}
		}
	}
	ipHistory, err := s.queryIdentityIPMACHistory(ctx, "account_id = $1", []any{accountID}, limit)
	if err != nil {
		return AccountIdentityProfile{}, false, err
	}
	state.IPMACHistory = ipHistory
	for _, item := range ipHistory {
		if item.EndpointID != "" {
			endpointIDs[item.EndpointID] = struct{}{}
		}
	}
	accessHistory, err := s.queryIdentityAccessHistory(ctx, "account_id = $1", []any{accountID}, limit)
	if err != nil {
		return AccountIdentityProfile{}, false, err
	}
	state.AccessHistory = accessHistory
	for _, item := range accessHistory {
		if item.EndpointID != "" {
			endpointIDs[item.EndpointID] = struct{}{}
		}
	}
	for endpointID := range endpointIDs {
		endpoint, ok, err := s.getEndpointEntity(ctx, endpointID)
		if err != nil {
			return AccountIdentityProfile{}, false, err
		}
		if ok {
			state.Endpoints = append(state.Endpoints, endpoint)
		}
	}
	profile, ok := BuildAccountIdentityProfile(state, accountID)
	return profile, ok, nil
}

func (s *PostgresStore) ResolveIdentityAt(ctx context.Context, ip, at string) (IdentityAttribution, bool, error) {
	when, err := optionalTime(at)
	if err != nil || when.IsZero() {
		return IdentityAttribution{}, false, fmt.Errorf("invalid identity attribution time: %s", at)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT session_id,account_id,COALESCE(endpoint_id,''),COALESCE(person_type,''),COALESCE(department,''),COALESCE(campus_id,''),COALESCE(building_id,''),COALESCE(network_zone_id,''),COALESCE(ssid,''),COALESCE(vlan,''),COALESCE(ap,''),COALESCE(host(nas_ip),'') FROM account_sessions WHERE ip=$1::inet AND started_at <= $2 AND (ended_at IS NULL OR ended_at >= $2) ORDER BY identity_confidence DESC, started_at DESC LIMIT 2`, ip, when)
	if err != nil {
		return IdentityAttribution{}, false, err
	}
	defer rows.Close()
	items := []IdentityAttribution{}
	for rows.Next() {
		var item IdentityAttribution
		if err := rows.Scan(&item.SessionID, &item.AccountID, &item.EndpointID, &item.PersonType, &item.Department, &item.CampusID, &item.BuildingID, &item.NetworkZoneID, &item.SSID, &item.VLAN, &item.AP, &item.NASIP); err != nil {
			return IdentityAttribution{}, false, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return IdentityAttribution{}, false, err
	}
	if len(items) == 0 {
		result, ok, histErr := s.resolveIdentityHistoryAt(ctx, ip, when)
		if ok && histErr == nil {
			s.enrichIdentityAttributionFromZones(ctx, &result, ip)
		}
		return result, ok, histErr
	}
	result := items[0]
	if len(items) > 1 && (items[1].AccountID != result.AccountID || items[1].EndpointID != result.EndpointID) {
		result.Conflict = true
		result.ConflictReason = "同一时间窗口存在多个账号或终端会话"
	}
	s.enrichIdentityAttributionFromZones(ctx, &result, ip)
	return result, true, nil
}

func (s *PostgresStore) resolveIdentityHistoryAt(ctx context.Context, ip string, when time.Time) (IdentityAttribution, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT endpoint_id,COALESCE(account_id,'') FROM identity_ip_mac_history WHERE ip=$1::inet AND endpoint_id IS NOT NULL AND endpoint_id<>'' AND first_seen <= $2 AND last_seen >= $2 ORDER BY endpoint_id LIMIT 2`, ip, when)
	if err != nil {
		return IdentityAttribution{}, false, err
	}
	defer rows.Close()
	items := []IdentityAttribution{}
	for rows.Next() {
		var item IdentityAttribution
		if err := rows.Scan(&item.EndpointID, &item.AccountID); err != nil {
			return IdentityAttribution{}, false, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return IdentityAttribution{}, false, err
	}
	if len(items) == 0 {
		return IdentityAttribution{}, false, nil
	}
	result := items[0]
	if len(items) > 1 {
		result.Conflict = true
		result.ConflictReason = "同一事件时间存在多个终端身份历史"
	}
	return result, true, nil
}

func (s *PostgresStore) GetEndpointIdentity(ctx context.Context, endpointID string, query Query) (EndpointIdentityProfile, bool, error) {
	return s.getEndpointIdentity(ctx, endpointID, query, false)
}

func (s *PostgresStore) getEndpointIdentity(ctx context.Context, endpointID string, query Query, recognitionOnly bool) (EndpointIdentityProfile, bool, error) {
	var snapshotErr error
	ctx, snapshotErr = s.domainSnapshot(ctx)
	if snapshotErr != nil {
		return EndpointIdentityProfile{}, false, snapshotErr
	}
	limit := identityLimit(query.Limit)
	state := IdentityState{
		Endpoints:      []EndpointEntity{},
		Infrastructure: []InfrastructureEntity{},
		Sessions:       []AccountSession{},
		IPMACHistory:   []IdentityIPMACHistory{},
		AccessHistory:  []IdentityAccessHistory{},
	}
	if endpoint, ok, err := s.getEndpointEntity(ctx, endpointID); err != nil {
		return EndpointIdentityProfile{}, false, err
	} else if ok {
		state.Endpoints = append(state.Endpoints, endpoint)
	}
	sessions, err := s.queryAccountSessions(ctx, "endpoint_id = $1", []any{endpointID}, limit)
	if err != nil {
		return EndpointIdentityProfile{}, false, err
	}
	state.Sessions = sessions
	if recognitionOnly {
		state.IPMACHistory, state.AccessHistory, err = s.recognitionHistory(ctx, endpointID, limit)
		if err != nil {
			return EndpointIdentityProfile{}, false, err
		}
	} else {
		state.IPMACHistory, err = s.queryIdentityIPMACHistory(ctx, "endpoint_id = $1", []any{endpointID}, limit)
		if err != nil {
			return EndpointIdentityProfile{}, false, err
		}
		state.AccessHistory, err = s.queryIdentityAccessHistory(ctx, "endpoint_id = $1", []any{endpointID}, limit)
		if err != nil {
			return EndpointIdentityProfile{}, false, err
		}
	}
	profile, ok := BuildEndpointIdentityProfile(state, endpointID)
	if ok {
		now := time.Now().UTC()
		names, nameErr := s.DeviceNames(ctx, []string{endpointID}, now)
		if nameErr != nil {
			return profile, false, nameErr
		}
		hints, hintErr := s.PassiveDiscoveryRecognitionHints(ctx, []string{endpointID}, now)
		if hintErr != nil {
			return profile, false, hintErr
		}
		streamHints, streamErr := s.StreamDiscoveryRecognitionHints(ctx, []string{endpointID}, now)
		if streamErr != nil {
			return profile, false, streamErr
		}
		profile.DeviceName = names[endpointID]
		profile.DiscoveryRecognitionHints = append(hints[endpointID], streamHints[endpointID]...)
		observe, _ := ctx.Value(recognitionTimingContextKey{}).(func(string, time.Duration))
		item := buildEndpointDeviceInventoryMeasured(profile, observe)
		if err := s.enrichDomainRecognition(ctx, &item); err != nil {
			return profile, false, err
		}
		item.DeviceName = profile.DeviceName
		profile.Recognition = &item
		profile.BrandInference = item.BrandInference
		profile.EcosystemEvidence, err = s.ListEndpointDomainEvidence(ctx, endpointID, 200)
		if err != nil {
			return profile, false, err
		}
	}
	return profile, ok, nil
}

func (s *PostgresStore) ListEndpointDevices(ctx context.Context, query Query) (EndpointDevicePage, error) {
	var snapshotErr error
	ctx, snapshotErr = s.domainSnapshot(ctx)
	if snapshotErr != nil {
		return EndpointDevicePage{}, snapshotErr
	}
	limit := query.Limit
	if limit == 0 {
		limit = 50
	}
	snapshot := ctx.Value(domainReadKey{}).(domainReadSnapshot)
	where := []string{"entity_role = 'endpoint'"}
	args := []any{snapshot.version, snapshot.now.Add(-7 * 24 * time.Hour), snapshot.now}
	where = append(where, "$1::text IS NOT NULL", "$2::timestamptz <= $3::timestamptz")
	catalog, facetsAsOf, err := s.endpointRecognitionCatalog(ctx)
	if err != nil {
		return EndpointDevicePage{}, err
	}
	if query.View == "recent" {
		scopedRows, scopeErr := s.db.QueryContext(ctx, `SELECT endpoint_id FROM endpoint_entities WHERE entity_role='endpoint' AND last_seen >= $1 AND last_seen <= $2`, deviceViewStart(query, snapshot.now), snapshot.now)
		if scopeErr != nil {
			return EndpointDevicePage{}, scopeErr
		}
		ids := map[string]bool{}
		for scopedRows.Next() {
			var id string
			if scopeErr = scopedRows.Scan(&id); scopeErr != nil {
				scopedRows.Close()
				return EndpointDevicePage{}, scopeErr
			}
			ids[id] = true
		}
		scopeErr = scopedRows.Err()
		scopedRows.Close()
		if scopeErr != nil {
			return EndpointDevicePage{}, scopeErr
		}
		scoped := make([]EndpointDeviceInventory, 0, len(catalog))
		for _, item := range catalog {
			if ids[item.EndpointID] {
				scoped = append(scoped, item)
			}
		}
		catalog = scoped
		args = append(args, deviceViewStart(query, snapshot.now))
		where = append(where, "last_seen >= $"+strconvArg(len(args))+" AND last_seen <= $3")
	}
	facets := deviceFilterFacets(catalog)
	if query.Brand != "" || query.OSFamily != "" {
		matching := []string{}
		for _, item := range catalog {
			if deviceRecognitionMatches(item, query) {
				matching = append(matching, item.EndpointID)
			}
		}
		args = append(args, matching)
		where = append(where, "endpoint_id = ANY($"+strconvArg(len(args))+"::text[])")
	}
	if query.SrcIP != "" {
		args = append(args, query.SrcIP)
		parameter := "$" + strconvArg(len(args))
		where = append(where, `(EXISTS(SELECT 1 FROM identity_ip_mac_history ip_filter WHERE ip_filter.endpoint_id=endpoint_entities.endpoint_id AND ip_filter.ip=`+parameter+`::inet) OR EXISTS(SELECT 1 FROM account_sessions ip_session WHERE ip_session.endpoint_id=endpoint_entities.endpoint_id AND ip_session.ip=`+parameter+`::inet))`)
	}

	if ip := net.ParseIP(strings.TrimSpace(query.Q)); ip != nil {
		base := len(args)
		args = append(args, ip.String(), query.View == "recent", deviceViewStart(query, snapshot.now), snapshot.now)
		relation := deviceIPMatchRelation
		for n := 4; n >= 1; n-- {
			relation = strings.ReplaceAll(relation, "$"+strconvArg(n), "$MATCH"+strconvArg(base+n))
		}
		relation = strings.ReplaceAll(relation, "$MATCH", "$")
		where = append(where, "endpoint_id IN (SELECT endpoint_id FROM ("+relation+") exact_ip)")
	} else if query.Q != "" {
		args = append(args, "%"+strings.ToLower(query.Q)+"%")
		placeholder := "$" + strconvArg(len(args))
		where = append(where, `(EXISTS (SELECT 1 FROM device_name_evidence name_search WHERE name_search.endpoint_id=endpoint_entities.endpoint_id AND lower(name_search.value) LIKE `+placeholder+`) OR EXISTS (SELECT 1 FROM device_name_notes name_note WHERE name_note.endpoint_id=endpoint_entities.endpoint_id AND lower(name_note.value) LIKE `+placeholder+`) OR lower(endpoint_id) LIKE `+placeholder+` OR lower(coalesce(primary_mac, '')) LIKE `+placeholder+` OR lower(coalesce(registration_status, '')) LIKE `+placeholder+` OR lower(coalesce(owner_account, '')) LIKE `+placeholder+` OR lower(coalesce(owner_name, '')) LIKE `+placeholder+` OR lower(coalesce(owner_department, '')) LIKE `+placeholder+` OR lower(coalesce(asset_tag, '')) LIKE `+placeholder+` OR EXISTS (SELECT 1 FROM identity_ip_mac_history ip_search WHERE ip_search.endpoint_id=endpoint_entities.endpoint_id AND lower(host(ip_search.ip)) LIKE `+placeholder+`) OR EXISTS (SELECT 1 FROM account_sessions session_search WHERE session_search.endpoint_id=endpoint_entities.endpoint_id AND (lower(host(session_search.ip)) LIKE `+placeholder+` OR lower(session_search.account_id) LIKE `+placeholder+`)) OR EXISTS (SELECT 1 FROM endpoint_domain_evidence_events domain_search WHERE domain_search.endpoint_id=endpoint_entities.endpoint_id AND domain_search.rule_version=$1 AND domain_search.observed_at BETWEEN $2 AND $3 AND lower(domain_search.ecosystem) LIKE `+placeholder+`))`)
	}
	if query.Ecosystem != "" {
		args = append(args, strings.ToLower(query.Ecosystem))
		placeholder := "$" + strconvArg(len(args))
		where = append(where, "EXISTS (SELECT 1 FROM endpoint_domain_evidence_events ecosystem_filter WHERE ecosystem_filter.endpoint_id=endpoint_entities.endpoint_id AND ecosystem_filter.rule_version=$1 AND ecosystem_filter.observed_at BETWEEN $2 AND $3 AND lower(ecosystem_filter.ecosystem)="+placeholder+")")
	}
	for column, value := range map[string]string{"campus_id": query.CampusID, "department": query.Department, "person_type": query.PersonType, "ssid": query.SSID, "vlan": query.VLAN, "ap": query.AP, "nas_ip": query.NASIP} {
		if value == "" {
			continue
		}
		args = append(args, value)
		placeholder := "$" + strconvArg(len(args))
		where = append(where, "EXISTS (SELECT 1 FROM account_sessions identity_filter WHERE identity_filter.endpoint_id = endpoint_entities.endpoint_id AND identity_filter."+column+"::text = "+placeholder+" AND (identity_filter.ended_at IS NULL OR identity_filter.ended_at >= now()))")
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM endpoint_entities"+whereSQL, args...).Scan(&total); err != nil {
		return EndpointDevicePage{}, err
	}
	if limit < 0 {
		limit = total
	}
	selectArgs := append(append([]any{}, args...), limit, query.Cursor)
	rows, err := s.db.QueryContext(ctx, `
SELECT endpoint_id
FROM endpoint_entities`+whereSQL+`
ORDER BY last_seen DESC NULLS LAST, registration_updated_at DESC NULLS LAST, endpoint_id ASC
LIMIT $`+strconvArg(len(selectArgs)-1)+` OFFSET $`+strconvArg(len(selectArgs)), selectArgs...)
	if err != nil {
		return EndpointDevicePage{}, err
	}
	defer rows.Close()
	endpointIDs := []string{}
	for rows.Next() {
		var endpointID string
		if err := rows.Scan(&endpointID); err != nil {
			return EndpointDevicePage{}, err
		}
		endpointIDs = append(endpointIDs, endpointID)
	}
	if err := rows.Err(); err != nil {
		return EndpointDevicePage{}, err
	}
	allItems, err := s.endpointDevicePage(ctx, endpointIDs, catalog, facetsAsOf)
	if err != nil {
		return EndpointDevicePage{}, err
	}
	items := allItems
	matches, matchErr := s.deviceIPMatches(ctx, endpointIDs, query, snapshot.now)
	if matchErr != nil {
		return EndpointDevicePage{}, matchErr
	}
	for i := range items {
		if m := matches[items[i].EndpointID]; m != nil {
			m.IsRecentIP = net.ParseIP(m.IP).Equal(net.ParseIP(items[i].CurrentIP))
			items[i].IPMatch = m
		}
	}
	names, nameErr := s.DeviceNames(ctx, endpointIDs, snapshot.now)
	if nameErr != nil {
		return EndpointDevicePage{}, nameErr
	}
	for i := range items {
		items[i].DeviceName = names[items[i].EndpointID]
	}

	var next *string
	if query.Cursor+len(endpointIDs) < total {
		value := fmt.Sprintf("%d", query.Cursor+len(endpointIDs))
		next = &value
	}
	return EndpointDevicePage{Items: items, Facets: facets, FacetsAsOf: facetsAsOf.UTC().Format(time.RFC3339Nano), Page: Page{Limit: query.Limit, NextCursor: next, Total: total}}, nil
}

func identityLimit(limit int) int {
	if limit == 0 {
		return 200
	}
	if limit < 0 {
		return 10000
	}
	return limit
}

func (s *PostgresStore) getEndpointEntity(ctx context.Context, endpointID string) (EndpointEntity, bool, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT endpoint_id, primary_mac, entity_role, first_seen, last_seen, identity_confidence, attributes,
       registration_status, owner_account, owner_name, owner_department, asset_tag, ownership_class,
       registered_by, registered_at, registration_note, merge_status,
       merged_into_endpoint_id, split_from_endpoint_id, registration_updated_by, registration_updated_at
FROM endpoint_entities WHERE endpoint_id = $1`, endpointID)
	if err != nil {
		return EndpointEntity{}, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return EndpointEntity{}, false, rows.Err()
	}
	endpoint, err := scanEndpointEntity(rows)
	if err != nil {
		return EndpointEntity{}, false, err
	}
	return endpoint, true, rows.Err()
}

func (s *PostgresStore) queryAccountSessions(ctx context.Context, where string, args []any, limit int) ([]AccountSession, error) {
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `
SELECT session_id, account_id, endpoint_id, host(ip), mac, access_id, source, started_at, ended_at, identity_confidence, raw_ref, policy_metadata
FROM account_sessions
WHERE `+where+`
ORDER BY started_at DESC, session_id ASC
LIMIT $`+strconvArg(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AccountSession{}
	for rows.Next() {
		item, err := scanAccountSession(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *PostgresStore) queryIdentityIPMACHistory(ctx context.Context, where string, args []any, limit int) ([]IdentityIPMACHistory, error) {
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `
SELECT event_id, endpoint_id, account_id, entity_role, host(ip), mac, source, first_seen, last_seen, identity_confidence, event_ids_sample
FROM identity_ip_mac_history
WHERE `+where+`
ORDER BY last_seen DESC, first_seen DESC, host(ip) ASC, event_id ASC
LIMIT $`+strconvArg(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []IdentityIPMACHistory{}
	for rows.Next() {
		item, err := scanIdentityIPMACHistory(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *PostgresStore) queryIdentityAccessHistory(ctx context.Context, where string, args []any, limit int) ([]IdentityAccessHistory, error) {
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `
SELECT event_id, endpoint_id, account_id, entity_role, access_id, access_type, ap, switch_id, switch_port, vlan, source, first_seen, last_seen, identity_confidence, event_ids_sample
FROM identity_access_history
WHERE `+where+`
ORDER BY last_seen DESC, event_id ASC
LIMIT $`+strconvArg(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []IdentityAccessHistory{}
	for rows.Next() {
		item, err := scanIdentityAccessHistory(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanEndpointEntity(rows *sql.Rows) (EndpointEntity, error) {
	var item EndpointEntity
	var primaryMAC, ownerAccount, ownerName, ownerDepartment, assetTag, registeredBy, registrationNote, mergedInto, splitFrom, updatedBy sql.NullString
	var firstSeen, lastSeen, registeredAt, updatedAt sql.NullTime
	var attrs []byte
	if err := rows.Scan(
		&item.EndpointID, &primaryMAC, &item.EntityRole, &firstSeen, &lastSeen, &item.IdentityConfidence, &attrs,
		&item.RegistrationStatus, &ownerAccount, &ownerName, &ownerDepartment, &assetTag, &item.OwnershipClass,
		&registeredBy, &registeredAt, &registrationNote, &item.MergeStatus,
		&mergedInto, &splitFrom, &updatedBy, &updatedAt,
	); err != nil {
		return EndpointEntity{}, err
	}
	item.PrimaryMAC = nullStringValue(primaryMAC)
	item.FirstSeen = nullTimeText(firstSeen)
	item.LastSeen = nullTimeText(lastSeen)
	item.Attributes = map[string]any{}
	_ = json.Unmarshal(attrs, &item.Attributes)
	item.OwnerAccount = nullStringValue(ownerAccount)
	item.OwnerName = nullStringValue(ownerName)
	item.OwnerDepartment = nullStringValue(ownerDepartment)
	item.AssetTag = nullStringValue(assetTag)
	item.RegisteredBy = nullStringValue(registeredBy)
	item.RegisteredAt = nullTimeText(registeredAt)
	item.RegistrationNote = nullStringValue(registrationNote)
	item.MergedIntoEndpointID = nullStringValue(mergedInto)
	item.SplitFromEndpointID = nullStringValue(splitFrom)
	item.RegistrationUpdateByID = nullStringValue(updatedBy)
	item.RegistrationUpdatedAt = nullTimeText(updatedAt)
	ensureEndpointRegistrationDefaults(&item)
	return item, nil
}

func scanAccountSession(rows *sql.Rows) (AccountSession, error) {
	var item AccountSession
	var endpointID, ip, mac, accessID sql.NullString
	var startedAt time.Time
	var endedAt sql.NullTime
	var rawRef, policyMetadata []byte
	if err := rows.Scan(&item.SessionID, &item.AccountID, &endpointID, &ip, &mac, &accessID, &item.Source, &startedAt, &endedAt, &item.IdentityConfidence, &rawRef, &policyMetadata); err != nil {
		return AccountSession{}, err
	}
	item.EndpointID = nullStringValue(endpointID)
	item.IP = nullStringValue(ip)
	item.MAC = nullStringValue(mac)
	item.AccessID = nullStringValue(accessID)
	item.StartedAt = startedAt.Format(time.RFC3339Nano)
	item.EndedAt = nullTimeText(endedAt)
	item.RawRef = map[string]any{}
	_ = json.Unmarshal(rawRef, &item.RawRef)
	var metadata AccountSession
	_ = json.Unmarshal(policyMetadata, &metadata)
	item.GroupID = metadata.GroupID
	item.ProductID = metadata.ProductID
	item.AccessDomain = metadata.AccessDomain
	item.LastConfirmedAt = metadata.LastConfirmedAt
	item.HeartbeatSeconds = metadata.HeartbeatSeconds
	item.ReconcileSeconds = metadata.ReconcileSeconds
	item.DeviceClass = metadata.DeviceClass
	item.CampusID = metadata.CampusID
	item.VLAN = metadata.VLAN
	return item, nil
}

func scanIdentityIPMACHistory(rows *sql.Rows) (IdentityIPMACHistory, error) {
	var item IdentityIPMACHistory
	var endpointID, accountID, ip, mac sql.NullString
	var firstSeen, lastSeen time.Time
	var eventIDs []byte
	if err := rows.Scan(&item.EventID, &endpointID, &accountID, &item.EntityRole, &ip, &mac, &item.Source, &firstSeen, &lastSeen, &item.IdentityConfidence, &eventIDs); err != nil {
		return IdentityIPMACHistory{}, err
	}
	item.EndpointID = nullStringValue(endpointID)
	item.AccountID = nullStringValue(accountID)
	item.IP = nullStringValue(ip)
	item.MAC = nullStringValue(mac)
	item.FirstSeen = firstSeen.Format(time.RFC3339Nano)
	item.LastSeen = lastSeen.Format(time.RFC3339Nano)
	_ = json.Unmarshal(eventIDs, &item.EventIDsSample)
	return item, nil
}

func scanIdentityAccessHistory(rows *sql.Rows) (IdentityAccessHistory, error) {
	var item IdentityAccessHistory
	var endpointID, accountID, accessType, ap, switchID, switchPort, vlan sql.NullString
	var firstSeen, lastSeen time.Time
	var eventIDs []byte
	if err := rows.Scan(&item.EventID, &endpointID, &accountID, &item.EntityRole, &item.AccessID, &accessType, &ap, &switchID, &switchPort, &vlan, &item.Source, &firstSeen, &lastSeen, &item.IdentityConfidence, &eventIDs); err != nil {
		return IdentityAccessHistory{}, err
	}
	item.EndpointID = nullStringValue(endpointID)
	item.AccountID = nullStringValue(accountID)
	item.AccessType = nullStringValue(accessType)
	item.AP = nullStringValue(ap)
	item.SwitchID = nullStringValue(switchID)
	item.SwitchPort = nullStringValue(switchPort)
	item.VLAN = nullStringValue(vlan)
	item.FirstSeen = firstSeen.Format(time.RFC3339Nano)
	item.LastSeen = lastSeen.Format(time.RFC3339Nano)
	_ = json.Unmarshal(eventIDs, &item.EventIDsSample)
	return item, nil
}

func nullStringValue(value sql.NullString) string {
	if value.Valid {
		return value.String
	}
	return ""
}

func nullEmptyString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func nullTimeText(value sql.NullTime) string {
	if value.Valid {
		return value.Time.Format(time.RFC3339Nano)
	}
	return ""
}

// The global top N can only contain rows from each sensor's top N. Sensors is
// the authoritative foreign-key parent, including quiet sensors; this keeps
// ordering and tie breaks while using the existing sensor/time index.
func (s *PostgresStore) ListRuns(ctx context.Context, limit int) ([]Run, error) {
	if limit == 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT r.run_id, r.sensor_id, r.started_at, r.finished_at, r.previous_offset, r.new_offset, r.truncated,
       r.normalized_read, r.normalized_emitted, r.normalized_skipped, r.normalized_malformed,
       r.evidence_count, r.risk_count, r.risk_list_count, r.summary
FROM sensors s CROSS JOIN LATERAL (
 SELECT * FROM collector_runs c WHERE c.sensor_id=s.sensor_id
 ORDER BY c.started_at DESC,c.run_id DESC LIMIT $1
) r
ORDER BY r.started_at DESC,r.run_id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	runs := []Run{}
	for rows.Next() {
		var run Run
		var started, finished time.Time
		var summaryJSON []byte
		if err := rows.Scan(&run.RunID, &run.SensorID, &started, &finished, &run.PreviousOffset, &run.NewOffset, &run.Truncated, &run.Normalized.Read, &run.Normalized.Emitted, &run.Normalized.Skipped, &run.Normalized.Malformed, &run.EvidenceCount, &run.RiskCount, &run.RiskListCount, &summaryJSON); err != nil {
			return nil, err
		}
		run.StartedAt = started.Format(time.RFC3339Nano)
		run.FinishedAt = finished.Format(time.RFC3339Nano)
		run.Normalized.ByType = map[string]int{}
		if len(summaryJSON) > 0 {
			var stored storedRunSummary
			if err := json.Unmarshal(summaryJSON, &stored); err == nil {
				if stored.ZeekStatus == "" && stored.ZeekNormalized.Emitted == 0 {
					stored = legacyStoredRunSummary(summaryJSON, stored)
				}
				if stored.Normalized.ByType != nil {
					run.Normalized.ByType = stored.Normalized.ByType
				}
				run.ZeekNormalized = stored.ZeekNormalized
				run.ZeekStatus = stored.ZeekStatus
				run.ZeekReason = stored.ZeekReason
				run.ZeekPrevOffset = stored.ZeekPrevOffset
				run.ZeekNewOffset = stored.ZeekNewOffset
				run.ZeekTruncated = stored.ZeekTruncated
				run.ZeekSoftwarePrevOffset = stored.ZeekSoftwarePrevOffset
				run.ZeekSoftwareNewOffset = stored.ZeekSoftwareNewOffset
				run.ZeekSoftwareTruncated = stored.ZeekSoftwareTruncated
				if stored.RawRef != nil {
					run.RawRef = stored.RawRef
				}
			}
		}
		runs = append(runs, run)
	}
	return runs, rows.Err()
}

// ListSensorRuns is the local health/status path. Global history keeps its
// separate ListRuns contract, so another collector cannot refresh this sensor.
func (s *PostgresStore) ListSensorRuns(ctx context.Context, sensorID string, limit int) ([]Run, error) {
	if sensorID == "" {
		return nil, fmt.Errorf("sensor id is required")
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT run_id,sensor_id,started_at,finished_at,previous_offset,new_offset,truncated,
 normalized_read,normalized_emitted,normalized_skipped,normalized_malformed,
 evidence_count,risk_count,risk_list_count,summary
FROM collector_runs WHERE sensor_id=$1
ORDER BY started_at DESC,run_id DESC LIMIT $2`, sensorID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRunRows(rows)
}

func (s *PostgresStore) ListRunsPage(ctx context.Context, query Query) ([]Run, Page, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = 20
	}
	pattern := "%" + strings.ToLower(strings.TrimSpace(query.Q)) + "%"
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM collector_runs WHERE $1='' OR lower(run_id||' '||sensor_id||' '||COALESCE(summary::text,'')) LIKE $2`, strings.TrimSpace(query.Q), pattern).Scan(&total); err != nil {
		return nil, Page{}, err
	}
	// A global page ending at offset+limit contains no row beyond that rank
	// within its own sensor. Apply that bound using the existing sensor/time
	// index before merging; sorting the entire history can exceed the GET timeout.
	rows, err := s.db.QueryContext(ctx, `
SELECT r.run_id, r.sensor_id, r.started_at, r.finished_at, r.previous_offset, r.new_offset, r.truncated,
       r.normalized_read, r.normalized_emitted, r.normalized_skipped, r.normalized_malformed,
       r.evidence_count, r.risk_count, r.risk_list_count, r.summary
FROM sensors s CROSS JOIN LATERAL (
 SELECT c.* FROM collector_runs c WHERE c.sensor_id=s.sensor_id
 AND ($1='' OR lower(c.run_id||' '||c.sensor_id||' '||COALESCE(c.summary::text,'')) LIKE $2)
 ORDER BY c.started_at DESC,c.run_id DESC LIMIT ($3::bigint+$4::bigint)
) r
ORDER BY r.started_at DESC,r.run_id DESC LIMIT $3 OFFSET $4`, strings.TrimSpace(query.Q), pattern, limit, max(query.Cursor, 0))
	if err != nil {
		return nil, Page{}, err
	}
	defer rows.Close()
	runs, err := scanRunRows(rows)
	if err != nil {
		return nil, Page{}, err
	}
	return runs, offsetPage(limit, query.Cursor, len(runs), total), nil
}

type storedRunSummary struct {
	Normalized             NormalizedCounts `json:"normalized"`
	ZeekNormalized         NormalizedCounts `json:"zeek_normalized"`
	ZeekStatus             string           `json:"zeek_status"`
	ZeekReason             string           `json:"zeek_reason"`
	ZeekPrevOffset         int64            `json:"zeek_previous_offset"`
	ZeekNewOffset          int64            `json:"zeek_new_offset"`
	ZeekTruncated          bool             `json:"zeek_truncated"`
	ZeekSoftwarePrevOffset int64            `json:"zeek_software_previous_offset"`
	ZeekSoftwareNewOffset  int64            `json:"zeek_software_new_offset"`
	ZeekSoftwareTruncated  bool             `json:"zeek_software_truncated"`
	RawRef                 map[string]any   `json:"raw_ref"`
}

func legacyStoredRunSummary(summaryJSON []byte, stored storedRunSummary) storedRunSummary {
	var legacy struct {
		Normalized             NormalizedCounts
		ZeekNormalized         NormalizedCounts
		ZeekStatus             string
		ZeekReason             string
		ZeekPrevOffset         int64
		ZeekNewOffset          int64
		ZeekTruncated          bool
		ZeekSoftwarePrevOffset int64
		ZeekSoftwareNewOffset  int64
		ZeekSoftwareTruncated  bool
		RawRef                 map[string]any
	}
	if err := json.Unmarshal(summaryJSON, &legacy); err != nil {
		return stored
	}
	if legacy.Normalized.ByType != nil {
		stored.Normalized = legacy.Normalized
	}
	stored.ZeekNormalized = legacy.ZeekNormalized
	stored.ZeekStatus = legacy.ZeekStatus
	stored.ZeekReason = legacy.ZeekReason
	stored.ZeekPrevOffset = legacy.ZeekPrevOffset
	stored.ZeekNewOffset = legacy.ZeekNewOffset
	stored.ZeekTruncated = legacy.ZeekTruncated
	stored.ZeekSoftwarePrevOffset = legacy.ZeekSoftwarePrevOffset
	stored.ZeekSoftwareNewOffset = legacy.ZeekSoftwareNewOffset
	stored.ZeekSoftwareTruncated = legacy.ZeekSoftwareTruncated
	// The legacy struct is untagged, so it never matches the raw_ref key and
	// would erase a reference the modern summary already carried.
	if legacy.RawRef != nil {
		stored.RawRef = legacy.RawRef
	}
	return stored
}

func (s *PostgresStore) ListAuditLogs(ctx context.Context, limit int) ([]AuditLog, error) {
	if limit == 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT audit_id, actor, action, target, outcome, created_at
FROM audit_logs
WHERE action NOT IN ('collector.run', 'identity.snapshot.commit', 'integration.identity.groups', 'integration.identity_bridge.catalog')
ORDER BY created_at DESC, audit_id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := []AuditLog{}
	for rows.Next() {
		var log AuditLog
		var created time.Time
		if err := rows.Scan(&log.AuditID, &log.Actor, &log.Action, &log.Target, &log.Outcome, &created); err != nil {
			return nil, err
		}
		log.CreatedAt = created.Format(time.RFC3339Nano)
		logs = append(logs, log)
	}
	return logs, rows.Err()
}

func (s *PostgresStore) ListAuditLogsPage(ctx context.Context, query Query) ([]AuditLog, Page, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = 20
	}
	pattern := "%" + strings.ToLower(strings.TrimSpace(query.Q)) + "%"
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs WHERE action NOT IN ('collector.run', 'identity.snapshot.commit', 'integration.identity.groups', 'integration.identity_bridge.catalog') AND ($1='' OR lower(actor||' '||action||' '||target||' '||outcome) LIKE $2)`, strings.TrimSpace(query.Q), pattern).Scan(&total); err != nil {
		return nil, Page{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT audit_id,actor,action,target,outcome,created_at FROM audit_logs WHERE action NOT IN ('collector.run', 'identity.snapshot.commit', 'integration.identity.groups', 'integration.identity_bridge.catalog') AND ($1='' OR lower(actor||' '||action||' '||target||' '||outcome) LIKE $2) ORDER BY created_at DESC,audit_id DESC LIMIT $3 OFFSET $4`, strings.TrimSpace(query.Q), pattern, limit, max(query.Cursor, 0))
	if err != nil {
		return nil, Page{}, err
	}
	defer rows.Close()
	items := []AuditLog{}
	for rows.Next() {
		var item AuditLog
		var created time.Time
		if err := rows.Scan(&item.AuditID, &item.Actor, &item.Action, &item.Target, &item.Outcome, &created); err != nil {
			return nil, Page{}, err
		}
		item.CreatedAt = created.Format(time.RFC3339Nano)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, Page{}, err
	}
	return items, offsetPage(limit, query.Cursor, len(items), total), nil
}

func scanRunRows(rows *sql.Rows) ([]Run, error) {
	runs := []Run{}
	for rows.Next() {
		var run Run
		var started, finished time.Time
		var summaryJSON []byte
		if err := rows.Scan(&run.RunID, &run.SensorID, &started, &finished, &run.PreviousOffset, &run.NewOffset, &run.Truncated, &run.Normalized.Read, &run.Normalized.Emitted, &run.Normalized.Skipped, &run.Normalized.Malformed, &run.EvidenceCount, &run.RiskCount, &run.RiskListCount, &summaryJSON); err != nil {
			return nil, err
		}
		run.StartedAt = started.Format(time.RFC3339Nano)
		run.FinishedAt = finished.Format(time.RFC3339Nano)
		run.Normalized.ByType = map[string]int{}
		if len(summaryJSON) > 0 {
			var stored storedRunSummary
			if json.Unmarshal(summaryJSON, &stored) == nil {
				if stored.ZeekStatus == "" && stored.ZeekNormalized.Emitted == 0 {
					stored = legacyStoredRunSummary(summaryJSON, stored)
				}
				if stored.Normalized.ByType != nil {
					run.Normalized.ByType = stored.Normalized.ByType
				}
				run.ZeekNormalized, run.ZeekStatus, run.ZeekReason = stored.ZeekNormalized, stored.ZeekStatus, stored.ZeekReason
				run.ZeekPrevOffset, run.ZeekNewOffset, run.ZeekTruncated = stored.ZeekPrevOffset, stored.ZeekNewOffset, stored.ZeekTruncated
				run.ZeekSoftwarePrevOffset, run.ZeekSoftwareNewOffset, run.ZeekSoftwareTruncated = stored.ZeekSoftwarePrevOffset, stored.ZeekSoftwareNewOffset, stored.ZeekSoftwareTruncated
				if stored.RawRef != nil {
					run.RawRef = stored.RawRef
				}
			}
		}
		runs = append(runs, run)
	}
	return runs, rows.Err()
}

func offsetPage(limit, cursor, returned, total int) Page {
	if cursor < 0 {
		cursor = 0
	}
	var next *string
	if cursor+returned < total {
		value := fmt.Sprintf("%d", cursor+returned)
		next = &value
	}
	return Page{Limit: limit, NextCursor: next, Total: total}
}

func (s *PostgresStore) AppendAuditLog(ctx context.Context, item AuditLog) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO audit_logs(audit_id, actor, action, target, outcome, created_at)
VALUES($1,$2,$3,$4,$5,$6)
ON CONFLICT(audit_id) DO UPDATE SET outcome=EXCLUDED.outcome`,
		item.AuditID, item.Actor, item.Action, item.Target, item.Outcome, item.CreatedAt)
	return err
}

func (s *PostgresStore) CreateLabel(ctx context.Context, label Label) (Label, error) {
	if label.CreatedAt == "" {
		label.CreatedAt = NowRFC3339()
	}
	if label.CreatedBy == "" {
		label.CreatedBy = "shadow-operator"
	}
	if label.LabelID == "" {
		label.LabelID = "label-" + shortHash(label.TargetType+"|"+label.TargetID+"|"+label.Label+"|"+label.CreatedAt)
	}
	evidenceIDs, _ := json.Marshal(label.EvidenceIDs)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Label{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO labels(label_id, target_type, target_id, label, reason, evidence_ids, created_by, created_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT(label_id) DO UPDATE SET label = EXCLUDED.label, reason = EXCLUDED.reason, evidence_ids = EXCLUDED.evidence_ids`,
		label.LabelID, label.TargetType, label.TargetID, label.Label, label.Reason, evidenceIDs, label.CreatedBy, label.CreatedAt); err != nil {
		return Label{}, err
	}
	auditID := "audit-" + label.LabelID
	if _, err := tx.ExecContext(ctx, `
INSERT INTO audit_logs(audit_id, actor, action, target, outcome, created_at)
VALUES($1, $2, 'labels.create', $3, $4, $5)
ON CONFLICT(audit_id) DO UPDATE SET outcome = EXCLUDED.outcome`,
		auditID, label.CreatedBy, label.TargetType+":"+label.TargetID, label.Label, label.CreatedAt); err != nil {
		return Label{}, err
	}
	if err := tx.Commit(); err != nil {
		return Label{}, err
	}
	return label, nil
}

func (s *PostgresStore) ListLabels(ctx context.Context, limit int) ([]Label, error) {
	query := `
SELECT label_id, target_type, target_id, label, reason, evidence_ids, created_by, created_at
FROM labels
ORDER BY created_at DESC, label_id DESC`
	args := []any{}
	if limit > 0 {
		query += " LIMIT $1"
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := []Label{}
	for rows.Next() {
		var label Label
		var evidenceIDs []byte
		var created time.Time
		if err := rows.Scan(&label.LabelID, &label.TargetType, &label.TargetID, &label.Label, &label.Reason, &evidenceIDs, &label.CreatedBy, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(evidenceIDs, &label.EvidenceIDs)
		label.CreatedAt = created.Format(time.RFC3339Nano)
		labels = append(labels, label)
	}
	return labels, rows.Err()
}

func (s *PostgresStore) latestLabelsForIPs(ctx context.Context, ips []string) (map[string]Label, error) {
	cleaned := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		trimmed := strings.TrimSpace(ip)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		cleaned = append(cleaned, trimmed)
	}
	if len(cleaned) == 0 {
		return map[string]Label{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT DISTINCT ON (trim(target_id))
       label_id, target_type, target_id, label, reason, evidence_ids, created_by, created_at
FROM labels
WHERE lower(trim(target_type)) = 'ip' AND trim(target_id) = ANY($1::text[])
ORDER BY trim(target_id), created_at DESC, label_id DESC`, cleaned)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]Label, len(cleaned))
	for rows.Next() {
		var label Label
		var evidenceIDs []byte
		var created time.Time
		if err := rows.Scan(&label.LabelID, &label.TargetType, &label.TargetID, &label.Label, &label.Reason, &evidenceIDs, &label.CreatedBy, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(evidenceIDs, &label.EvidenceIDs)
		label.CreatedAt = created.Format(time.RFC3339Nano)
		if key := reviewLabelKey(label.TargetType, label.TargetID); key != "" {
			result[key] = label
		}
	}
	return result, rows.Err()
}

func (s *PostgresStore) UpdateEndpointRegistration(ctx context.Context, update EndpointRegistrationUpdate) (EndpointEntity, error) {
	if update.RegistrationUpdatedAt == "" {
		update.RegistrationUpdatedAt = NowRFC3339()
	}
	if update.RegistrationUpdatedBy == "" {
		update.RegistrationUpdatedBy = "shadow-operator"
	}
	if update.RegistrationStatus == "" {
		update.RegistrationStatus = "unregistered"
	}
	if update.MergeStatus == "" {
		update.MergeStatus = "active"
	}
	if update.OwnershipClass == "" {
		update.OwnershipClass = "unknown"
	}
	updatedAt := nullableTime(update.RegistrationUpdatedAt)
	var detailsJSON any
	if raw := registrationDetailsDocument(update); raw != nil {
		detailsJSON = string(raw)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EndpointEntity{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO endpoint_entities(
  endpoint_id, primary_mac, entity_role, identity_confidence, attributes,
  registration_status, owner_account, owner_name, owner_department, asset_tag, ownership_class,
  registered_by, registered_at, registration_note, merge_status,
  merged_into_endpoint_id, split_from_endpoint_id, registration_updated_by, registration_updated_at, updated_at
)
VALUES($1, NULLIF($16,''), 'endpoint', 0, CASE WHEN $17::jsonb IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('manual_registration',$17::jsonb) END, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, now())
ON CONFLICT(endpoint_id) DO UPDATE SET
  primary_mac = COALESCE(endpoint_entities.primary_mac, EXCLUDED.primary_mac),
  attributes = CASE WHEN $17::jsonb IS NULL THEN endpoint_entities.attributes ELSE jsonb_set(endpoint_entities.attributes,'{manual_registration}',$17::jsonb,true) END,
  registration_status = EXCLUDED.registration_status,
  owner_account = EXCLUDED.owner_account,
  owner_name = EXCLUDED.owner_name,
  owner_department = EXCLUDED.owner_department,
  asset_tag = EXCLUDED.asset_tag,
  ownership_class = EXCLUDED.ownership_class,
  registered_by = COALESCE(endpoint_entities.registered_by, EXCLUDED.registered_by),
  registered_at = COALESCE(endpoint_entities.registered_at, EXCLUDED.registered_at),
  registration_note = EXCLUDED.registration_note,
  merge_status = EXCLUDED.merge_status,
  merged_into_endpoint_id = EXCLUDED.merged_into_endpoint_id,
  split_from_endpoint_id = EXCLUDED.split_from_endpoint_id,
  registration_updated_by = EXCLUDED.registration_updated_by,
  registration_updated_at = EXCLUDED.registration_updated_at,
  updated_at = now()`,
		update.EndpointID,
		update.RegistrationStatus,
		nullEmptyString(update.OwnerAccount),
		nullEmptyString(update.OwnerName),
		nullEmptyString(update.OwnerDepartment),
		nullEmptyString(update.AssetTag),
		update.OwnershipClass,
		nullEmptyString(update.RegistrationUpdatedBy),
		nullTimeValue(updatedAt),
		nullEmptyString(update.RegistrationNote),
		update.MergeStatus,
		nullEmptyString(update.MergedIntoEndpointID),
		nullEmptyString(update.SplitFromEndpointID),
		update.RegistrationUpdatedBy,
		nullTimeValue(updatedAt),
		registrationMAC(update.EndpointID),
		detailsJSON,
	); err != nil {
		return EndpointEntity{}, err
	}
	auditID := "audit-endpoint-registration-" + shortHash(update.EndpointID+"|"+update.RegistrationUpdatedAt)
	if _, err := tx.ExecContext(ctx, `
INSERT INTO audit_logs(audit_id, actor, action, target, outcome, created_at)
VALUES($1, $2, 'endpoints.registration.update', $3, $4, $5)
ON CONFLICT(audit_id) DO UPDATE SET outcome = EXCLUDED.outcome`,
		auditID, update.RegistrationUpdatedBy, "endpoint:"+update.EndpointID, update.RegistrationStatus, nullTimeValue(updatedAt)); err != nil {
		return EndpointEntity{}, err
	}
	if err := tx.Commit(); err != nil {
		return EndpointEntity{}, err
	}
	endpoint, ok, err := s.getEndpointEntity(ctx, update.EndpointID)
	if err != nil {
		return EndpointEntity{}, err
	}
	if !ok {
		return EndpointEntity{}, fmt.Errorf("endpoint registration was written but endpoint was not found: %s", update.EndpointID)
	}
	return endpoint, nil
}

func (s *PostgresStore) WriteCollectorRun(ctx context.Context, run Run) error {
	if run.SensorID == "" {
		run.SensorID = s.sensorID
	}
	summary, _ := json.Marshal(run)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO sensors(sensor_id, display_name, collector_kind, collector_version, interface_name)
VALUES($1, $1, $2, $3, $4)
ON CONFLICT(sensor_id) DO UPDATE SET
  collector_kind = COALESCE(NULLIF(EXCLUDED.collector_kind, ''), sensors.collector_kind),
  collector_version = COALESCE(NULLIF(EXCLUDED.collector_version, ''), sensors.collector_version),
  interface_name = COALESCE(NULLIF(EXCLUDED.interface_name, ''), sensors.interface_name),
  updated_at = now()`,
		run.SensorID, s.collectorKind, s.collectorVer, s.interfaceName); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO collector_runs(run_id, sensor_id, started_at, finished_at, previous_offset, new_offset, truncated, normalized_read, normalized_emitted, normalized_skipped, normalized_malformed, evidence_count, risk_count, risk_list_count, summary)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
ON CONFLICT(run_id) DO UPDATE SET
  finished_at = EXCLUDED.finished_at,
  new_offset = EXCLUDED.new_offset,
  truncated = EXCLUDED.truncated,
  normalized_read = EXCLUDED.normalized_read,
  normalized_emitted = EXCLUDED.normalized_emitted,
  normalized_skipped = EXCLUDED.normalized_skipped,
  normalized_malformed = EXCLUDED.normalized_malformed,
  evidence_count = EXCLUDED.evidence_count,
  risk_count = EXCLUDED.risk_count,
  risk_list_count = EXCLUDED.risk_list_count,
  summary = EXCLUDED.summary`,
		run.RunID, run.SensorID, run.StartedAt, run.FinishedAt, run.PreviousOffset, run.NewOffset, run.Truncated, run.Normalized.Read, run.Normalized.Emitted, run.Normalized.Skipped, run.Normalized.Malformed, run.EvidenceCount, run.RiskCount, run.RiskListCount, summary); err != nil {
		return err
	}
	// 采集批次运行记录已持久化至 collector_runs 表，不再高频写入 audit_logs 污染人工操作审计日志。
	return tx.Commit()
}

func (s *PostgresStore) WriteEvidence(ctx context.Context, items []evidence.Evidence) error {
	if len(items) == 0 {
		return nil
	}
	runs, err := partitionEvidence(items)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, run := range runs {
		if err := writeEvidenceSets(ctx, tx, run); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpdatedAt is the latest supporting event time, not the write time. Late
// replay remains in history but cannot replace a newer current observation.
// Equal event times still allow a rule correction to update the interpretation.
func (s *PostgresStore) WriteRiskSnapshots(ctx context.Context, snapshots []risk.Snapshot) error {
	if len(snapshots) == 0 {
		return nil
	}
	runs, err := partitionRiskSnapshots(snapshots)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, run := range runs {
		if err := writeRiskSnapshotSets(ctx, tx, run); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ExpireRiskSnapshots removes only current materialized views that have fallen
// outside the rolling window. Immutable history remains available for replay.
func (s *PostgresStore) ExpireRiskSnapshots(ctx context.Context, before time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM risk_snapshots WHERE updated_at < $1`, before); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM subject_risk_snapshots WHERE updated_at < $1`, before); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) WriteDeviceState(ctx context.Context, run Run, events []normalized.Event, snapshots []risk.Snapshot) error {
	if run.SensorID == "" {
		run.SensorID = s.sensorID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO sensors(sensor_id, display_name, collector_kind, collector_version, interface_name)
VALUES($1, $1, $2, $3, $4)
ON CONFLICT(sensor_id) DO UPDATE SET
  collector_kind = COALESCE(NULLIF(EXCLUDED.collector_kind, ''), sensors.collector_kind),
  collector_version = COALESCE(NULLIF(EXCLUDED.collector_version, ''), sensors.collector_version),
  interface_name = COALESCE(NULLIF(EXCLUDED.interface_name, ''), sensors.interface_name),
  updated_at = now()`,
		run.SensorID, s.collectorKind, s.collectorVer, s.interfaceName); err != nil {
		return err
	}
	if err := writeDeviceLeases(ctx, tx, events); err != nil {
		return err
	}
	identityState := BuildIdentityState(events)
	if err := writePolicyIdentityEvents(ctx, tx, events); err != nil {
		return err
	}
	if _, err := writeIdentityState(ctx, tx, identityState); err != nil {
		return err
	}
	if err := writeEndpointDeviceProfiles(ctx, tx, identityState); err != nil {
		return err
	}
	riskMap := riskSnapshotMap(snapshots)
	runSignals := make([]DeviceSignal, 0, len(events))
	for _, inventory := range BuildDeviceInventories("latest-run", events, riskMap) {
		runSignals = append(runSignals, inventory.Signals...)
	}
	if err := upsertDeviceSignalFactsBatch(ctx, tx, run.SensorID, runSignals); err != nil {
		return err
	}
	for _, window := range []string{"10m", "1h", "24h"} {
		inventories, err := s.buildDeviceInventoriesFromFacts(ctx, tx, run.SensorID, run.FinishedAt, window, riskMap)
		if err != nil {
			return err
		}
		for _, inventory := range inventories {
			if err := upsertCurrentDeviceInventory(ctx, tx, run, window, inventory); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// WriteIdentityEvents materializes endpoint candidates and identity history from
// already-normalized events. It is intentionally idempotent so deployments can
// backfill a retained ClickHouse window after identity schema migrations.
func (s *PostgresStore) WriteIdentityEvents(ctx context.Context, events []normalized.Event) error {
	// Endpoint and profile rows commit in their own short transaction. Holding
	// their row locks across the IP/MAC, access and session statements blocked
	// the device lane's endpoint upserts (the same shape the authentication
	// lane already uses).
	endpointTx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err = writeIdentityEndpointsTx(ctx, endpointTx, events); err != nil {
		endpointTx.Rollback()
		return err
	}
	if err = endpointTx.Commit(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Endpoint rows are already durable; this transaction owns history and the
	// serialised authority/session writes.
	if _, err = writeIdentityEventsShapedTx(ctx, tx, events, true, false); err != nil {
		return err
	}
	return tx.Commit()
}

func writeIdentityEventsTx(ctx context.Context, tx *sql.Tx, events []normalized.Event) (identityHistoryStats, error) {
	return writeIdentityEventsWithHistoryTx(ctx, tx, events, true)
}

// writeIdentityEventsWithHistoryTx optionally skips IP/MAC and access history. The terminal
// list now derives current associations from account sessions and DHCP leases, and the
// history inserts were the slowest statements of an identity batch on 184 (13–20 s on cold
// pages) while the batch held endpoint row locks that blocked the device lane.
func writeIdentityEventsWithHistoryTx(ctx context.Context, tx *sql.Tx, events []normalized.Event, history bool) (identityHistoryStats, error) {
	return writeIdentityEventsShapedTx(ctx, tx, events, history, true)
}

// writeIdentityEndpointsTx writes only the endpoint-shared rows of an identity batch:
// endpoint and infrastructure entities and device profiles, in endpoint order. The
// authentication lane commits these in their own short transaction, before its slow
// session write: holding endpoint row locks across a 25–30 s account_sessions insert on
// 184 blocked the device lane's endpoint upserts and froze both cursors.
func writeIdentityEndpointsTx(ctx context.Context, tx *sql.Tx, events []normalized.Event) error {
	if err := boundIdentityStatements(ctx, tx); err != nil {
		return err
	}
	state := BuildIdentityState(events)
	if err := upsertEndpointEntitiesBatch(ctx, tx, state.Endpoints); err != nil {
		return err
	}
	if err := upsertInfrastructureEntitiesBatch(ctx, tx, state.Infrastructure); err != nil {
		return err
	}
	return writeEndpointDeviceProfiles(ctx, tx, state)
}

func identityBatchLockScope(events []normalized.Event) string {
	scope := ""
	for _, ev := range events {
		candidate := ""
		if ev.Observer != nil {
			if raw, ok := ev.Observer["sensor_id"].(string); ok {
				candidate = strings.TrimSpace(raw)
			}
		}
		if candidate == "" {
			candidate = strings.TrimSpace(ev.Source)
		}
		if candidate == "" {
			return ""
		}
		if scope == "" {
			scope = candidate
		} else if scope != candidate {
			// Mixed-scope batches fall back to the shared global identity lock.
			return ""
		}
	}
	return scope
}

func writeIdentityEventsShapedTx(ctx context.Context, tx *sql.Tx, events []normalized.Event, history, endpoints bool) (identityHistoryStats, error) {
	// Identity writes come from four places on the field (two identity materializers, the
	// domain reconcile worker and the ingest path) and all of them touch the same endpoint
	// and history rows. Without serialising them the field measured writers blocked on each
	// other's row locks for 30-50 seconds inside two-minute transactions, so every batch
	// expired. By default a global advisory lock is used; when PROXY_SENTINEL_IDENTITY_SCOPED_WRITE_LOCK=true
	// is set, homogeneous single-scope batches acquire a per-scope advisory lock instead.
	lockScope := ""
	if LoadRuntimeFlags().IdentityScopedLock {
		lockScope = identityBatchLockScope(events)
	}
	if err := lockIdentityWriteScoped(ctx, tx, lockScope); err != nil {
		return identityHistoryStats{}, err
	}
	authorityEvents, err := legacyAuthorityEvents(ctx, tx, events)
	if err != nil {
		return identityHistoryStats{}, err
	}
	if err := writePolicyIdentityEvents(ctx, tx, authorityEvents); err != nil {
		return identityHistoryStats{}, err
	}
	if err := writeDeviceLeases(ctx, tx, events); err != nil {
		return identityHistoryStats{}, err
	}
	state := BuildIdentityState(events)
	// account_sessions remains a derived compatibility view for device/detail
	// pages. Durable authority and counters live in identity_current_*; only the
	// inbox worker writes their policy facts. This path never updates those rows.
	if !history {
		state.IPMACHistory, state.AccessHistory = nil, nil
	}
	if !endpoints {
		// Endpoint rows were committed separately by writeIdentityEndpointsTx.
		state.Endpoints, state.Infrastructure = nil, nil
	}
	stats, err := writeIdentityState(ctx, tx, state)
	if err != nil || !endpoints {
		return stats, err
	}
	return stats, writeEndpointDeviceProfiles(ctx, tx, state)
}

// writeDeviceEventsTx is the device-only identity write: DHCP leases, endpoint and
// infrastructure entities, and device profiles. It skips account sessions, policy facts and
// IP/MAC/access history, and runs without the global identity write lock; every batch
// statement writes rows in endpoint order, so concurrent writers cannot deadlock.
func writeDeviceEventsTx(ctx context.Context, tx *sql.Tx, events []normalized.Event) error {
	if err := boundIdentityStatements(ctx, tx); err != nil {
		return err
	}
	devices := make([]normalized.Event, 0, len(events))
	for _, event := range events {
		if event.Type == "device" {
			devices = append(devices, event)
		}
	}
	if err := writeDeviceLeases(ctx, tx, devices); err != nil {
		return err
	}
	state := BuildIdentityState(devices)
	if err := upsertEndpointEntitiesBatch(ctx, tx, state.Endpoints); err != nil {
		return err
	}
	if err := upsertInfrastructureEntitiesBatch(ctx, tx, state.Infrastructure); err != nil {
		return err
	}
	return writeEndpointDeviceProfiles(ctx, tx, state)
}

func writeEndpointDeviceProfiles(ctx context.Context, tx *sql.Tx, state IdentityState) error {
	if err := attachEndpointAttributes(ctx, tx, state.Endpoints); err != nil {
		return err
	}
	return upsertEndpointDeviceProfilesBatch(ctx, tx, BuildEndpointDeviceInventories(state, Query{}))
}

// attachEndpointAttributes loads the stored attributes for the whole batch in one query and
// merges them onto the incoming entities. The previous per-endpoint SELECT also turned a
// missing endpoint row into a hard batch failure; a batch that carries a new endpoint now
// simply keeps the attributes it computed.
func attachEndpointAttributes(ctx context.Context, tx *sql.Tx, entities []EndpointEntity) error {
	ids := make([]string, 0, len(entities))
	for _, entity := range entities {
		if entity.EndpointID != "" {
			ids = append(ids, entity.EndpointID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT endpoint_id, attributes FROM endpoint_entities WHERE endpoint_id = ANY($1::text[])`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	stored := map[string]map[string]any{}
	for rows.Next() {
		var endpointID string
		var raw []byte
		if err = rows.Scan(&endpointID, &raw); err != nil {
			return err
		}
		attributes := map[string]any{}
		if err = json.Unmarshal(raw, &attributes); err != nil {
			return err
		}
		stored[endpointID] = attributes
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for index := range entities {
		if attributes, ok := stored[entities[index].EndpointID]; ok {
			entities[index].Attributes = attributes
		}
	}
	return nil
}

func upsertEndpointDeviceProfile(ctx context.Context, tx *sql.Tx, item EndpointDeviceInventory) error {
	evidence, _ := json.Marshal(map[string]any{
		"summary":        item.Summary,
		"source":         item.RecognitionSource,
		"randomized_mac": item.RandomizedMAC,
	})
	_, err := tx.ExecContext(ctx, `
INSERT INTO endpoint_device_profiles(endpoint_id, vendor, brand, model, device_type, os_family, recognition_confidence, vendor_confidence, brand_confidence, model_confidence, device_type_confidence, os_family_confidence, recognition_source, fingerprint_version, randomized_mac, recognition_conflict, evidence_summary)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
ON CONFLICT(endpoint_id) DO UPDATE SET
  vendor = EXCLUDED.vendor,
  brand = EXCLUDED.brand,
  model = EXCLUDED.model,
  device_type = EXCLUDED.device_type,
  os_family = EXCLUDED.os_family,
  recognition_confidence = EXCLUDED.recognition_confidence,
  vendor_confidence = EXCLUDED.vendor_confidence,
  brand_confidence = EXCLUDED.brand_confidence,
  model_confidence = EXCLUDED.model_confidence,
  device_type_confidence = EXCLUDED.device_type_confidence,
  os_family_confidence = EXCLUDED.os_family_confidence,
  recognition_source = EXCLUDED.recognition_source,
  fingerprint_version = EXCLUDED.fingerprint_version,
  randomized_mac = EXCLUDED.randomized_mac,
  recognition_conflict = EXCLUDED.recognition_conflict,
  evidence_summary = EXCLUDED.evidence_summary,
  updated_at = now()`,
		item.EndpointID, item.Vendor, item.Brand, item.Model, item.DeviceType, item.OSFamily,
		item.RecognitionConfidence, item.VendorConfidence, item.BrandConfidence, item.ModelConfidence, item.DeviceTypeConfidence, item.OSFamilyConfidence,
		item.RecognitionSource, item.FingerprintVersion, item.RandomizedMAC, item.RecognitionConflict, evidence)
	return err
}

func (s *PostgresStore) RebuildDeviceProfiles(ctx context.Context, batchSize int) (int, error) {
	if batchSize <= 0 {
		batchSize = 500
	}
	processed := 0
	for cursor := 0; ; cursor += batchSize {
		page, err := s.ListEndpointDevices(ctx, Query{Limit: batchSize, Cursor: cursor})
		if err != nil {
			return processed, err
		}
		if len(page.Items) == 0 {
			return processed, nil
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return processed, err
		}
		for _, item := range page.Items {
			if err := upsertEndpointDeviceProfile(ctx, tx, item); err != nil {
				tx.Rollback()
				return processed, err
			}
			processed++
		}
		if err := tx.Commit(); err != nil {
			return processed, err
		}
		if page.Page.NextCursor == nil {
			return processed, nil
		}
	}
}

func (s *PostgresStore) RebuildDeviceProfilesVersion(ctx context.Context, version string, batchSize int, progress func(DeviceProfileBackfillProgress)) (result DeviceProfileBackfillProgress, resultErr error) {
	version = strings.TrimSpace(version)
	if version == "" {
		return result, fmt.Errorf("device fingerprint version is required")
	}
	if batchSize <= 0 || batchSize > 500 {
		batchSize = 500
	}
	result = DeviceProfileBackfillProgress{Version: version, Status: "pending"}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	lockName := "proxy-sentinel-device-profile-backfill:" + version
	var locked bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtext($1))`, lockName).Scan(&locked); err != nil {
		return result, err
	}
	if !locked {
		var lastError sql.NullString
		if err := s.db.QueryRowContext(ctx, `SELECT status,processed,last_error FROM device_profile_backfill_jobs WHERE version=$1`, version).Scan(&result.Status, &result.Processed, &lastError); err != nil && err != sql.ErrNoRows {
			return result, err
		}
		if result.Status == "pending" {
			result.Status = "running"
		}
		if lastError.Valid {
			result.LastError = lastError.String
		}
		return result, nil
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtext($1))`, lockName)
	if _, err := s.db.ExecContext(ctx, `
INSERT INTO device_profile_backfill_jobs(version,status,processed,started_at,updated_at)
VALUES($1,'pending',0,now(),now()) ON CONFLICT(version) DO NOTHING`, version); err != nil {
		return result, err
	}
	var lastError sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT status,processed,last_error FROM device_profile_backfill_jobs WHERE version=$1`, version).Scan(&result.Status, &result.Processed, &lastError); err != nil {
		return result, err
	}
	if lastError.Valid {
		result.LastError = lastError.String
	}
	if result.Status == "completed" {
		if progress != nil {
			progress(result)
		}
		return result, nil
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE device_profile_backfill_jobs SET status='running',last_error=NULL,started_at=COALESCE(started_at,now()),finished_at=NULL,updated_at=now() WHERE version=$1`, version); err != nil {
		return result, err
	}
	result.Status, result.LastError = "running", ""
	if progress != nil {
		progress(result)
	}
	defer func() {
		if resultErr == nil {
			return
		}
		result.Status, result.LastError = "failed", resultErr.Error()
		_, _ = s.db.ExecContext(context.Background(), `UPDATE device_profile_backfill_jobs SET status='failed',last_error=$2,updated_at=now() WHERE version=$1`, version, result.LastError)
		if progress != nil {
			progress(result)
		}
	}()
	for {
		page, err := s.ListEndpointDevices(ctx, Query{Limit: batchSize, Cursor: result.Processed})
		if err != nil {
			return result, err
		}
		if len(page.Items) == 0 {
			break
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return result, err
		}
		for _, item := range page.Items {
			if err := upsertEndpointDeviceProfile(ctx, tx, item); err != nil {
				_ = tx.Rollback()
				return result, err
			}
		}
		nextProcessed := result.Processed + len(page.Items)
		if _, err := tx.ExecContext(ctx, `UPDATE device_profile_backfill_jobs SET processed=$2,status='running',updated_at=now() WHERE version=$1`, version, nextProcessed); err != nil {
			_ = tx.Rollback()
			return result, err
		}
		if err := tx.Commit(); err != nil {
			return result, err
		}
		result.Processed = nextProcessed
		if progress != nil {
			progress(result)
		}
		if page.Page.NextCursor == nil {
			break
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE device_profile_backfill_jobs SET status='completed',last_error=NULL,finished_at=now(),updated_at=now() WHERE version=$1`, version); err != nil {
		return result, err
	}
	result.Status = "completed"
	if progress != nil {
		progress(result)
	}
	return result, nil
}

// writeIdentityState materializes one identity batch. Every table is written with a single
// batched statement (see identity_batch_write.go): the field measured the per-item shape
// spending several statements per event and failing to keep up at ~1% of the arrival rate.
func writeIdentityState(ctx context.Context, tx *sql.Tx, state IdentityState) (identityHistoryStats, error) {
	stats := identityHistoryStats{}
	if err := upsertEndpointEntitiesBatch(ctx, tx, state.Endpoints); err != nil {
		return stats, err
	}
	if err := upsertInfrastructureEntitiesBatch(ctx, tx, state.Infrastructure); err != nil {
		return stats, err
	}
	if err := upsertAccountSessionsBatch(ctx, tx, state.Sessions); err != nil {
		return stats, err
	}
	if err := enqueueSharedDeviceProfileJobs(ctx, tx, state.Sessions, time.Now()); err != nil {
		return stats, err
	}
	history, err := writeIdentityIPMACHistory(ctx, tx, state.IPMACHistory)
	if err != nil {
		return stats, err
	}
	access, err := writeIdentityAccessHistory(ctx, tx, state.AccessHistory)
	if err != nil {
		return stats, err
	}
	stats.HistoryRows = history.HistoryRows + access.HistoryRows
	stats.WindowInserts = history.WindowInserts + access.WindowInserts
	stats.WindowExtends = history.WindowExtends + access.WindowExtends
	stats.WindowUnchanged = history.WindowUnchanged + access.WindowUnchanged
	return stats, nil
}

func identitySQLTime(raw string) time.Time {
	if parsed, ok := parseTime(raw); ok {
		return parsed
	}
	return time.Now()
}

func signalEventIDs(signal DeviceSignal) []string {
	ids := signal.EventIDsSample
	if len(ids) == 0 {
		ids = signal.EventIDs
	}
	if len(ids) == 0 {
		return []string{}
	}
	seen := map[string]struct{}{}
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result
}

func (s *PostgresStore) buildDeviceInventoriesFromFacts(ctx context.Context, tx *sql.Tx, sensorID, finishedAt, window string, risks map[string]risk.Snapshot) ([]IPDeviceInventory, error) {
	_, duration, err := NormalizeActivityWindow(window)
	if err != nil {
		return nil, err
	}
	end := time.Now()
	if parsed, ok := parseTime(finishedAt); ok {
		end = parsed
	}
	cutoff := end.Add(-duration)
	rows, err := tx.QueryContext(ctx, `
SELECT signal_id, host(ip), source, kind, value, normalized_value, strength, confidence, weight, first_seen, last_seen, seen_count, event_ids_sample
FROM device_signal_facts
WHERE sensor_id = $1 AND last_seen >= $2 AND last_seen <= $3
ORDER BY ip ASC, last_seen DESC, signal_id ASC`, sensorID, cutoff, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byIP := map[string][]DeviceSignal{}
	for rows.Next() {
		signal, err := scanDeviceSignal(rows)
		if err != nil {
			return nil, err
		}
		byIP[signal.IP] = append(byIP[signal.IP], signal)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	items := make([]IPDeviceInventory, 0, len(ips))
	for _, ip := range ips {
		items = append(items, BuildDeviceInventoryFromSignals(ip, window, byIP[ip], risks[ip]))
	}
	sortDeviceInventories(items)
	return items, nil
}

func upsertCurrentDeviceInventory(ctx context.Context, tx *sql.Tx, run Run, window string, inventory IPDeviceInventory) error {
	payload, _ := json.Marshal(compactCurrentInventory(inventory))
	firstSeen := nullableTime(inventory.FirstSeen)
	lastSeen := nullableTime(inventory.LastSeen)
	strong, medium, weak := inventorySignalCounts(inventory)
	_, err := tx.ExecContext(ctx, `
INSERT INTO device_inventory_current(run_id, sensor_id, "window", ip, suspected_device_count, confidence, status, summary, strong_signal_count, medium_signal_count, weak_signal_count, conflict_count, first_seen, last_seen, inventory)
VALUES($1,$2,$3,$4::inet,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
ON CONFLICT(sensor_id, "window", ip) DO UPDATE SET
  run_id = EXCLUDED.run_id,
  suspected_device_count = EXCLUDED.suspected_device_count,
  confidence = EXCLUDED.confidence,
  status = EXCLUDED.status,
  summary = EXCLUDED.summary,
  strong_signal_count = EXCLUDED.strong_signal_count,
  medium_signal_count = EXCLUDED.medium_signal_count,
  weak_signal_count = EXCLUDED.weak_signal_count,
  conflict_count = EXCLUDED.conflict_count,
  first_seen = EXCLUDED.first_seen,
  last_seen = EXCLUDED.last_seen,
  inventory = EXCLUDED.inventory,
  created_at = now()
WHERE device_inventory_current.inventory IS DISTINCT FROM EXCLUDED.inventory`,
		run.RunID, run.SensorID, window, inventory.IP, inventory.SuspectedDeviceCount, inventory.Confidence, inventory.Status, inventory.Summary, strong, medium, weak, len(inventory.Conflicts), nullTimeValue(firstSeen), nullTimeValue(lastSeen), payload)
	return err
}

func inventorySignalCounts(inventory IPDeviceInventory) (int, int, int) {
	strong, medium, weak := 0, 0, 0
	for _, signal := range inventory.Signals {
		switch signal.Strength {
		case "strong":
			strong++
		case "medium":
			medium++
		default:
			weak++
		}
	}
	return strong, medium, weak
}

func nullableTime(raw string) sql.NullTime {
	if parsed, ok := parseTime(raw); ok {
		return sql.NullTime{Time: parsed, Valid: true}
	}
	return sql.NullTime{}
}

func nullTimeValue(value sql.NullTime) any {
	if !value.Valid {
		return nil
	}
	return value.Time
}

func (s *PostgresStore) ListDeviceInventories(ctx context.Context, query Query) (DevicePage, error) {
	limit := query.Limit
	if limit == 0 {
		limit = 50
	}
	window := query.Window
	if window == "" {
		window = "1h"
	}
	sensorID := query.SensorID
	if sensorID == "" {
		sensorID = s.sensorID
	}
	where := []string{`sensor_id = $1`, `"window" = $2`}
	args := []any{sensorID, window}
	if query.SrcIP != "" {
		args = append(args, query.SrcIP)
		where = append(where, "ip = $"+strconvArg(len(args))+"::inet")
	}
	if query.Q != "" {
		args = append(args, "%"+strings.ToLower(query.Q)+"%")
		where = append(where, "(lower(host(ip)) LIKE $"+strconvArg(len(args))+" OR lower(summary) LIKE $"+strconvArg(len(args))+" OR lower(inventory::text) LIKE $"+strconvArg(len(args))+")")
	}
	if !query.IncludeWeak {
		where = append(where, "confidence >= 0.80 AND status <> 'weak_signals_only'")
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM device_inventory_current"+whereSQL, args...).Scan(&total); err != nil {
		return DevicePage{}, err
	}
	if limit < 0 {
		limit = total
	}
	selectArgs := append(append([]any{}, args...), limit, query.Cursor)
	rows, err := s.db.QueryContext(ctx, `
SELECT inventory
FROM device_inventory_current`+whereSQL+`
ORDER BY suspected_device_count DESC, conflict_count DESC, strong_signal_count DESC, confidence DESC, last_seen DESC NULLS LAST, ip ASC
LIMIT $`+strconvArg(len(selectArgs)-1)+` OFFSET $`+strconvArg(len(selectArgs)), selectArgs...)
	if err != nil {
		return DevicePage{}, err
	}
	defer rows.Close()
	items, err := scanDeviceInventoryRows(rows)
	if err != nil {
		return DevicePage{}, err
	}
	var next *string
	if query.Cursor+len(items) < total {
		value := fmt.Sprintf("%d", query.Cursor+len(items))
		next = &value
	}
	return DevicePage{Items: items, Page: Page{Limit: query.Limit, NextCursor: next, Total: total}}, nil
}

func (s *PostgresStore) GetIPDeviceInventory(ctx context.Context, ip string, query ActivityQuery) (IPDeviceInventory, error) {
	window := query.Window
	if window == "" {
		window = "1h"
	}
	sensorID := query.SensorID
	if sensorID == "" {
		sensorID = s.sensorID
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT inventory
FROM device_inventory_current
WHERE sensor_id = $1 AND "window" = $2 AND ip = $3::inet
ORDER BY created_at DESC, run_id DESC
LIMIT 1`, sensorID, window, ip)
	if err != nil {
		return IPDeviceInventory{}, err
	}
	defer rows.Close()
	items, err := scanDeviceInventoryRows(rows)
	if err != nil {
		return IPDeviceInventory{}, err
	}
	if len(items) == 0 {
		return IPDeviceInventory{
			IP:        ip,
			Window:    window,
			Status:    "insufficient_signal",
			Summary:   "当前设备库存快照中没有足够设备识别信号",
			Devices:   []ObservedDevice{},
			Signals:   []DeviceSignal{},
			Conflicts: []DeviceConflict{},
		}, nil
	}
	return items[0], nil
}

func (s *PostgresStore) GetDevice(ctx context.Context, deviceID string, query Query) (ObservedDevice, bool, error) {
	sensor := query.SensorID
	if sensor == "" {
		sensor = s.sensorID
	}
	window := query.Window
	if window == "" {
		window = "1h"
	}
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT device FROM device_inventory_current s
 CROSS JOIN LATERAL jsonb_array_elements(coalesce(nullif(s.inventory->'devices','null'::jsonb),'[]'::jsonb)) AS d(device)
 WHERE sensor_id=$1 AND "window"=$2
 AND s.inventory->'devices' @> jsonb_build_array(jsonb_build_object('device_id',$3::text))
 AND device->>'device_id'=$3 LIMIT 1`, sensor, window, deviceID).Scan(&raw)
	if err == sql.ErrNoRows {
		return ObservedDevice{}, false, nil
	}
	if err != nil {
		return ObservedDevice{}, false, err
	}
	var device ObservedDevice
	if err = json.Unmarshal(raw, &device); err != nil {
		return ObservedDevice{}, false, err
	}
	qualifyPortableDHCPProfile(&device)
	device.Label = deviceLabel(device)
	return device, true, nil
}

func (s *PostgresStore) ListDeviceSignals(ctx context.Context, query Query) ([]DeviceSignal, error) {
	window := query.Window
	if window == "" {
		window = "1h"
	}
	sensorID := query.SensorID
	if sensorID == "" {
		sensorID = s.sensorID
	}
	_, duration, err := NormalizeActivityWindow(window)
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-duration)
	where := []string{"sensor_id = $1", "last_seen >= $2"}
	args := []any{sensorID, cutoff}
	if query.SrcIP != "" {
		args = append(args, query.SrcIP)
		where = append(where, "ip = $"+strconvArg(len(args))+"::inet")
	}
	if query.Q != "" {
		args = append(args, "%"+strings.ToLower(query.Q)+"%")
		where = append(where, "(lower(host(ip)) LIKE $"+strconvArg(len(args))+" OR lower(source) LIKE $"+strconvArg(len(args))+" OR lower(kind) LIKE $"+strconvArg(len(args))+" OR lower(value) LIKE $"+strconvArg(len(args))+")")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT signal_id, host(ip), source, kind, value, normalized_value, strength, confidence, weight, first_seen, last_seen, seen_count, event_ids_sample
FROM device_signal_facts
WHERE `+strings.Join(where, " AND ")+`
ORDER BY last_seen DESC, signal_id ASC
LIMIT 1000`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []DeviceSignal{}
	for rows.Next() {
		signal, err := scanDeviceSignal(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, signal)
	}
	return items, rows.Err()
}

func (s *PostgresStore) ListDeviceFingerprintConflicts(ctx context.Context, query Query) ([]DeviceConflict, error) {
	page, err := s.ListDeviceInventories(ctx, Query{SensorID: query.SensorID, Window: query.Window, SrcIP: query.SrcIP, Q: query.Q, IncludeWeak: true, Limit: -1})
	if err != nil {
		return nil, err
	}
	conflicts := []DeviceConflict{}
	for _, inventory := range page.Items {
		conflicts = append(conflicts, inventory.Conflicts...)
	}
	return conflicts, nil
}

func scanDeviceInventoryRows(rows *sql.Rows) ([]IPDeviceInventory, error) {
	items := []IPDeviceInventory{}
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var inventory IPDeviceInventory
		if err := json.Unmarshal(payload, &inventory); err != nil {
			return nil, err
		}
		refreshDeviceInventoryConflicts(&inventory)
		items = append(items, inventory)
	}
	return items, rows.Err()
}

type deviceSignalScanner interface {
	Scan(dest ...any) error
}

func scanDeviceSignal(scanner deviceSignalScanner) (DeviceSignal, error) {
	var signal DeviceSignal
	var firstSeen, lastSeen time.Time
	var sample []byte
	var seenCount int64
	if err := scanner.Scan(&signal.SignalID, &signal.IP, &signal.Source, &signal.Kind, &signal.Value, &signal.NormalizedValue, &signal.Strength, &signal.Confidence, &signal.Weight, &firstSeen, &lastSeen, &seenCount, &sample); err != nil {
		return DeviceSignal{}, err
	}
	_ = json.Unmarshal(sample, &signal.EventIDsSample)
	signal.EventIDs = append([]string{}, signal.EventIDsSample...)
	signal.SeenCount = int(seenCount)
	signal.FirstSeen = firstSeen.Format(time.RFC3339Nano)
	signal.LastSeen = lastSeen.Format(time.RFC3339Nano)
	return signal, nil
}

func (s *PostgresStore) topEvidence(ctx context.Context) ([]ingest.EventTypeCount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT type,evidence_count FROM evidence_type_counts WHERE evidence_count>0 ORDER BY evidence_count DESC,type ASC LIMIT 20`)
	if errors.Is(err, sql.ErrNoRows) {
		return []ingest.EventTypeCount{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ingest.EventTypeCount{}
	for rows.Next() {
		var item ingest.EventTypeCount
		if err := rows.Scan(&item.Type, &item.Count); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func riskWhere(query Query) (string, []any, error) {
	clauses := []string{}
	args := []any{}
	if query.Level != "" {
		args = append(args, query.Level)
		clauses = append(clauses, "level = $"+strconvArg(len(args)))
	}
	if query.Q != "" {
		args = append(args, "%"+strings.ToLower(query.Q)+"%")
		clauses = append(clauses, "(lower(host(ip)) LIKE $"+strconvArg(len(args))+" OR lower(summary) LIKE $"+strconvArg(len(args))+")")
	}
	if query.From != "" {
		if _, err := optionalTime(query.From); err != nil {
			return "", nil, fmt.Errorf("bad from: %w", err)
		}
		args = append(args, query.From)
		clauses = append(clauses, "updated_at >= $"+strconvArg(len(args))+"::timestamptz")
	}
	if query.To != "" {
		if _, err := optionalTime(query.To); err != nil {
			return "", nil, fmt.Errorf("bad to: %w", err)
		}
		args = append(args, query.To)
		clauses = append(clauses, "updated_at <= $"+strconvArg(len(args))+"::timestamptz")
	}
	for column, value := range map[string]string{"campus_id": query.CampusID, "department": query.Department, "person_type": query.PersonType, "ssid": query.SSID, "vlan": query.VLAN, "ap": query.AP, "nas_ip": query.NASIP} {
		if value != "" {
			args = append(args, value)
			position := strconvArg(len(args))
			clauses = append(clauses, "EXISTS (SELECT 1 FROM account_sessions identity_filter WHERE identity_filter.ip = risk_snapshots.ip AND identity_filter."+column+"::text = $"+position+" AND identity_filter.started_at <= risk_snapshots.updated_at AND (identity_filter.ended_at IS NULL OR identity_filter.ended_at >= risk_snapshots.updated_at))")
		}
	}
	if len(clauses) == 0 {
		return "", args, nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args, nil
}

func scanRiskRows(rows *sql.Rows) ([]risk.Snapshot, error) {
	items := []risk.Snapshot{}
	for rows.Next() {
		var item risk.Snapshot
		var evidenceIDs []byte
		var automationBlockers []byte
		var signalGroups []byte
		var updated time.Time
		if err := rows.Scan(&item.IP, &item.Score, &item.Level, &item.Confidence, &item.Window, &evidenceIDs, &item.Summary, &item.RecommendedAction, &updated, &item.AssessmentLevel, &item.ReviewDisposition, &item.AutomationEligible, &automationBlockers, &item.DetectionBasis, &signalGroups); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(evidenceIDs, &item.EvidenceIDs)
		_ = json.Unmarshal(automationBlockers, &item.AutomationBlockers)
		_ = json.Unmarshal(signalGroups, &item.IndependentSignalGroups)
		item.UpdatedAt = updated.Format(time.RFC3339Nano)
		items = append(items, item)
	}
	return items, rows.Err()
}

func strconvArg(value int) string {
	return fmt.Sprintf("%d", value)
}
