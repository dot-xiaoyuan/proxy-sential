package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// isExactDeviceInventoryLookup 判断当前请求是否为 IP、MAC 或账号的精确标识定位，
// 精确查询不应被 15 分钟在线时间窗截断，以便在共享/案件跳转到终端台账时直接检索目标。
func isExactDeviceInventoryLookup(query Query) bool {
	if net.ParseIP(strings.TrimSpace(query.SrcIP)) != nil {
		return true
	}
	trimmed := strings.TrimSpace(query.Q)
	if trimmed == "" {
		return false
	}
	if net.ParseIP(trimmed) != nil && (query.InventorySearchType == "" || query.InventorySearchType == "all" || query.InventorySearchType == "ip") {
		return true
	}
	return query.InventorySearchType == "mac" || query.InventorySearchType == "account"
}

// ListDeviceInventory reads the prepared endpoint summary projection. It does
// not load endpoint association histories; those belong to the detail path.
func (s *PostgresStore) ListDeviceInventory(ctx context.Context, query Query) (DeviceInventoryListPage, error) {
	if err := normalizeInventorySearch(&query); err != nil {
		return DeviceInventoryListPage{}, err
	}
	if query.InventoryPositionPage > 0 {
		query.InventoryCursor = ""
		query.Cursor = 0
		query.InventorySkipMetadata = true
	}
	now := time.Now().UTC()
	limit := query.Limit
	if limit == 0 {
		limit = 20
	}
	started := time.Now()
	conn, err := s.db.Conn(ctx)
	inventoryTiming(ctx, "pool", started)
	if err != nil {
		return DeviceInventoryListPage{}, err
	}
	defer conn.Close()
	state, err := inventoryProjectionState(ctx, conn)
	if err != nil {
		return DeviceInventoryListPage{}, err
	}
	if !state.Complete && !state.Available {
		return DeviceInventoryListPage{}, ErrInventoryNotReady
	}

	exactLookup := isExactDeviceInventoryLookup(query)
	applyRecentTimeBounds := query.View == "recent" && !exactLookup
	baseWhere := []string{}
	baseArgs := []any{}
	if applyRecentTimeBounds {
		baseArgs = append(baseArgs, deviceViewStart(query, now), now)
		baseWhere = append(baseWhere, "i.last_seen >= $1 AND i.last_seen <= $2")
	}
	position, err := decodeInventoryCursor(query, query.InventoryCursor)
	if err != nil {
		return DeviceInventoryListPage{}, err
	}
	if position != nil {
		if position.LastSeen == "" {
			baseWhere = append(baseWhere, "i.last_seen IS NULL AND i.endpoint_id > $"+strconvArg(len(baseArgs)+1))
			baseArgs = append(baseArgs, position.Endpoint)
		} else {
			lastSeen, parseErr := time.Parse(time.RFC3339Nano, position.LastSeen)
			if parseErr != nil {
				return DeviceInventoryListPage{}, fmt.Errorf("invalid inventory cursor timestamp")
			}
			baseArgs = append(baseArgs, lastSeen, position.Endpoint)
			lastArg, endpointArg := "$"+strconvArg(len(baseArgs)-1), "$"+strconvArg(len(baseArgs))
			baseWhere = append(baseWhere, "(i.last_seen < "+lastArg+" OR (i.last_seen = "+lastArg+" AND i.endpoint_id > "+endpointArg+") OR i.last_seen IS NULL)")
		}
	}
	// endpoint_inventory_lookup 已按 entity_role='endpoint' 严格过滤并物化筛选列，
	// 彻底消除三表 JOIN，让列表、metadata 与 position 全部单表走覆盖索引。
	baseSQL := buildInventoryFromClause(baseWhere)

	where := append([]string{}, baseWhere...)
	args := append([]any{}, baseArgs...)
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, strings.ReplaceAll(clause, "$N", "$"+strconvArg(len(args))))
	}
	addExactIP := func(ip string) {
		args = append(args, ip)
		ipArg := "$" + strconvArg(len(args))
		historyWindow, sessionWindow, snapshotWindow := "", "", ""
		if applyRecentTimeBounds {
			args = append(args, deviceViewStart(query, now), now)
			startArg, endArg := "$"+strconvArg(len(args)-1), "$"+strconvArg(len(args))
			historyWindow = " AND h.observed_at >= " + startArg + " AND h.observed_at <= " + endArg
			sessionWindow = " AND s.started_at <= " + endArg + " AND (s.ended_at IS NULL OR s.ended_at >= " + startArg + ")"
			snapshotWindow = " AND " + projectionConfirmedSQL + " BETWEEN " + startArg + " AND " + endArg
		}
		// Start snapshot matches at the indexed current-IP lookup, then check each
		// candidate's current source scope. LIMIT keeps the lateral probe bounded and
		// prevents an IP-wide scan of the large snapshot projection. Also include direct
		// current_ip matches so exact IP searches never miss built endpoints.
		where = append(where, `i.endpoint_id IN(SELECT h.endpoint_id FROM device_address_leases h WHERE h.ip=`+ipArg+`::inet AND h.endpoint_id<>''`+historyWindow+` UNION SELECT s.endpoint_id FROM account_sessions s WHERE s.ip=`+ipArg+`::inet AND s.endpoint_id<>''`+sessionWindow+` UNION SELECT candidate.endpoint_id FROM endpoint_inventory_lookup candidate WHERE candidate.current_ip=`+ipArg+`::inet UNION SELECT candidate.endpoint_id FROM endpoint_inventory_lookup candidate JOIN LATERAL (SELECT 1 FROM account_identity_session_projection p JOIN account_identity_projection_sources src USING(source,sensor_id,campus_id,access_domain) WHERE p.document->>'endpoint_id'=candidate.endpoint_id AND p.ip=host(`+ipArg+`::inet) AND COALESCE(p.document->>'ended_at','')='' AND `+projectionCurrentSQL+snapshotWindow+` LIMIT 1) snapshot ON true WHERE candidate.current_ip=`+ipArg+`::inet)`)
	}
	if query.Brand != "" {
		if query.Brand == "unknown" {
			add("lower(coalesce(nullif(i.filter_brand,''),'unknown'))=lower($N)", query.Brand)
		} else {
			add("lower(i.filter_brand)=lower($N)", query.Brand)
		}
	}
	if query.OSFamily != "" {
		if query.OSFamily == "unknown" {
			add("lower(coalesce(nullif(i.filter_os_family,''),'unknown'))=lower($N)", query.OSFamily)
		} else {
			add("lower(i.filter_os_family)=lower($N)", query.OSFamily)
		}
	}
	if query.Ecosystem != "" {
		add("lower(i.ecosystem_hint)=lower($N)", query.Ecosystem)
	}
	if query.DeviceType != "" {
		types := strings.Split(query.DeviceType, ",")
		placeholders := make([]string, 0, len(types))
		hasUnknown := false
		for _, item := range types {
			if item == "unknown" {
				hasUnknown = true
			}
			args = append(args, item)
			placeholders = append(placeholders, "$"+strconvArg(len(args)))
		}
		expr := "lower(i.device_role)"
		if hasUnknown {
			expr = "coalesce(nullif(lower(i.device_role),''),'unknown')"
		}
		where = append(where, expr+" IN ("+strings.Join(placeholders, ",")+")")
	}
	ctePrefix := ""
	if query.ConfidenceLevel != "" {
		ctePrefix = activeRoutersCTE()
		baseConf := baseDeviceConfidenceSQL()
		highRouter := uncorrelatedRouterMatchSQL("high")
		anyRouter := uncorrelatedRouterMatchSQL("any")
		switch query.ConfidenceLevel {
		case "high":
			where = append(where, "("+baseConf+" >= 0.85 OR "+highRouter+")")
		case "medium":
			where = append(where, "(NOT "+highRouter+" AND "+baseConf+" < 0.85 AND ("+baseConf+" >= 0.65 OR "+anyRouter+"))")
		case "low":
			where = append(where, "("+baseConf+" > 0 AND "+baseConf+" < 0.65 AND NOT "+anyRouter+")")
		case "unidentified":
			where = append(where, "("+baseConf+" <= 0 AND NOT "+anyRouter+")")
		}
	}
	if query.AuthOnline {
		where = append(where, `EXISTS(SELECT 1 FROM endpoint_inventory_accounts a WHERE a.endpoint_id=i.endpoint_id)`)
	}
	if ip := net.ParseIP(strings.TrimSpace(query.SrcIP)); ip != nil {
		addExactIP(ip.String())
	}
	if ip := net.ParseIP(strings.TrimSpace(query.Q)); ip != nil && (query.InventorySearchType == "all" || query.InventorySearchType == "ip") {
		addExactIP(ip.String())
	} else if value := strings.TrimSpace(query.Q); value != "" {
		switch query.InventorySearchType {
		case "account":
			add(`i.endpoint_id IN(SELECT endpoint_id FROM endpoint_inventory_accounts WHERE account_id=$N)`, value)
		case "mac":
			add(`i.mac_key=$N`, value)
		case "name":
			add(`lower(i.device_name) LIKE $N ESCAPE '\'`, "%"+inventoryLikeValue(value)+"%")
		default:
			add(`i.search_text LIKE $N ESCAPE '\'`, "%"+inventoryLikeValue(value)+"%")
		}
	}
	for _, dimension := range []struct{ column, value string }{
		{"campus_id", query.CampusID}, {"department", query.Department}, {"person_type", query.PersonType},
		{"ssid", query.SSID}, {"vlan", query.VLAN}, {"ap", query.AP}, {"nas_ip", query.NASIP},
	} {
		if dimension.value == "" {
			continue
		}
		add("i.dimensions @> jsonb_build_object('"+dimension.column+"',$N::text)", dimension.value)
	}

	whereSQL := buildInventoryFromClause(where)
	var total int
	facets := DeviceFilterFacets{Brands: []string{}, OSFamilies: []string{}}
	if !query.InventorySkipMetadata {
		started = time.Now()
		const facetColumns = "coalesce(nullif(i.filter_brand,''),'unknown'),coalesce(nullif(i.filter_os_family,''),'unknown')"
		// Without extra filters, the facets and total cover the same rows.
		// Count the groups in the same scan to avoid rereading the projection.
		countWithFacets := len(where) == len(baseWhere)
		facetSQL := "SELECT DISTINCT " + facetColumns + ",0::bigint" + baseSQL
		if countWithFacets {
			facetSQL = "SELECT " + facetColumns + ",count(*)" + baseSQL + " GROUP BY 1,2"
		}
		facetRows, err := conn.QueryContext(ctx, facetSQL, baseArgs...)
		if err != nil {
			return DeviceInventoryListPage{}, err
		}
		brandSet, osSet := map[string]string{}, map[string]string{}
		for facetRows.Next() {
			var brand, osFamily string
			var count int
			if err = facetRows.Scan(&brand, &osFamily, &count); err != nil {
				facetRows.Close()
				return DeviceInventoryListPage{}, err
			}
			if brand == "" {
				brand = "unknown"
			}
			if osFamily == "" {
				osFamily = "unknown"
			}
			total += count
			brandSet[strings.ToLower(brand)] = brand
			osSet[strings.ToLower(osFamily)] = osFamily
		}
		if err = facetRows.Err(); err != nil {
			facetRows.Close()
			return DeviceInventoryListPage{}, err
		}
		facetRows.Close()
		for _, value := range brandSet {
			facets.Brands = append(facets.Brands, value)
		}
		for _, value := range osSet {
			facets.OSFamilies = append(facets.OSFamilies, value)
		}
		sort.Slice(facets.Brands, func(i, j int) bool { return strings.ToLower(facets.Brands[i]) < strings.ToLower(facets.Brands[j]) })
		sort.Slice(facets.OSFamilies, func(i, j int) bool {
			return strings.ToLower(facets.OSFamilies[i]) < strings.ToLower(facets.OSFamilies[j])
		})
		inventoryTiming(ctx, "facets", started)
		if !countWithFacets {
			started = time.Now()
			if err = conn.QueryRowContext(ctx, ctePrefix+"SELECT count(*)"+whereSQL, args...).Scan(&total); err != nil {
				return DeviceInventoryListPage{}, err
			}
			inventoryTiming(ctx, "count", started)
		}
	}
	if query.InventoryPositionPage > 0 {
		query.Limit = limit
		return inventoryPosition(ctx, conn, query, ctePrefix, whereSQL, args, now, state)
	}
	if query.InventoryMetadataOnly {
		return DeviceInventoryListPage{ReadModelState: &state, Items: []DeviceInventoryListItem{}, Page: Page{Total: total}, Facets: facets, AsOf: now.Format(time.RFC3339Nano)}, nil
	}
	pageLimit := limit
	if query.InventorySkipMetadata {
		pageLimit++
	}
	pageArgs := append(append([]any{}, args...), pageLimit)
	legacyOffset := query.InventoryCursor == ""
	if legacyOffset {
		pageArgs = append(pageArgs, query.Cursor)
	}
	limitArg := strconvArg(len(args) + 1)
	offsetSQL := ""
	if legacyOffset {
		offsetSQL = " OFFSET $" + strconvArg(len(pageArgs))
	}
	started = time.Now()
	rows, err := conn.QueryContext(ctx, ctePrefix+`SELECT i.list_item,i.updated_at`+whereSQL+`
ORDER BY i.last_seen DESC NULLS LAST,i.endpoint_id
LIMIT $`+limitArg+offsetSQL, pageArgs...)
	if err != nil {
		return DeviceInventoryListPage{}, err
	}
	defer rows.Close()
	items := make([]DeviceInventoryListItem, 0, limit)
	endpointIDs := make([]string, 0, limit)
	var asOf time.Time
	hasNext := false
	for rows.Next() {
		var raw []byte
		var updatedAt time.Time
		if err = rows.Scan(&raw, &updatedAt); err != nil {
			return DeviceInventoryListPage{}, err
		}
		if len(items) == limit {
			hasNext = true
			continue
		}
		var item EndpointDeviceInventory
		if err = json.Unmarshal(raw, &item); err != nil {
			return DeviceInventoryListPage{}, err
		}
		items = append(items, ProjectDeviceInventoryListItem(item))
		endpointIDs = append(endpointIDs, item.EndpointID)
		if asOf.IsZero() || updatedAt.Before(asOf) {
			asOf = updatedAt
		}
	}
	if err = rows.Err(); err != nil {
		return DeviceInventoryListPage{}, err
	}
	rows.Close()
	inventoryTiming(ctx, "page", started)

	started = time.Now()
	matchQuery := query
	if exactLookup {
		matchQuery.View = "history"
	}
	matches, err := inventoryIPMatches(ctx, conn, endpointIDs, matchQuery, now)
	if err != nil {
		return DeviceInventoryListPage{}, err
	}
	for index := range items {
		if match := matches[items[index].EndpointID]; match != nil {
			match.IsRecentIP = net.ParseIP(match.IP).Equal(net.ParseIP(items[index].CurrentIP))
			items[index].IPMatch = match
		}
	}
	inventoryTiming(ctx, "ip_match", started)
	var next *string
	if hasNext && len(items) > 0 {
		last := items[len(items)-1]
		var lastSeen *time.Time
		if last.LastSeen != "" {
			parsed, parseErr := time.Parse(time.RFC3339Nano, last.LastSeen)
			if parseErr != nil {
				return DeviceInventoryListPage{}, parseErr
			}
			lastSeen = &parsed
		}
		value, cursorErr := encodeInventoryCursor(query, lastSeen, last.EndpointID)
		if cursorErr != nil {
			return DeviceInventoryListPage{}, cursorErr
		}
		next = &value
	}
	page := Page{Limit: limit, NextCursor: next, Total: total}
	result := DeviceInventoryListPage{ReadModelState: &state, Items: items, Page: page, Facets: facets}
	started = time.Now()
	// 更新角标探测采用短 TTL 缓存 + 短超时降级，探测异常绝不拖垮整页主列表。
	updating, _ := s.deviceInventoryUpdating(ctx, conn)
	result.ReadModelUpdating = updating || state.Updating
	inventoryTiming(ctx, "read_model", started)
	if !asOf.IsZero() {
		result.AsOf = asOf.UTC().Format(time.RFC3339Nano)
	}
	return result, nil
}

func buildInventoryFromClause(clauses []string) string {
	if len(clauses) == 0 {
		return " FROM endpoint_inventory_lookup i"
	}
	return " FROM endpoint_inventory_lookup i WHERE " + strings.Join(clauses, " AND ")
}

const (
	deviceInventoryUpdatingCacheTTL     = 10 * time.Second
	deviceInventoryUpdatingRetryBackoff = 5 * time.Second
	deviceInventoryUpdatingProbeTimeout = 1500 * time.Millisecond
)

type inventoryStatusCache struct {
	mu          sync.Mutex
	expiresAt   time.Time
	updating    bool
	initialized bool
	inFlight    bool
}

// deviceInventoryUpdating 轻量探测识别任务队列是否存在待处理项：
// 1. 只命中 endpoint_recognition_jobs 的 partial index（WHERE processed_generation < dirty_generation LIMIT 1），
//    彻底移除全表 LEFT JOIN endpoint_recognition_summary 的 Anti Join；
// 2. 锁外执行 + 10s 短 TTL 缓存 + 1.5s 短超时预算；
// 3. 任何超时或 DB 抖动均优雅降级返回上次缓存值（首次为 false），绝不导致 /device-inventory 返回 500。
func (s *PostgresStore) deviceInventoryUpdating(ctx context.Context, conn *sql.Conn) (bool, error) {
	now := time.Now()
	s.inventoryStatus.mu.Lock()
	if now.Before(s.inventoryStatus.expiresAt) {
		cached := s.inventoryStatus.updating
		s.inventoryStatus.mu.Unlock()
		return cached, nil
	}
	if s.inventoryStatus.inFlight {
		cached := s.inventoryStatus.updating
		s.inventoryStatus.mu.Unlock()
		return cached, nil
	}
	s.inventoryStatus.inFlight = true
	fallback := s.inventoryStatus.updating
	s.inventoryStatus.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, deviceInventoryUpdatingProbeTimeout)
	defer cancel()
	const statusSQL = `SELECT EXISTS(SELECT 1 FROM endpoint_recognition_jobs WHERE processed_generation < dirty_generation LIMIT 1)`
	var updating bool
	err := conn.QueryRowContext(probeCtx, statusSQL).Scan(&updating)

	s.inventoryStatus.mu.Lock()
	s.inventoryStatus.inFlight = false
	if err != nil {
		// 探测失败或超时时短退避并降级返回缓存值（首次为 false），不向上抛错。
		s.inventoryStatus.expiresAt = time.Now().Add(deviceInventoryUpdatingRetryBackoff)
		s.inventoryStatus.mu.Unlock()
		return fallback, nil
	}
	s.inventoryStatus.updating = updating
	s.inventoryStatus.initialized = true
	s.inventoryStatus.expiresAt = time.Now().Add(deviceInventoryUpdatingCacheTTL)
	s.inventoryStatus.mu.Unlock()
	return updating, nil
}

// baseDeviceConfidenceSQL 直接读取 endpoint_inventory_lookup 的物化置信度列（零每行 JSONB 解析，
// 且位于覆盖索引 INCLUDE 列中），与前端 deviceRecognitionConfidence 基础回退口径保持一致。
func baseDeviceConfidenceSQL() string {
	return `i.confidence_score`
}

// activeRoutersCTE 单次物化当前有效活跃路由器集合（命中 router_assessments_active_role_idx 部分索引），
// 消除 medium/low/unidentified 筛选中对 router_assessments 与 router_evidence_facts 的数十次重复扫描。
func activeRoutersCTE() string {
	return `WITH active_routers AS MATERIALIZED (
		SELECT ra.endpoint_id,
		       CASE WHEN ra.mac <> '' THEN regexp_replace(lower(ra.mac), '[^0-9a-f]', '', 'g') ELSE '' END AS mac_key,
		       (ra.status IN ('confirmed', 'likely') OR (ra.status = 'candidate' AND (ra.brand <> '' OR ra.model <> '' OR ra.confidence >= 85))) AS is_high
		FROM router_assessments ra
		WHERE ra.expires_at > now()
		  AND ra.brand_reference_only = false
		  AND ra.infrastructure = false
		  AND ra.ambiguous = false
		  AND ra.role IN ('router', 'access_point', 'gateway')
		  AND ra.status IN ('confirmed', 'likely', 'candidate')
		  AND EXISTS (
		      SELECT 1 FROM router_evidence_facts f
		      WHERE f.assessment_id = ra.assessment_id
		        AND f.expires_at > now()
		        AND f.conflict = false
		        AND f.exclusion = false
		        AND COALESCE(f.data->>'brand_reference_only', 'false') = 'false'
		        AND f.data->>'role' = ra.role
		  )
	) `
}

// uncorrelatedRouterMatchSQL 构造依赖单次物化 CTE active_routers 的非关联哈希子查询，与路由协议提权逻辑等价：
// - tier == "high"：提权后 >= 0.85（confirmed / likely，或带品牌/型号/原始分 >= 85 的 candidate）；
// - 其余（"any"）：所有有效活跃路由协议评估（candidate 起步 >= 0.75，不会落入 low/unidentified）。
// 外层使用 coalesce(i.mac_key,'') <> '' 避免 NOT (...) 触发 SQL 三值逻辑漏行，使 4 档筛选严格互斥完备。
func uncorrelatedRouterMatchSQL(tier string) string {
	cond := ""
	if tier == "high" {
		cond = "is_high AND "
	}
	return `(i.endpoint_id IN (SELECT endpoint_id FROM active_routers WHERE ` + cond + `endpoint_id <> '')
		OR (coalesce(i.mac_key,'') <> '' AND i.mac_key IN (SELECT mac_key FROM active_routers WHERE ` + cond + `mac_key <> '')))`
}
