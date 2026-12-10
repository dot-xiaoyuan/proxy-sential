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
	baseWhere := []string{"e.entity_role='endpoint'"}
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
	baseSQL := " FROM endpoint_inventory_lookup i JOIN endpoint_entities e USING(endpoint_id) LEFT JOIN endpoint_recognition_summary r USING(endpoint_id) WHERE " + strings.Join(baseWhere, " AND ")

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
			add("lower(coalesce(nullif(r.filter_brand,''),'unknown'))=lower($N)", query.Brand)
		} else {
			add("lower(r.filter_brand)=lower($N)", query.Brand)
		}
	}
	if query.OSFamily != "" {
		if query.OSFamily == "unknown" {
			add("lower(coalesce(nullif(r.filter_os_family,''),'unknown'))=lower($N)", query.OSFamily)
		} else {
			add("lower(r.filter_os_family)=lower($N)", query.OSFamily)
		}
	}
	if query.Ecosystem != "" {
		add("lower(r.ecosystem_hint)=lower($N)", query.Ecosystem)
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
		expr := "lower(r.role)"
		if hasUnknown {
			expr = "coalesce(nullif(lower(r.role),''),'unknown')"
		}
		where = append(where, expr+" IN ("+strings.Join(placeholders, ",")+")")
	}
	if query.ConfidenceLevel != "" {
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

	whereSQL := " FROM endpoint_inventory_lookup i JOIN endpoint_entities e USING(endpoint_id) LEFT JOIN endpoint_recognition_summary r USING(endpoint_id) WHERE " + strings.Join(where, " AND ")
	var total int
	facets := DeviceFilterFacets{Brands: []string{}, OSFamilies: []string{}}
	if !query.InventorySkipMetadata {
		started = time.Now()
		const facetColumns = "coalesce(r.filter_brand,'unknown'),coalesce(r.filter_os_family,'unknown')"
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
			if err = conn.QueryRowContext(ctx, "SELECT count(*)"+whereSQL, args...).Scan(&total); err != nil {
				return DeviceInventoryListPage{}, err
			}
			inventoryTiming(ctx, "count", started)
		}
	}
	if query.InventoryPositionPage > 0 {
		query.Limit = limit
		return inventoryPosition(ctx, conn, query, whereSQL, args, now, state)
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
	rows, err := conn.QueryContext(ctx, `SELECT i.list_item,i.updated_at`+whereSQL+`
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
	result.ReadModelUpdating, err = s.deviceInventoryUpdating(ctx, conn)
	result.ReadModelUpdating = result.ReadModelUpdating || state.Updating
	if err != nil {
		return DeviceInventoryListPage{}, err
	}
	inventoryTiming(ctx, "read_model", started)
	if !asOf.IsZero() {
		result.AsOf = asOf.UTC().Format(time.RFC3339Nano)
	}
	return result, nil
}

type inventoryStatusCache struct {
	mu        sync.Mutex
	expiresAt time.Time
	updating  bool
}

func (s *PostgresStore) deviceInventoryUpdating(ctx context.Context, conn *sql.Conn) (bool, error) {
	s.inventoryStatus.mu.Lock()
	defer s.inventoryStatus.mu.Unlock()
	if time.Now().Before(s.inventoryStatus.expiresAt) {
		return s.inventoryStatus.updating, nil
	}
	statusSQL := `SELECT
 EXISTS(SELECT 1 FROM endpoint_recognition_jobs WHERE processed_generation<dirty_generation LIMIT 1)
 OR EXISTS(SELECT 1 FROM endpoint_entities e LEFT JOIN endpoint_recognition_summary r USING(endpoint_id)
	           WHERE e.entity_role='endpoint' AND r.endpoint_id IS NULL LIMIT 1)`
	var updating bool
	if err := conn.QueryRowContext(ctx, statusSQL).Scan(&updating); err != nil {
		return false, err
	}
	s.inventoryStatus.updating = updating
	s.inventoryStatus.expiresAt = time.Now().Add(5 * time.Second)
	return updating, nil
}

// baseDeviceConfidenceSQL 读取终端摘要投影中的原始识别置信度（纯行内计算，零子查询），
// 与前端 deviceRecognitionConfidence 的基础回退顺序保持一致。
func baseDeviceConfidenceSQL() string {
	return `(CASE
		WHEN coalesce(nullif(lower(i.list_item->>'device_type'),''),'unknown') NOT IN ('unknown','未知','未识别')
		     AND coalesce(NULLIF(i.list_item->>'device_type_confidence','')::double precision, 0) > 0
			THEN (i.list_item->>'device_type_confidence')::double precision
		WHEN coalesce(nullif(lower(i.list_item->>'brand'),''),'unknown') NOT IN ('unknown','未知','未识别')
		     AND coalesce(NULLIF(i.list_item->>'brand_confidence','')::double precision, 0) > 0
			THEN (i.list_item->>'brand_confidence')::double precision
		WHEN coalesce(NULLIF(i.list_item->'brand_inference'->>'confidence','')::double precision, 0) > 0
			THEN (i.list_item->'brand_inference'->>'confidence')::double precision
		WHEN coalesce(nullif(lower(i.list_item->>'os_family'),''),'unknown') NOT IN ('unknown','未知','未识别')
		     AND coalesce(NULLIF(i.list_item->>'os_family_confidence','')::double precision, 0) > 0
			THEN (i.list_item->>'os_family_confidence')::double precision
		ELSE 0
	END)`
}

// uncorrelatedRouterMatchSQL 构造不依赖外层表 i 的非关联哈希子查询，与后端路由协议提权逻辑等价：
// - tier == "high"：提权后 >= 0.85（confirmed / likely，或带品牌/型号/原始分 >= 85 的 candidate）；
// - 其余（"any"）：所有有效活跃路由协议评估（candidate 起步 >= 0.75，不会落入 low/unidentified）。
// 子查询内通过 endpoint_id <> '' 与 mac <> '' 过滤 NULL，外层使用 coalesce(i.mac_key,'') <> ''
// 避免 NOT (...) 触发 SQL 三值逻辑漏行，使 4 档筛选严格互斥完备且 PostgreSQL 可单次物化哈希表。
func uncorrelatedRouterMatchSQL(tier string) string {
	validCond := `ra.expires_at > now() AND ra.brand_reference_only = false
		AND ra.infrastructure = false AND ra.ambiguous = false
		AND ra.role IN ('router', 'access_point', 'gateway')
		AND EXISTS (
			SELECT 1 FROM router_evidence_facts f
			WHERE f.assessment_id = ra.assessment_id
			  AND f.expires_at > now()
			  AND f.conflict = false
			  AND f.exclusion = false
			  AND COALESCE(f.data->>'brand_reference_only', 'false') = 'false'
			  AND f.data->>'role' = ra.role
		)`
	if tier == "high" {
		validCond += ` AND (ra.status IN ('confirmed', 'likely') OR (ra.status = 'candidate' AND (ra.brand <> '' OR ra.model <> '' OR ra.confidence >= 85)))`
	} else {
		validCond += ` AND ra.status IN ('confirmed', 'likely', 'candidate')`
	}
	return `(i.endpoint_id IN (SELECT ra.endpoint_id FROM router_assessments ra WHERE ra.endpoint_id <> '' AND ` + validCond + `)
		OR (coalesce(i.mac_key,'') <> '' AND i.mac_key IN (SELECT regexp_replace(lower(ra.mac), '[^0-9a-f]', '', 'g') FROM router_assessments ra WHERE ra.mac <> '' AND ` + validCond + `)))`
}
