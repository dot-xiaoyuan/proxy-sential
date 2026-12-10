package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/sharedaccess"
)

const (
	sharedBehaviorMaxPageOffset = 10000
	sharedBehaviorCountCap      = 10000
	sharedBehaviorHistorySlice  = 10000
)

type SharedBehaviorQuery struct {
	From          time.Time `json:",omitempty"`
	To            time.Time `json:",omitempty"`
	Outcome       string    `json:",omitempty"`
	View          string
	HistoryBasis  string
	Keyword       string
	IP            string
	Status        string
	CoverageState string
	ConfidenceMin *int
	ConfidenceMax *int
	RouterOnly    bool `json:",omitempty"`
	Sort          string
	SearchAccount bool `json:",omitempty"`
	Limit         int
	Page          int `json:",omitempty"`
	Cursor        string
}

type SharedBehaviorPage struct {
	Items []sharedaccess.BehaviorAssessment `json:"items"`
	Page  SharedBehaviorCursorPage          `json:"page"`
}

type SharedBehaviorCursorPage struct {
	Limit       int     `json:"limit"`
	Page        int     `json:"page,omitempty"`
	Total       *int    `json:"total,omitempty"`
	TotalCapped *bool   `json:"total_capped,omitempty"`
	NextCursor  *string `json:"next_cursor"`
	HasMore     bool    `json:"has_more"`
}

type sharedBehaviorCursor struct {
	Confidence int       `json:"confidence,omitempty"`
	At         time.Time `json:"at"`
	ID         string    `json:"id"`
	Scope      string    `json:"scope"`
}

func sharedBehaviorCursorScope(query SharedBehaviorQuery) string {
	copy := query
	copy.Limit = 0
	copy.Page = 0
	copy.Cursor = ""
	raw, _ := json.Marshal(copy)
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

func decodeSharedBehaviorCursor(value, scope string) (sharedBehaviorCursor, error) {
	if len(value) > 2048 {
		return sharedBehaviorCursor{}, fmt.Errorf("invalid shared behavior cursor")
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return sharedBehaviorCursor{}, fmt.Errorf("invalid shared behavior cursor")
	}
	var cursor sharedBehaviorCursor
	if err = json.Unmarshal(raw, &cursor); err != nil || cursor.At.IsZero() || cursor.ID == "" || cursor.Scope != scope {
		return sharedBehaviorCursor{}, fmt.Errorf("invalid shared behavior cursor")
	}
	return cursor, nil
}

type SharedBehaviorHistory struct {
	Status        string    `json:"status"`
	Confidence    int       `json:"confidence"`
	SignalGroups  []string  `json:"signal_groups"`
	CoverageState string    `json:"coverage_state"`
	RuleVersion   string    `json:"rule_version"`
	ObservedAt    time.Time `json:"observed_at"`
	CreatedAt     time.Time `json:"created_at"`
}

type SharedBehaviorDetail struct {
	sharedaccess.BehaviorAssessment
	LatestActiveObservationID string                  `json:"latest_active_observation_id,omitempty"`
	History                   []SharedBehaviorHistory `json:"history"`
}

type SharedBehaviorReader interface {
	ListSharedBehavior(context.Context, SharedBehaviorQuery) (SharedBehaviorPage, error)
	GetSharedBehavior(context.Context, string) (SharedBehaviorDetail, bool, error)
}

// sharedBehaviorActiveBaseClauses 返回当前活跃窗口的公共索引过滤条件，确保列表查询与活跃快照定位口径一致。
func sharedBehaviorActiveBaseClauses() []string {
	return []string{
		"current=true",
		"rule_version='" + sharedaccess.BehaviorRuleVersion + "'",
		"expires_at>now()",
		"window_end>now()-interval '20 minutes'",
		"window_end<=now()",
		"signal_groups @> ARRAY['ieee1905_association']::text[]",
		"generation_id=COALESCE((SELECT min(cancel_id) FROM stream_shared_source_cutovers c WHERE c.sensor_id=shared_behavior_observations.sensor_id AND c.state='active'),'')",
		"last_seen>now()-interval '25 minutes'",
	}
}

// sharedBehaviorTrafficSignalGate 返回列表流量视图与最新活跃定位共用的多信号/路由器判定条件。
func sharedBehaviorTrafficSignalGate(structured bool) string {
	if structured {
		return "signal_groups @> ARRAY['ieee1905_association']::text[] OR (signal_groups @> ARRAY['router_identity']::text[] AND (confirmation_basis='authenticated_router' OR router_assessment_id<>'')) OR signal_groups @> ARRAY['ttl_path','tls_stack']::text[] OR cardinality(signal_groups)>=2"
	}
	return "signal_groups @> ARRAY['ieee1905_association']::text[] OR (signal_groups @> ARRAY['router_identity']::text[] AND (observation ? 'authenticated_outlet' OR observation->'router'->>'assessment_id' <> '')) OR signal_groups @> ARRAY['ttl_path','tls_stack']::text[] OR cardinality(signal_groups)>=2"
}

func sharedBehaviorWhere(query SharedBehaviorQuery) (string, []any, error) {
	// 当前与流量视图的 window_end 与 last_seen 保持同步，显式补充 last_seen 窗口条件
	// 可直接命中 shared_behavior_structured_current_v2_idx 部分索引，避免扫描全量 current 行。
	clauses := sharedBehaviorActiveBaseClauses()
	if query.View != "" && query.View != "current" && query.View != "traffic" && query.View != "history" && query.View != "period" {
		return "", nil, fmt.Errorf("invalid shared behavior view")
	}
	structured := LoadRuntimeFlags().SharedBehaviorStructuredFilter
	if query.View == "traffic" {
		// 除 EasyMesh/1905 关联、路由器画像和 ttl_path+tls_stack 外，放开任意不少于 2 组独立信号的当前窗口进入流量视图。
		clauses[5] = "(" + sharedBehaviorTrafficSignalGate(structured) + ")"
	}
	if query.View == "" || query.View == "current" {
		if structured {
			clauses[5] = "(" + clauses[5] + " OR confirmation_basis='authenticated_router')"
		} else {
			clauses[5] = "(" + clauses[5] + " OR observation->>'confirmation_basis'='authenticated_router')"
		}
	}
	if query.View == "history" {
		var strong string
		if structured {
			clauses = []string{"NOT (current AND rule_version='" + sharedaccess.BehaviorRuleVersion + "' AND expires_at>now() AND window_end>now()-interval '20 minutes' AND window_end<=now() AND (signal_groups @> ARRAY['ieee1905_association']::text[] OR confirmation_basis='authenticated_router'))"}
			strong = `((status IN ('confirmed','candidate') AND coverage_state='verified' AND strong_anchor='ieee1905_association' AND device_lower_bound>=2 AND NOT has_conflicts) OR (status='confirmed' AND confirmation_basis='authenticated_router'))`
		} else {
			clauses = []string{"NOT (current AND rule_version='" + sharedaccess.BehaviorRuleVersion + "' AND expires_at>now() AND window_end>now()-interval '20 minutes' AND window_end<=now() AND (signal_groups @> ARRAY['ieee1905_association']::text[] OR COALESCE(observation->>'confirmation_basis','')='authenticated_router'))"}
			// Old scores and router projections do not prove downstream devices.
			// Filter by evidence before choosing the newest historical episode.
			strong = `(status IN ('confirmed','candidate') AND coverage_state='verified' AND COALESCE(observation->>'strong_anchor','') ='ieee1905_association' AND CASE WHEN observation->>'device_lower_bound' ~ '^[0-9]{1,9}$' THEN (observation->>'device_lower_bound')::int ELSE 0 END>=2 AND COALESCE(NULLIF(observation->'conflicts','null'::jsonb),'[]'::jsonb)='[]'::jsonb)`
			strong = "(" + strong + " OR (status='confirmed' AND COALESCE(observation->>'confirmation_basis','')='authenticated_router'))"
		}
		switch query.HistoryBasis {
		case "", "shared":
			// 显式限定非当前且状态为 confirmed/candidate，使 PostgreSQL 命中 shared_behavior_history_strong_idx 部分索引。
			clauses = append(clauses, "NOT current", "status IN ('confirmed','candidate')", strong)
		case "clues":
			clauses = append(clauses, "NOT "+strong)
		default:
			return "", nil, fmt.Errorf("invalid historical evidence basis")
		}
	} else if query.HistoryBasis != "" {
		return "", nil, fmt.Errorf("historical evidence basis requires history view")
	}
	args := []any{}
	add := func(clause string, value any) {
		args = append(args, value)
		clauses = append(clauses, fmt.Sprintf(clause, len(args)))
	}
	if query.View == "period" {
		if query.From.IsZero() || !query.To.After(query.From) || query.To.Sub(query.From) > 24*time.Hour {
			return "", nil, fmt.Errorf("invalid observation time range")
		}
		clauses = []string{"observation_id IN (SELECT f.observation_id FROM shared_access_findings f WHERE f.observed_at >= $1 AND f.observed_at < $2"}
		args = []any{query.From, query.To}
		pred, ok := findingFilter(query.Outcome)
		if !ok {
			return "", nil, fmt.Errorf("invalid finding outcome")
		}
		clauses[0] += " AND " + pred + ")"
		add("last_seen >= $%d", query.From)
		add("last_seen < $%d", query.To)
	}
	if value := strings.TrimSpace(query.Keyword); value != "" {
		args = append(args, value)
		placeholder := fmt.Sprintf("$%d", len(args))
		keyword := `observation_id ILIKE '%'||` + placeholder + `||'%' OR host(ip) ILIKE '%'||` + placeholder + `||'%' OR endpoint_id ILIKE '%'||` + placeholder + `||'%' OR observation->'router'->>'brand' ILIKE '%'||` + placeholder + `||'%' OR observation->'router'->>'model' ILIKE '%'||` + placeholder + `||'%'`
		if (query.View == "traffic" || query.View == "period") && query.SearchAccount {
			keyword += " OR observation->>'account_id'=" + placeholder
			if query.View == "period" {
				keyword += " OR (NOT current AND coalesce(observation->>'account_id','')='' AND EXISTS(SELECT 1 FROM shared_access_findings f WHERE f.observation_id=shared_behavior_observations.observation_id AND f.account_id=" + placeholder + "))"
			}
		}
		clauses = append(clauses, "("+keyword+")")
	}
	if value := strings.TrimSpace(query.IP); value != "" {
		if netIP := strings.TrimSpace(value); netIP != "" {
			add(`ip=$%d::inet`, netIP)
		}
	}
	if value := strings.TrimSpace(query.Status); value != "" {
		if value != "candidate" && value != "likely" && value != "confirmed" {
			return "", nil, fmt.Errorf("invalid shared behavior status")
		}
		add(`status=$%d`, value)
		if value == "confirmed" && query.View != "history" {
			if structured {
				clauses = append(clauses, "strong_anchor<>''")
			} else {
				clauses = append(clauses, "COALESCE(observation->>'strong_anchor','')<>''")
			}
		}
	}
	if value := strings.TrimSpace(query.CoverageState); value != "" {
		if value != "verified" && value != "partial" && value != "unknown" {
			return "", nil, fmt.Errorf("invalid coverage state")
		}
		add(`coverage_state=$%d`, value)
	}
	if query.ConfidenceMin != nil {
		if *query.ConfidenceMin < 0 || *query.ConfidenceMin > 100 {
			return "", nil, fmt.Errorf("invalid minimum confidence")
		}
		add(`confidence>=$%d`, *query.ConfidenceMin)
	}
	if query.ConfidenceMax != nil {
		if *query.ConfidenceMax < 0 || *query.ConfidenceMax > 100 {
			return "", nil, fmt.Errorf("invalid maximum confidence")
		}
		add(`confidence<=$%d`, *query.ConfidenceMax)
	}
	if query.RouterOnly {
		// 在服务端精确筛选路由器相关共享观测，避免前端仅过滤当前页导致的分页不准或假空页。
		clauses = append(clauses, `(confirmation_basis='authenticated_router' OR coalesce(router_assessment_id,'')<>'' OR coalesce(observation->'router'->>'status','')<>'' OR coalesce(observation->'router'->>'brand','')<>'' OR coalesce(observation->'router'->>'model','')<>'')`)
	}
	if _, _, sortErr := sharedBehaviorOrderExpr(query.Sort); sortErr != nil {
		return "", nil, sortErr
	}
	return "WHERE " + strings.Join(clauses, " AND "), args, nil
}

// sharedBehaviorOrderExpr 解析并校验共享行为列表的排序方式，返回 SQL ORDER BY 子句与规范化模式。
func sharedBehaviorOrderExpr(sort string) (orderExpr string, sortMode string, err error) {
	switch sort {
	case "", "last_seen":
		return "ORDER BY last_seen DESC,observation_id DESC", "last_seen", nil
	case "confidence", "confidence_desc":
		return "ORDER BY confidence DESC,last_seen DESC,observation_id DESC", "confidence_desc", nil
	case "confidence_asc":
		return "ORDER BY confidence ASC,last_seen DESC,observation_id DESC", "confidence_asc", nil
	default:
		return "", "", fmt.Errorf("invalid shared behavior sort")
	}
}

type SharedBehaviorReport struct {
	From                  time.Time `json:"from"`
	Outlets               int64     `json:"outlets"`
	Accounts              int64     `json:"accounts"`
	Unattributed          int64     `json:"unattributed"`
	CoverageGapOutlets    int64     `json:"coverage_gap_outlets"`
	MissingBindingOutlets int64     `json:"missing_binding_outlets"`
	MirrorMismatchOutlets int64     `json:"mirror_mismatch_outlets"`
	RouterPending         int64     `json:"router_pending"`
	Exempt                int64     `json:"exempt"`
	Router                int64     `json:"router"`
	Multiple              int64     `json:"multiple"`
	Cases                 int64     `json:"cases"`
	Actions               int64     `json:"actions"`

	AsOf          time.Time `json:"as_of"`
	PendingReview int64     `json:"pending_review"`
	Confirmed     int64     `json:"confirmed"`
}

func (s *DBStore) GetSharedBehaviorReport(ctx context.Context) (SharedBehaviorReport, error) {
	if s == nil || s.pg == nil {
		return SharedBehaviorReport{}, fmt.Errorf("shared behavior store unavailable")
	}
	return s.pg.GetSharedBehaviorReport(ctx)
}

func (s *PostgresStore) GetSharedBehaviorReport(ctx context.Context) (SharedBehaviorReport, error) {
	now := time.Now().UTC()
	return s.sharedFindingReport(ctx, now.Add(-20*time.Minute), now)
}

func (s *PostgresStore) ListSharedBehavior(ctx context.Context, query SharedBehaviorQuery) (SharedBehaviorPage, error) {
	if query.Limit <= 0 {
		query.Limit = 20
	}
	if query.Limit > 100 || query.Page < 0 {
		return SharedBehaviorPage{}, fmt.Errorf("invalid shared behavior pagination")
	}
	if query.Page > 0 && query.Cursor != "" {
		return SharedBehaviorPage{}, fmt.Errorf("invalid shared behavior pagination")
	}
	offset := 0
	if query.Page > 0 {
		if query.Page-1 > sharedBehaviorMaxPageOffset/query.Limit {
			return SharedBehaviorPage{}, fmt.Errorf("invalid shared behavior pagination")
		}
		offset = (query.Page - 1) * query.Limit
	}
	baseWhere, baseArgs, err := sharedBehaviorWhere(query)
	if err != nil {
		return SharedBehaviorPage{}, err
	}
	orderExpr, sortMode, err := sharedBehaviorOrderExpr(query.Sort)
	if err != nil {
		return SharedBehaviorPage{}, err
	}
	args := append([]any(nil), baseArgs...)
	var cursorClause string
	if query.Cursor != "" {
		cursor, cursorErr := decodeSharedBehaviorCursor(query.Cursor, sharedBehaviorCursorScope(query))
		if cursorErr != nil {
			return SharedBehaviorPage{}, cursorErr
		}
		switch sortMode {
		case "confidence_desc":
			args = append(args, cursor.Confidence, cursor.At, cursor.ID)
			cursorClause = fmt.Sprintf("(confidence,last_seen,observation_id)<($%d,$%d,$%d)", len(args)-2, len(args)-1, len(args))
		case "confidence_asc":
			confPos := len(args) + 1
			atPos := len(args) + 2
			idPos := len(args) + 3
			args = append(args, cursor.Confidence, cursor.At, cursor.ID)
			cursorClause = fmt.Sprintf("(confidence>$%d OR (confidence=$%d AND (last_seen,observation_id)<($%d,$%d)))", confPos, confPos, atPos, idPos)
		default:
			args = append(args, cursor.At, cursor.ID)
			cursorClause = fmt.Sprintf("(last_seen,observation_id)<($%d,$%d)", len(args)-1, len(args))
		}
	}
	var limitClause string
	if query.Page > 0 {
		args = append(args, query.Limit+1, offset)
		limitClause = fmt.Sprintf("LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	} else {
		args = append(args, query.Limit+1)
		limitClause = fmt.Sprintf("LIMIT $%d", len(args))
	}

	needFindingJoin := query.View == "traffic" || query.Status == "confirmed" || query.View == "period"
	// history 视图按评分排序时先按 (last_seen DESC, observation_id DESC) 索引切片最新 10000 条，再在切片内排序分页。
	useHistorySlice := query.View == "history" && sortMode != "last_seen"
	var sqlQuery string
	if query.Page > 0 {
		// 页码分页合并计数与取数为单次索引有序扫描（LIMIT 10001），避免先扫 count 再扫列表引发双倍 IO 延迟。
		matchedLimit := sharedBehaviorCountCap + 1
		if useHistorySlice && sharedBehaviorHistorySlice < matchedLimit {
			matchedLimit = sharedBehaviorHistorySlice
		}
		matchedCTE := fmt.Sprintf(
			`WITH matched AS (SELECT observation_id,observation,confidence,last_seen,current FROM shared_behavior_observations %s ORDER BY last_seen DESC,observation_id DESC LIMIT %d)`,
			baseWhere, matchedLimit,
		)
		pagedCTE := `,paged AS (SELECT observation_id,observation,confidence,last_seen,current FROM matched ` + orderExpr + ` ` + limitClause + `)`
		if needFindingJoin {
			sqlQuery = matchedCTE + pagedCTE + ` SELECT ` +
				strings.ReplaceAll(sharedFindingDocument, "shared_behavior_observations.observation_id", "paged.observation_id") +
				`,paged.last_seen,paged.observation_id,(SELECT count(*) FROM matched) FROM paged ` + orderExpr
		} else {
			sqlQuery = matchedCTE + pagedCTE + ` SELECT paged.observation,paged.last_seen,paged.observation_id,(SELECT count(*) FROM matched) FROM paged ` + orderExpr
		}
	} else if useHistorySlice {
		recentCTE := fmt.Sprintf(`WITH recent AS (SELECT observation_id,observation,confidence,last_seen,current FROM shared_behavior_observations %s ORDER BY last_seen DESC,observation_id DESC LIMIT %d)`, baseWhere, sharedBehaviorHistorySlice)
		outerWhere := ""
		if cursorClause != "" {
			outerWhere = " WHERE " + cursorClause
		}
		if needFindingJoin {
			sqlQuery = recentCTE + `,paged AS (SELECT observation_id,observation,confidence,last_seen,current FROM recent` + outerWhere + ` ` + orderExpr + ` ` + limitClause + `) SELECT ` +
				strings.ReplaceAll(sharedFindingDocument, "shared_behavior_observations.observation_id", "paged.observation_id") +
				`,last_seen,observation_id FROM paged ` + orderExpr
		} else {
			sqlQuery = recentCTE + ` SELECT observation,last_seen,observation_id FROM recent` + outerWhere + ` ` + orderExpr + ` ` + limitClause
		}
	} else {
		where := baseWhere
		if cursorClause != "" {
			where += " AND " + cursorClause
		}
		// 先按索引有序分页取出最多 Limit+1 行，再仅对本页结果关联案件/处置文档，避免扫描阶段逐行执行相关子查询。
		if needFindingJoin {
			sqlQuery = `WITH paged AS (SELECT observation_id,observation,confidence,last_seen,current FROM shared_behavior_observations ` + where + ` ` + orderExpr + ` ` + limitClause + `) SELECT ` +
				strings.ReplaceAll(sharedFindingDocument, "shared_behavior_observations.observation_id", "paged.observation_id") +
				`,last_seen,observation_id FROM paged ` + orderExpr
		} else {
			sqlQuery = `SELECT observation,last_seen,observation_id FROM shared_behavior_observations ` + where + ` ` + orderExpr + ` ` + limitClause
		}
	}
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return SharedBehaviorPage{}, err
	}
	defer rows.Close()
	page := SharedBehaviorPage{Items: []sharedaccess.BehaviorAssessment{}, Page: SharedBehaviorCursorPage{Limit: query.Limit}}
	var (
		totalCount     int
		totalCapped    bool
		rawTotalCount  int
		hasTotalFromDB bool
		lastConfidence int
		lastAt         time.Time
		lastID         string
	)
	for rows.Next() {
		var raw []byte
		var at time.Time
		var id string
		if query.Page > 0 {
			err = rows.Scan(&raw, &at, &id, &rawTotalCount)
			hasTotalFromDB = true
		} else {
			err = rows.Scan(&raw, &at, &id)
		}
		if err != nil {
			return page, err
		}
		if len(page.Items) == query.Limit {
			page.Page.HasMore = true
			break
		}
		var item sharedaccess.BehaviorAssessment
		if err = json.Unmarshal(raw, &item); err != nil {
			return page, err
		}
		if query.View != "period" {
			item.Current = query.View != "history"
		} else {
			item.Current = false
		}
		page.Items = append(page.Items, item)
		lastConfidence, lastAt, lastID = item.Confidence, at, id
	}
	if err = rows.Err(); err != nil {
		return page, err
	}
	if query.Page > 0 {
		if !hasTotalFromDB && query.Page > 1 {
			// 仅当页码超出可用数据集导致主查询返回 0 行时，按时间索引有序上限单独回填总条数。
			countSQL := fmt.Sprintf(`SELECT count(*) FROM (SELECT 1 FROM shared_behavior_observations %s ORDER BY last_seen DESC,observation_id DESC LIMIT %d) t`, baseWhere, sharedBehaviorCountCap+1)
			if err = s.db.QueryRowContext(ctx, countSQL, baseArgs...).Scan(&rawTotalCount); err != nil {
				return SharedBehaviorPage{}, err
			}
		}
		if rawTotalCount > sharedBehaviorCountCap {
			totalCount = sharedBehaviorCountCap
			totalCapped = true
		} else {
			totalCount = rawTotalCount
		}
		page.Page.Page = query.Page
		page.Page.Total = &totalCount
		page.Page.TotalCapped = &totalCapped
	}
	// 并发补充关联终端、处置动作摘要与在线展示账号，并设定 2 秒硬上限，避免附加信息拖慢列表主响应。
	if len(page.Items) > 0 {
		enrichCtx, cancelEnrich := context.WithTimeout(ctx, 2*time.Second)
		obsIDs := make([]string, len(page.Items))
		actIDs := make([]string, len(page.Items))
		for i := range page.Items {
			obsIDs[i] = page.Items[i].ObservationID
			actIDs[i] = page.Items[i].ActionID
		}
		var (
			wg        sync.WaitGroup
			summaries map[string]latestEnforcementSummary
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			s.enrichSharedBehaviorKnownDevices(enrichCtx, page.Items)
		}()
		go func() {
			defer wg.Done()
			summaries = loadLatestEnforcementByObservationIDs(enrichCtx, s.db, obsIDs, actIDs)
		}()
		if query.View != "history" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.enrichSharedBehaviorDisplayIdentity(enrichCtx, page.Items)
			}()
		}
		wg.Wait()
		cancelEnrich()
		applySummaryToSharedBehavior(page.Items, summaries)
	}
	if page.Page.HasMore && query.Page == 0 {
		cur := sharedBehaviorCursor{At: lastAt, ID: lastID, Scope: sharedBehaviorCursorScope(query)}
		if sortMode != "last_seen" {
			cur.Confidence = lastConfidence
		}
		raw, _ := json.Marshal(cur)
		next := base64.RawURLEncoding.EncodeToString(raw)
		page.Page.NextCursor = &next
	}
	return page, nil
}

// enrichSharedBehaviorKnownDevices 仅针对本页尚未填充 known_devices 的共享记录，
// 按出口 IP 单次走索引批量查询 endpoint_inventory_lookup，补齐当前已识别设备摘要。
func (s *PostgresStore) enrichSharedBehaviorKnownDevices(ctx context.Context, items []sharedaccess.BehaviorAssessment) {
	if s == nil || s.db == nil || len(items) == 0 {
		return
	}
	ipSet := make(map[string]struct{}, len(items))
	ips := make([]string, 0, len(items))
	for i := range items {
		if len(items[i].KnownDevices) > 0 {
			continue
		}
		ip := strings.TrimSpace(items[i].IP)
		if ip == "" {
			continue
		}
		if _, ok := ipSet[ip]; !ok {
			ipSet[ip] = struct{}{}
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT host(current_ip),
		       endpoint_id,
		       COALESCE(list_item->>'brand', ''),
		       COALESCE(NULLIF(list_item->>'model', ''), NULLIF(device_name, ''), ''),
		       COALESCE(list_item->>'os_family', ''),
		       COALESCE(list_item->>'device_type', ''),
		       COALESCE(last_seen, updated_at)
		FROM endpoint_inventory_lookup
		WHERE current_ip = ANY($1::inet[])
		ORDER BY last_seen DESC NULLS LAST, endpoint_id
	`, ips)
	if err != nil {
		return
	}
	defer rows.Close()
	byIP := make(map[string][]sharedaccess.KnownDevice, len(ips))
	for rows.Next() {
		var ip, endpointID, brand, model, osFamily, deviceType string
		var seen time.Time
		if scanErr := rows.Scan(&ip, &endpointID, &brand, &model, &osFamily, &deviceType, &seen); scanErr != nil {
			continue
		}
		if len(byIP[ip]) >= 8 {
			continue
		}
		if brand == "" && model == "" && osFamily == "" && deviceType == "" {
			continue
		}
		if strings.EqualFold(osFamily, "unknown") {
			osFamily = ""
		}
		if strings.EqualFold(deviceType, "unknown") {
			deviceType = ""
		}
		byIP[ip] = append(byIP[ip], sharedaccess.KnownDevice{
			IdentityID:   endpointID,
			Brand:        brand,
			Model:        model,
			OSFamily:     osFamily,
			DeviceType:   deviceType,
			Observations: 1,
			FirstSeen:    seen.UTC(),
			LastSeen:     seen.UTC(),
		})
	}
	for i := range items {
		if len(items[i].KnownDevices) > 0 {
			continue
		}
		matched := byIP[strings.TrimSpace(items[i].IP)]
		if len(matched) == 0 {
			continue
		}
		items[i].KnownDevices = matched
		if items[i].KnownDeviceCount < len(matched) {
			items[i].KnownDeviceCount = len(matched)
		}
	}
}

// enrichSharedBehaviorDisplayIdentity 针对活跃视图中尚无账号或终端标识的本页共享记录，
// 按 IP 批量读取当前在线认证快照的唯一账号与 MAC（仅用于界面展示与终端跳转，不改写判定结论或自动处置证据）。
func (s *PostgresStore) enrichSharedBehaviorDisplayIdentity(ctx context.Context, items []sharedaccess.BehaviorAssessment) {
	if s == nil || s.db == nil || len(items) == 0 {
		return
	}
	ipSet := make(map[string]struct{}, len(items))
	ips := make([]string, 0, len(items))
	for i := range items {
		if strings.TrimSpace(items[i].AccountID) != "" && strings.TrimSpace(items[i].EndpointID) != "" {
			continue
		}
		ip := strings.TrimSpace(items[i].IP)
		if ip == "" {
			continue
		}
		if _, ok := ipSet[ip]; !ok {
			ipSet[ip] = struct{}{}
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT ip, account_id, coalesce(document->>'mac', '')
		FROM account_identity_session_projection
		WHERE COALESCE(document->>'ended_at', '') = ''
		  AND ip = ANY($1::text[])
	`, ips)
	if err != nil {
		return
	}
	defer rows.Close()
	type displayBinding struct {
		account  string
		mac      string
		conflict bool
	}
	byIP := make(map[string]*displayBinding, len(ips))
	for rows.Next() {
		var ip, account, mac string
		if scanErr := rows.Scan(&ip, &account, &mac); scanErr != nil {
			continue
		}
		account = strings.TrimSpace(account)
		if account == "" {
			continue
		}
		entry, exists := byIP[ip]
		if !exists {
			byIP[ip] = &displayBinding{account: account, mac: strings.TrimSpace(mac)}
			continue
		}
		if entry.account != account {
			entry.conflict = true
		} else if entry.mac == "" && strings.TrimSpace(mac) != "" {
			entry.mac = strings.TrimSpace(mac)
		}
	}
	for i := range items {
		binding := byIP[strings.TrimSpace(items[i].IP)]
		if binding == nil || binding.conflict {
			continue
		}
		if strings.TrimSpace(items[i].AccountID) == "" {
			items[i].AccountID = binding.account
		}
		if strings.TrimSpace(items[i].EndpointID) == "" && binding.mac != "" {
			if hw, parseErr := net.ParseMAC(binding.mac); parseErr == nil && validUnicastMAC(hw.String()) {
				items[i].EndpointID = "mac:" + hw.String()
			}
		}
	}
}

func (s *PostgresStore) enrichSharedBehaviorEnforcement(ctx context.Context, items []sharedaccess.BehaviorAssessment) {
	if s == nil || s.db == nil || len(items) == 0 {
		return
	}
	obsIDs := make([]string, len(items))
	actIDs := make([]string, len(items))
	for i := range items {
		obsIDs[i] = items[i].ObservationID
		actIDs[i] = items[i].ActionID
	}
	summaries := loadLatestEnforcementByObservationIDs(ctx, s.db, obsIDs, actIDs)
	applySummaryToSharedBehavior(items, summaries)
}

// findLatestActiveSharedObservationID 按共享范围与 IP 检索当前仍处于活跃窗口的最新 observation_id。
func (s *PostgresStore) findLatestActiveSharedObservationID(ctx context.Context, sensorID, campusID, accessDomain, ip string) string {
	if s == nil || s.db == nil || strings.TrimSpace(sensorID) == "" || strings.TrimSpace(ip) == "" {
		return ""
	}
	clauses := sharedBehaviorActiveBaseClauses()
	clauses[5] = "(" + sharedBehaviorTrafficSignalGate(LoadRuntimeFlags().SharedBehaviorStructuredFilter) + ")"
	clauses = append(clauses, "sensor_id=$1", "campus_id=$2", "access_domain=$3", "ip=$4::inet")
	query := "SELECT observation_id FROM shared_behavior_observations WHERE " +
		strings.Join(clauses, " AND ") +
		" ORDER BY last_seen DESC,observation_id DESC LIMIT 1"
	var latestID string
	if err := s.db.QueryRowContext(ctx, query, sensorID, campusID, accessDomain, ip).Scan(&latestID); err != nil {
		return ""
	}
	return latestID
}

func (s *PostgresStore) GetSharedBehavior(ctx context.Context, id string) (SharedBehaviorDetail, bool, error) {
	var raw []byte
	var sensorID, campusID, accessDomain, ip string
	var current bool
	var windowStart, windowEnd, expires time.Time
	if err := s.db.QueryRowContext(ctx, `SELECT `+sharedFindingDocument+`,sensor_id,campus_id,access_domain,host(ip),
 current AND generation_id=COALESCE((SELECT min(cancel_id) FROM stream_shared_source_cutovers c WHERE c.sensor_id=shared_behavior_observations.sensor_id AND c.state='active'),''),
 window_start,window_end,expires_at FROM shared_behavior_observations WHERE observation_id=$1`, id).Scan(&raw, &sensorID, &campusID, &accessDomain, &ip, &current, &windowStart, &windowEnd, &expires); err != nil {
		if err == sql.ErrNoRows {
			return SharedBehaviorDetail{}, false, nil
		}
		return SharedBehaviorDetail{}, false, err
	}
	var result SharedBehaviorDetail
	if err := json.Unmarshal(raw, &result.BehaviorAssessment); err != nil {
		return SharedBehaviorDetail{}, false, err
	}
	one := []sharedaccess.BehaviorAssessment{result.BehaviorAssessment}
	s.enrichSharedBehaviorKnownDevices(ctx, one)
	result.BehaviorAssessment = one[0]
	result.WindowStart, result.WindowEnd, result.ExpiresAt = windowStart.UTC(), windowEnd.UTC(), expires.UTC()
	now := time.Now().UTC()
	trafficEvidence := slices.Contains(result.SignalGroups, "router_identity") && (result.ConfirmationBasis == sharedaccess.AuthenticatedRouter || len(result.OutletEvidence) > 0 || result.Router.AssessmentID != "") || slices.Contains(result.SignalGroups, "ttl_path") && slices.Contains(result.SignalGroups, "tls_stack") || len(result.SignalGroups) >= 2
	result.Current = (slices.Contains(result.SignalGroups, "ieee1905_association") || trafficEvidence) && current && result.RuleVersion == sharedaccess.BehaviorRuleVersion && expires.After(now) && windowEnd.After(now.Add(-20*time.Minute)) && !windowEnd.After(now)
	if result.Current {
		one := []sharedaccess.BehaviorAssessment{result.BehaviorAssessment}
		s.enrichSharedBehaviorDisplayIdentity(ctx, one)
		result.BehaviorAssessment = one[0]
	}
	rows, err := s.db.QueryContext(ctx, `SELECT h.status,h.confidence,array_to_json(h.signal_groups),h.coverage_state,h.rule_version,h.observed_at,h.created_at
FROM shared_behavior_observation_history h
JOIN shared_behavior_observations o ON o.observation_id=h.observation_id
WHERE o.sensor_id=$1 AND o.campus_id=$2 AND o.access_domain=$3 AND o.ip=$4::inet
ORDER BY h.observed_at DESC,h.history_id DESC LIMIT 200`, sensorID, campusID, accessDomain, ip)
	if err != nil {
		return SharedBehaviorDetail{}, false, err
	}
	defer rows.Close()
	result.History = []SharedBehaviorHistory{}
	for rows.Next() {
		var item SharedBehaviorHistory
		var signalGroups []byte
		if err = rows.Scan(&item.Status, &item.Confidence, &signalGroups, &item.CoverageState, &item.RuleVersion, &item.ObservedAt, &item.CreatedAt); err != nil {
			return SharedBehaviorDetail{}, false, err
		}
		if err = json.Unmarshal(signalGroups, &item.SignalGroups); err != nil {
			return SharedBehaviorDetail{}, false, err
		}
		result.History = append(result.History, item)
	}
	if histErr := rows.Err(); histErr != nil {
		return SharedBehaviorDetail{}, false, histErr
	}
	if !result.Current && sensorID != "" && ip != "" {
		if latestID := s.findLatestActiveSharedObservationID(ctx, sensorID, campusID, accessDomain, ip); latestID != "" && latestID != result.ObservationID {
			result.LatestActiveObservationID = latestID
		}
	}
	enriched := []sharedaccess.BehaviorAssessment{result.BehaviorAssessment}
	s.enrichSharedBehaviorEnforcement(ctx, enriched)
	result.BehaviorAssessment = enriched[0]
	return result, true, nil
}

func (s *DBStore) ListSharedBehavior(ctx context.Context, query SharedBehaviorQuery) (SharedBehaviorPage, error) {
	return s.pg.ListSharedBehavior(ctx, query)
}

func (s *DBStore) GetSharedBehavior(ctx context.Context, id string) (SharedBehaviorDetail, bool, error) {
	item, found, err := s.pg.GetSharedBehavior(ctx, id)
	if err != nil || found || !SharedObservationEnabled() {
		return item, found, err
	}
	item, found, err = s.archivedSharedBehavior(ctx, id)
	if err == nil && found && !item.Current && item.SensorID != "" && item.IP != "" && s.pg != nil {
		if latestID := s.pg.findLatestActiveSharedObservationID(ctx, item.SensorID, item.CampusID, item.AccessDomain, item.IP); latestID != "" && latestID != item.ObservationID {
			item.LatestActiveObservationID = latestID
		}
	}
	return item, found, err
}
