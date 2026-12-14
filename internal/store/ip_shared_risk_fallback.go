package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/risk"
)

// IPSharedRiskFallbackReader 在旧 risk_snapshots 表无记录时，按最新共享行为观测或有效路由评估回退构建只读风险摘要。
type IPSharedRiskFallbackReader interface {
	GetIPSharedRiskFallback(ctx context.Context, ip string) (risk.Snapshot, bool, error)
}

// IPDeviceInventoryFallbackReader 在旧 device_inventory_current 表无记录时，从认证在线快照或终端台账回退构建 IP 维度终端识别。
type IPDeviceInventoryFallbackReader interface {
	GetIPDeviceInventoryFallback(ctx context.Context, ip string, window string) (IPDeviceInventory, bool, error)
}

// IPEvidenceFallbackReader 在旧 evidence 表无记录时，从 shared_behavior_observations 与 router_evidence_facts 回退构建证据时间线。
type IPEvidenceFallbackReader interface {
	GetIPEvidenceFallback(ctx context.Context, ip string, limit int) ([]evidence.Evidence, error)
}

// GetIPSharedRiskFallback 转发到 PostgresStore 实现。
func (s *DBStore) GetIPSharedRiskFallback(ctx context.Context, ip string) (risk.Snapshot, bool, error) {
	if s == nil || s.pg == nil {
		return risk.Snapshot{}, false, nil
	}
	return s.pg.GetIPSharedRiskFallback(ctx, ip)
}

// GetIPDeviceInventoryFallback 转发到 PostgresStore 实现。
func (s *DBStore) GetIPDeviceInventoryFallback(ctx context.Context, ip string, window string) (IPDeviceInventory, bool, error) {
	if s == nil || s.pg == nil {
		return IPDeviceInventory{}, false, nil
	}
	return s.pg.GetIPDeviceInventoryFallback(ctx, ip, window)
}

// GetIPEvidenceFallback 转发到 PostgresStore 实现。
func (s *DBStore) GetIPEvidenceFallback(ctx context.Context, ip string, limit int) ([]evidence.Evidence, error) {
	if s == nil || s.pg == nil {
		return nil, nil
	}
	return s.pg.GetIPEvidenceFallback(ctx, ip, limit)
}

type sharedBehaviorObservationDoc struct {
	Reasons  []string `json:"reasons"`
	EventIDs []string `json:"event_ids"`
	Router   *struct {
		Role             string `json:"role"`
		Brand            string `json:"brand"`
		Model            string `json:"model"`
		Status           string `json:"status"`
		RoleSource       string `json:"role_source"`
		RoleRule         string `json:"role_rule"`
		RoleEvidenceID   string `json:"role_evidence_id"`
		RoleValueExcerpt string `json:"role_value_excerpt"`
		AssessmentID     string `json:"assessment_id"`
	} `json:"router"`
}

// GetIPSharedRiskFallback 优先读取该 IP 实时或近 24 小时内的 shared_behavior_observations，
// 其次回退到已预热的认证在线 IP 快照（例如挂接路由器），确保 IP 详情页与认证在线 IP 列表完全一致。
func (s *PostgresStore) GetIPSharedRiskFallback(ctx context.Context, ip string) (risk.Snapshot, bool, error) {
	cleanIP := strings.TrimSpace(ip)
	if cleanIP == "" || s == nil || s.db == nil {
		return risk.Snapshot{}, false, nil
	}
	db := s.queryDB(ctx)
	if db == nil {
		return risk.Snapshot{}, false, nil
	}

	var (
		observationID     string
		status            string
		confidence        int
		confirmationBasis string
		signalGroupsJSON  []byte
		deviceLowerBound  int
		lastSeen          time.Time
		current           bool
		rawObs            []byte
	)
	err := db.QueryRowContext(ctx, `SELECT
 observation_id,
 status,
 confidence,
 COALESCE(confirmation_basis, ''),
 COALESCE(array_to_json(signal_groups), '[]'::json),
 COALESCE(device_lower_bound, 0),
 last_seen,
 current,
 observation
FROM shared_behavior_observations
WHERE ip = $1::inet
  AND (current = true OR last_seen >= now() - interval '24 hours')
ORDER BY current DESC, last_seen DESC
LIMIT 1`, cleanIP).Scan(
		&observationID,
		&status,
		&confidence,
		&confirmationBasis,
		&signalGroupsJSON,
		&deviceLowerBound,
		&lastSeen,
		&current,
		&rawObs,
	)
	if err == nil {
		var groups []string
		if len(signalGroupsJSON) > 0 {
			_ = json.Unmarshal(signalGroupsJSON, &groups)
		}
		var doc sharedBehaviorObservationDoc
		if len(rawObs) > 0 {
			_ = json.Unmarshal(rawObs, &doc)
		}
		snap := buildSharedBehaviorRiskSnapshot(cleanIP, observationID, status, confidence, confirmationBasis, groups, deviceLowerBound, lastSeen, current, doc)
		return snap, true, nil
	}
	if err != nil && err != sql.ErrNoRows {
		// 观测表查询失败时不阻断页面，尝试内存快照回退。
		_ = err
	}

	// 回退检查已预热的认证在线 IP 快照（覆盖仅有有效路由器评估或 24h 发现记录的场景）。
	s.onlineAccounts.mu.Lock()
	snapCache := s.onlineAccounts.snapshot
	s.onlineAccounts.mu.Unlock()
	if snapCache != nil {
		for _, item := range snapCache.ips {
			if item.IP != cleanIP {
				continue
			}
			if item.RiskStatus == "" || item.RiskStatus == "normal" {
				continue
			}
			return buildOnlineIPRiskSnapshot(item), true, nil
		}
	}

	return risk.Snapshot{}, false, nil
}

// GetIPDeviceInventoryFallback 当旧版 device_inventory_current 无记录时，
// 优先从已预热的认证在线 IP 快照读取，其次按 current_ip 查 endpoint_inventory_lookup 构建 IP 维度终端识别。
func (s *PostgresStore) GetIPDeviceInventoryFallback(ctx context.Context, ip string, window string) (IPDeviceInventory, bool, error) {
	cleanIP := strings.TrimSpace(ip)
	if cleanIP == "" || s == nil {
		return IPDeviceInventory{}, false, nil
	}
	if window == "" {
		window = "24h"
	}

	// 1. 优先命中已预热的认证在线 IP 内存快照（含路由协议置信度抬升与共享状态）。
	s.onlineAccounts.mu.Lock()
	snapCache := s.onlineAccounts.snapshot
	s.onlineAccounts.mu.Unlock()
	if snapCache != nil {
		var matched []OnlineIPItem
		for _, item := range snapCache.ips {
			if item.IP == cleanIP {
				matched = append(matched, item)
			}
		}
		if len(matched) > 0 {
			return buildOnlineIPDeviceInventory(cleanIP, window, matched), true, nil
		}
	}

	// 2. 非当前在线 IP 回退按 current_ip 查 endpoint_inventory_lookup（命中索引）。
	db := s.queryDB(ctx)
	if db == nil {
		return IPDeviceInventory{}, false, nil
	}
	rows, err := db.QueryContext(ctx, `SELECT
 i.endpoint_id,
 COALESCE(i.list_item->>'primary_mac', ''),
 COALESCE(i.list_item->>'current_account', ''),
 COALESCE(i.device_role, ''),
 COALESCE(i.filter_brand, ''),
 COALESCE(i.list_item->>'brand', ''),
 COALESCE(i.list_item->>'model', ''),
 COALESCE(i.filter_os_family, ''),
 COALESCE(i.device_name, ''),
 COALESCE(i.confidence_score, 0),
 i.last_seen
FROM endpoint_inventory_lookup i
WHERE i.current_ip = $1::inet
ORDER BY i.last_seen DESC NULLS LAST
LIMIT 5`, cleanIP)
	if err != nil {
		return IPDeviceInventory{}, false, nil
	}
	defer rows.Close()

	var fallbackItems []OnlineIPItem
	for rows.Next() {
		var (
			epID, mac, acct, role, fBrand, rawBrand, model, fOS, devName string
			conf                                                         float64
			lastSeen                                                     sql.NullTime
		)
		if scanErr := rows.Scan(&epID, &mac, &acct, &role, &fBrand, &rawBrand, &model, &fOS, &devName, &conf, &lastSeen); scanErr != nil {
			break
		}
		item := OnlineIPItem{
			IP:              cleanIP,
			AccountID:       strings.TrimSpace(acct),
			EndpointID:      strings.TrimSpace(epID),
			MAC:             strings.TrimSpace(mac),
			DeviceType:      strings.ToLower(strings.TrimSpace(role)),
			Brand:           firstNonEmpty(cleanOnlineDisplayValue(fBrand), cleanOnlineDisplayValue(rawBrand)),
			Model:           cleanOnlineDisplayValue(model),
			OSFamily:        cleanOnlineDisplayValue(fOS),
			DeviceName:      cleanOnlineDisplayValue(devName),
			ConfidenceScore: conf,
		}
		if lastSeen.Valid {
			item.LastSeen = lastSeen.Time.UTC().Format(time.RFC3339)
		}
		fallbackItems = append(fallbackItems, item)
	}
	if len(fallbackItems) == 0 {
		return IPDeviceInventory{}, false, nil
	}
	return buildOnlineIPDeviceInventory(cleanIP, window, fallbackItems), true, nil
}

// GetIPEvidenceFallback 当旧版 evidence 表为空时，从 shared_behavior_observations 与 router_evidence_facts
// 组装该 IP 真实的共享上网与路由器协议证据时间线。
func (s *PostgresStore) GetIPEvidenceFallback(ctx context.Context, ip string, limit int) ([]evidence.Evidence, error) {
	cleanIP := strings.TrimSpace(ip)
	if cleanIP == "" || s == nil || s.db == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	db := s.queryDB(ctx)
	if db == nil {
		return nil, nil
	}

	out := make([]evidence.Evidence, 0, min(limit, 12))
	assessmentIDs := make([]string, 0, 4)
	seenAssessment := map[string]struct{}{}
	addAssessment := func(id string) {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			return
		}
		if _, ok := seenAssessment[trimmed]; ok {
			return
		}
		seenAssessment[trimmed] = struct{}{}
		assessmentIDs = append(assessmentIDs, trimmed)
	}

	// 1. 读取该 IP 最近的共享行为观测记录（命中 shared_behavior_observations_ip 索引）。
	obsLimit := min(limit, 8)
	rows, err := db.QueryContext(ctx, `SELECT
 observation_id,
 status,
 confidence,
 COALESCE(confirmation_basis, ''),
 COALESCE(array_to_json(signal_groups), '[]'::json),
 last_seen,
 current,
 observation
FROM shared_behavior_observations
WHERE ip = $1::inet
ORDER BY current DESC, last_seen DESC
LIMIT $2`, cleanIP, obsLimit)
	if err == nil {
		for rows.Next() {
			var (
				obsID, status, basis string
				confidence           int
				groupsJSON, rawObs   []byte
				lastSeen             time.Time
				current              bool
			)
			if scanErr := rows.Scan(&obsID, &status, &confidence, &basis, &groupsJSON, &lastSeen, &current, &rawObs); scanErr != nil {
				break
			}
			var groups []string
			if len(groupsJSON) > 0 {
				_ = json.Unmarshal(groupsJSON, &groups)
			}
			var doc sharedBehaviorObservationDoc
			if len(rawObs) > 0 {
				_ = json.Unmarshal(rawObs, &doc)
			}
			if doc.Router != nil {
				addAssessment(doc.Router.AssessmentID)
			}
			out = append(out, buildSharedBehaviorEvidence(cleanIP, obsID, status, confidence, basis, groups, lastSeen, current, doc))
		}
		rows.Close()
	}

	// 2. 若观测中未携带 router assessment_id，尝试按 IP 或在线 MAC 查找有效路由器评估。
	if len(assessmentIDs) == 0 {
		var macHex string
		s.onlineAccounts.mu.Lock()
		if s.onlineAccounts.snapshot != nil {
			for _, item := range s.onlineAccounts.snapshot.ips {
				if item.IP == cleanIP && item.MAC != "" {
					macHex = normalizeOnlineMAC(item.MAC)
					break
				}
			}
		}
		s.onlineAccounts.mu.Unlock()
		if macHex != "" {
			var aid string
			if qErr := db.QueryRowContext(ctx, `SELECT assessment_id
FROM router_assessments
WHERE mac <> ''
  AND regexp_replace(lower(mac), '[^0-9a-f]', '', 'g') = $1
  AND expires_at > now()
  AND NOT brand_reference_only
  AND NOT infrastructure
  AND NOT ambiguous
ORDER BY status_rank DESC, confidence DESC, last_seen DESC
LIMIT 1`, macHex).Scan(&aid); qErr == nil {
				addAssessment(aid)
			}
		}
	}

	// 3. 补齐路由器协议明细证据（router_evidence_facts）。
	if len(assessmentIDs) > 0 && len(out) < limit {
		factLimit := min(limit-len(out), 6)
		factRows, fErr := db.QueryContext(ctx, `SELECT data, last_seen
FROM router_evidence_facts
WHERE assessment_id = ANY($1::text[])
  AND expires_at > now()
  AND conflict = false
  AND exclusion = false
ORDER BY last_seen DESC, evidence_id ASC
LIMIT $2`, assessmentIDs, factLimit)
		if fErr == nil {
			for factRows.Next() {
				var raw []byte
				var lastSeen time.Time
				if scanErr := factRows.Scan(&raw, &lastSeen); scanErr != nil {
					break
				}
				var fact evidence.RouterEvidence
				if jsonErr := json.Unmarshal(raw, &fact); jsonErr != nil {
					continue
				}
				out = append(out, buildRouterFactEvidence(cleanIP, fact, lastSeen))
			}
			factRows.Close()
		}
	}

	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func onlineDeviceTypeChinese(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "router":
		return "路由器"
	case "access_point", "ap":
		return "无线接入点"
	case "mobile", "phone":
		return "手机"
	case "laptop":
		return "笔记本"
	case "desktop", "pc":
		return "台式机"
	case "tablet":
		return "平板"
	case "iot":
		return "物联网终端"
	default:
		return ""
	}
}

func buildOnlineIPDeviceInventory(ip string, window string, items []OnlineIPItem) IPDeviceInventory {
	devices := make([]ObservedDevice, 0, len(items))
	allSignals := make([]DeviceSignal, 0, len(items)*3)
	maxConf := 0.0
	latestSeen := ""
	seenDev := map[string]struct{}{}

	for idx, item := range items {
		devID := firstNonEmpty(item.EndpointID, func() string {
			if item.MAC != "" {
				return "mac:" + strings.ToLower(item.MAC)
			}
			return fmt.Sprintf("ip:%s:%d", ip, idx)
		}())
		if _, dup := seenDev[devID]; dup {
			continue
		}
		seenDev[devID] = struct{}{}

		observedAt := firstNonEmpty(item.LastSeen, item.LastConfirmedAt, item.StartedAt)
		if observedAt > latestSeen {
			latestSeen = observedAt
		}
		if item.ConfidenceScore > maxConf {
			maxConf = item.ConfidenceScore
		}

		signals := make([]DeviceSignal, 0, 4)
		strongCount := 0
		mediumCount := 0
		addSig := func(sig DeviceSignal) {
			signals = append(signals, sig)
			allSignals = append(allSignals, sig)
			switch sig.Strength {
			case "strong":
				strongCount++
			case "medium":
				mediumCount++
			}
		}

		if item.AccountID != "" {
			addSig(DeviceSignal{
				SignalID:        fmt.Sprintf("%s:acct:%s", devID, item.AccountID),
				IP:              ip,
				Source:          "auth_session",
				Kind:            "认证账号",
				Value:           item.AccountID,
				NormalizedValue: strings.ToLower(item.AccountID),
				Strength:        "strong",
				Confidence:      0.99,
				Weight:          100,
				AccountID:       item.AccountID,
				EndpointID:      item.EndpointID,
				LastSeen:        firstNonEmpty(item.LastConfirmedAt, item.StartedAt),
				EventIDs:        []string{},
			})
		}
		if item.MAC != "" {
			addSig(DeviceSignal{
				SignalID:        fmt.Sprintf("%s:mac:%s", devID, normalizeOnlineMAC(item.MAC)),
				IP:              ip,
				Source:          "auth_session",
				Kind:            "MAC",
				Value:           item.MAC,
				NormalizedValue: normalizeOnlineMAC(item.MAC),
				Strength:        "strong",
				Confidence:      0.99,
				Weight:          100,
				AccountID:       item.AccountID,
				EndpointID:      item.EndpointID,
				LastSeen:        observedAt,
				EventIDs:        []string{},
			})
		}
		if item.IsRouter {
			routerVal := strings.TrimSpace(strings.Join(filterNonEmptyStrings(
				"路由器",
				cleanOnlineDisplayValue(item.RouterBrand),
				cleanOnlineDisplayValue(item.RouterModel),
			), " "))
			addSig(DeviceSignal{
				SignalID:        fmt.Sprintf("%s:router", devID),
				IP:              ip,
				Source:          "router_protocol",
				Kind:            "路由协议识别",
				Value:           routerVal,
				NormalizedValue: strings.ToLower(routerVal),
				Strength:        "strong",
				Confidence:      max(item.ConfidenceScore, 0.85),
				Weight:          95,
				AccountID:       item.AccountID,
				EndpointID:      item.EndpointID,
				LastSeen:        firstNonEmpty(item.LastFindingAt, observedAt),
				EventIDs:        []string{},
			})
		}
		if item.VLAN != "" || item.NASIP != "" {
			accessVal := strings.Join(filterNonEmptyStrings(
				func() string {
					if item.VLAN != "" {
						return "VLAN " + item.VLAN
					}
					return ""
				}(),
				item.NASIP,
			), " · ")
			addSig(DeviceSignal{
				SignalID:        fmt.Sprintf("%s:access", devID),
				IP:              ip,
				Source:          "auth_session",
				Kind:            "接入位置",
				Value:           accessVal,
				NormalizedValue: strings.ToLower(accessVal),
				Strength:        "medium",
				Confidence:      0.9,
				Weight:          70,
				AccountID:       item.AccountID,
				EndpointID:      item.EndpointID,
				LastSeen:        firstNonEmpty(item.LastConfirmedAt, item.StartedAt),
				EventIDs:        []string{},
			})
		}

		typeCN := onlineDeviceTypeChinese(item.DeviceType)
		hw := strings.Join(filterNonEmptyStrings(
			cleanOnlineDisplayValue(item.Brand),
			cleanOnlineDisplayValue(item.Model),
		), " ")
		label := strings.TrimSpace(strings.Join(filterNonEmptyStrings(typeCN, hw), " "))
		if label == "" {
			if item.DeviceName != "" {
				label = item.DeviceName
			} else if item.MAC != "" {
				label = "认证终端 " + item.MAC
			} else {
				label = "认证在线终端"
			}
		}

		summaryParts := filterNonEmptyStrings(
			func() string {
				if item.AccountID != "" {
					return "绑定账号 " + item.AccountID
				}
				return ""
			}(),
			func() string {
				if item.MAC != "" {
					return "MAC " + item.MAC
				}
				return ""
			}(),
			item.RiskReason,
		)
		devSummary := strings.Join(summaryParts, " · ")
		if devSummary == "" {
			devSummary = "来自当前认证在线会话与终端画像融合"
		}

		devices = append(devices, ObservedDevice{
			DeviceID:          devID,
			IP:                ip,
			Label:             label,
			Brand:             cleanOnlineDisplayValue(item.Brand),
			OSFamily:          cleanOnlineDisplayValue(item.OSFamily),
			DeviceType:        item.DeviceType,
			AccountID:         item.AccountID,
			EndpointID:        item.EndpointID,
			AccessID:          item.VLAN,
			Model:             cleanOnlineDisplayValue(item.Model),
			Confidence:        item.ConfidenceScore,
			SignalCount:       len(signals),
			StrongSignalCount: strongCount,
			MediumSignalCount: mediumCount,
			WeakSignalCount:   0,
			Signals:           signals,
			Fingerprints:      []string{},
			FirstSeen:         item.StartedAt,
			LastSeen:          observedAt,
			Summary:           devSummary,
		})
	}

	status := "single_candidate"
	if len(devices) > 1 {
		status = "multi_candidate"
	}
	invSummary := ""
	if len(devices) == 1 {
		invSummary = fmt.Sprintf("当前认证在线终端：%s（%s）", devices[0].Label, devices[0].Summary)
	} else {
		invSummary = fmt.Sprintf("当前该 IP 关联 %d 台认证在线终端，请核对下方终端档案与信号明细", len(devices))
	}

	return IPDeviceInventory{
		IP:                   ip,
		Window:               window,
		SuspectedDeviceCount: len(devices),
		Confidence:           maxConf,
		Status:               status,
		Summary:              invSummary,
		Devices:              devices,
		Signals:              allSignals,
		Conflicts:            []DeviceConflict{},
		LastSeen:             latestSeen,
	}
}

func buildSharedBehaviorEvidence(
	ip string,
	observationID string,
	status string,
	confidence int,
	confirmationBasis string,
	signalGroups []string,
	lastSeen time.Time,
	current bool,
	doc sharedBehaviorObservationDoc,
) evidence.Evidence {
	score := max(0, min(100, confidence))
	severity := "medium"
	if strings.EqualFold(status, "confirmed") {
		severity = "high"
	} else if strings.EqualFold(status, "exempt") {
		severity = "low"
	}

	evType := "shared_access_observation"
	if strings.EqualFold(confirmationBasis, "authenticated_router") {
		evType = "router_shared_access"
	}

	var reasonParts []string
	for _, r := range doc.Reasons {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			reasonParts = append(reasonParts, trimmed)
		}
	}
	if doc.Router != nil {
		hw := strings.Join(filterNonEmptyStrings(
			cleanOnlineDisplayValue(doc.Router.Brand),
			cleanOnlineDisplayValue(doc.Router.Model),
		), " ")
		src := routerSourceDisplayLabel(doc.Router.RoleSource)
		var detail []string
		if hw != "" {
			detail = append(detail, "路由器 "+hw)
		}
		if src != "" {
			detail = append(detail, "来源 "+src)
		}
		if len(detail) > 0 {
			reasonParts = append(reasonParts, "（"+strings.Join(detail, "，")+"）")
		}
	}
	reason := strings.TrimSpace(strings.Join(reasonParts, " "))
	if reason == "" {
		if strings.EqualFold(status, "confirmed") {
			reason = "确认该 IP 存在共享上网行为"
		} else {
			reason = "观测到该 IP 存在疑似共享上网行为"
		}
	}

	samples := make([]string, 0, 4)
	if doc.Router != nil {
		if rule := strings.TrimSpace(doc.Router.RoleRule); rule != "" {
			samples = append(samples, "规则: "+rule)
		}
		if excerpt := strings.TrimSpace(doc.Router.RoleValueExcerpt); excerpt != "" {
			samples = append(samples, excerpt)
		}
	}
	for _, grp := range signalGroups {
		if trimmed := strings.TrimSpace(grp); trimmed != "" && len(samples) < 4 {
			samples = append(samples, "信号组: "+trimmed)
		}
	}

	window := "24h"
	if current {
		window = "current"
	}
	createdAt := ""
	if !lastSeen.IsZero() {
		createdAt = lastSeen.UTC().Format(time.RFC3339Nano)
	}

	return evidence.Evidence{
		EvidenceID: observationID,
		IP:         ip,
		Type:       evType,
		Window:     window,
		Score:      score,
		Confidence: float64(score) / 100.0,
		Severity:   severity,
		Reason:     reason,
		Samples:    samples,
		CreatedAt:  createdAt,
	}
}

func buildRouterFactEvidence(ip string, fact evidence.RouterEvidence, lastSeen time.Time) evidence.Evidence {
	score := max(0, min(100, fact.Score))
	if score == 0 {
		score = 70
	}
	severity := "medium"
	if strings.EqualFold(fact.Strength, "strong") || score >= 85 {
		severity = "high"
	}
	src := routerSourceDisplayLabel(firstNonEmpty(fact.Source, fact.SourceFamily))
	hw := strings.Join(filterNonEmptyStrings(
		cleanOnlineDisplayValue(fact.Brand),
		cleanOnlineDisplayValue(fact.Model),
	), " ")
	reason := strings.TrimSpace(fact.Explanation)
	if reason == "" {
		reason = strings.TrimSpace(strings.Join(filterNonEmptyStrings(
			func() string {
				if src != "" {
					return "协议来源 " + src
				}
				return "路由器协议证据"
			}(),
			hw,
		), " · "))
	}

	samples := make([]string, 0, 3)
	if rule := strings.TrimSpace(fact.RuleID); rule != "" {
		samples = append(samples, "规则: "+rule)
	}
	if raw := strings.TrimSpace(fact.RawValue); raw != "" {
		samples = append(samples, raw)
	}
	if hw != "" && len(samples) < 3 {
		samples = append(samples, "识别品牌: "+hw)
	}

	createdAt := ""
	if !lastSeen.IsZero() {
		createdAt = lastSeen.UTC().Format(time.RFC3339Nano)
	}
	evID := strings.TrimSpace(fact.EvidenceID)
	if evID == "" {
		evID = fmt.Sprintf("router-fact-%s-%d", fact.RuleID, lastSeen.Unix())
	}

	return evidence.Evidence{
		EvidenceID: evID,
		IP:         ip,
		Type:       "router_protocol_fact",
		Window:     "active",
		Score:      score,
		Confidence: float64(score) / 100.0,
		Severity:   severity,
		Reason:     reason,
		Samples:    samples,
		CreatedAt:  createdAt,
	}
}

func routerSourceDisplayLabel(source string) string {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "ssdp", "upnp":
		return "SSDP/UPnP"
	case "http_management", "http":
		return "管理页指纹"
	case "snmp":
		return "SNMP"
	case "lldp":
		return "LLDP"
	case "cdp":
		return "CDP"
	case "mdns":
		return "mDNS"
	case "ieee1905":
		return "IEEE 1905"
	default:
		return strings.TrimSpace(source)
	}
}

func buildSharedBehaviorRiskSnapshot(
	ip string,
	observationID string,
	status string,
	confidence int,
	confirmationBasis string,
	signalGroups []string,
	deviceLowerBound int,
	lastSeen time.Time,
	current bool,
	doc sharedBehaviorObservationDoc,
) risk.Snapshot {
	score := max(0, min(100, confidence))
	conf := float64(score) / 100.0
	level := "suspicious"
	recommended := "shadow_watch"
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "confirmed":
		level = "high"
		recommended = "shadow_manual_review"
	case "exempt":
		level = "normal"
		recommended = "record"
	}

	detectionBasis := "behavioral_only"
	if strings.EqualFold(confirmationBasis, "authenticated_router") ||
		strings.EqualFold(status, "confirmed") ||
		deviceLowerBound >= 2 {
		detectionBasis = "shared_device_divergence"
	}

	// 组装可读中文证据解释，优先采用观测记录中的真实 reasons 与路由器信息。
	var summaryParts []string
	for _, r := range doc.Reasons {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			summaryParts = append(summaryParts, trimmed)
		}
	}
	if doc.Router != nil {
		hw := strings.TrimSpace(strings.Join(filterNonEmptyStrings(
			cleanOnlineDisplayValue(doc.Router.Brand),
			cleanOnlineDisplayValue(doc.Router.Model),
		), " "))
		src := routerSourceDisplayLabel(doc.Router.RoleSource)
		var detail []string
		if hw != "" {
			detail = append(detail, "路由器 "+hw)
		}
		if src != "" {
			detail = append(detail, "来源 "+src)
		}
		if len(detail) > 0 {
			summaryParts = append(summaryParts, "（"+strings.Join(detail, "，")+"）")
		}
	}
	summary := strings.TrimSpace(strings.Join(summaryParts, " "))
	if summary == "" {
		if strings.EqualFold(status, "confirmed") {
			summary = "近 24 小时已确认该 IP 存在共享上网行为"
		} else {
			summary = "近 24 小时观测到该 IP 存在疑似共享上网线索"
		}
	}

	evidenceIDs := make([]string, 0, 6)
	seen := map[string]struct{}{}
	appendEv := func(id string) {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" || len(evidenceIDs) >= 6 {
			return
		}
		if _, ok := seen[trimmed]; ok {
			return
		}
		seen[trimmed] = struct{}{}
		evidenceIDs = append(evidenceIDs, trimmed)
	}
	if doc.Router != nil {
		appendEv(doc.Router.RoleEvidenceID)
	}
	for _, eid := range doc.EventIDs {
		appendEv(eid)
	}
	appendEv(observationID)

	window := "24h"
	if current {
		window = "current"
	}
	updatedAt := ""
	if !lastSeen.IsZero() {
		updatedAt = lastSeen.UTC().Format(time.RFC3339Nano)
	}

	return risk.Snapshot{
		IP:                      ip,
		Score:                   score,
		Level:                   level,
		Confidence:              conf,
		Window:                  window,
		EvidenceIDs:             evidenceIDs,
		Summary:                 summary,
		RecommendedAction:       recommended,
		UpdatedAt:               updatedAt,
		SuspectedDeviceCount:    deviceLowerBound,
		AssessmentLevel:         level,
		AutomationEligible:      false,
		DetectionBasis:          detectionBasis,
		IndependentSignalGroups: signalGroups,
	}
}

func buildOnlineIPRiskSnapshot(item OnlineIPItem) risk.Snapshot {
	score := int(item.ConfidenceScore * 100)
	if score <= 0 {
		switch item.RiskStatus {
		case "confirmed":
			score = 95
		case "router":
			score = 85
		case "suspected":
			score = 60
		}
	}
	score = max(0, min(100, score))
	level := "suspicious"
	recommended := "shadow_watch"
	detectionBasis := "behavioral_only"
	switch item.RiskStatus {
	case "confirmed":
		level = "high"
		recommended = "shadow_manual_review"
		detectionBasis = "shared_device_divergence"
	case "router":
		level = "suspicious"
		recommended = "shadow_watch"
		detectionBasis = "shared_device_divergence"
	case "exempt":
		level = "normal"
		recommended = "record"
	}

	var signalGroups []string
	if item.IsRouter {
		signalGroups = append(signalGroups, "router_identity")
	}

	hw := strings.TrimSpace(strings.Join(filterNonEmptyStrings(
		cleanOnlineDisplayValue(item.RouterBrand),
		cleanOnlineDisplayValue(item.RouterModel),
	), " "))
	reason := strings.TrimSpace(item.RiskReason)
	if reason == "" {
		reason = "存在共享上网风险线索"
	}
	summary := reason
	if hw != "" {
		summary = fmt.Sprintf("%s（识别路由器 %s）", reason, hw)
	}
	updatedAt := firstNonEmpty(item.LastFindingAt, item.LastConfirmedAt, item.StartedAt)

	return risk.Snapshot{
		IP:                      item.IP,
		AccountID:               item.AccountID,
		EndpointID:              item.EndpointID,
		Score:                   score,
		Level:                   level,
		Confidence:              float64(score) / 100.0,
		Window:                  "24h",
		EvidenceIDs:             []string{},
		Summary:                 summary,
		RecommendedAction:       recommended,
		UpdatedAt:               updatedAt,
		AssessmentLevel:         level,
		AutomationEligible:      false,
		DetectionBasis:          detectionBasis,
		IndependentSignalGroups: signalGroups,
	}
}

func filterNonEmptyStrings(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
