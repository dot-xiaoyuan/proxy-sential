package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"proxy-sentinel/internal/risk"
)

// IPSharedRiskFallbackReader 在旧 risk_snapshots 表无记录时，按最新共享行为观测或有效路由评估回退构建只读风险摘要。
type IPSharedRiskFallbackReader interface {
	GetIPSharedRiskFallback(ctx context.Context, ip string) (risk.Snapshot, bool, error)
}

// GetIPSharedRiskFallback 转发到 PostgresStore 实现。
func (s *DBStore) GetIPSharedRiskFallback(ctx context.Context, ip string) (risk.Snapshot, bool, error) {
	if s == nil || s.pg == nil {
		return risk.Snapshot{}, false, nil
	}
	return s.pg.GetIPSharedRiskFallback(ctx, ip)
}

type sharedBehaviorObservationDoc struct {
	Reasons  []string `json:"reasons"`
	EventIDs []string `json:"event_ids"`
	Router   *struct {
		Role           string `json:"role"`
		Brand          string `json:"brand"`
		Model          string `json:"model"`
		Status         string `json:"status"`
		RoleSource     string `json:"role_source"`
		RoleEvidenceID string `json:"role_evidence_id"`
		AssessmentID   string `json:"assessment_id"`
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
