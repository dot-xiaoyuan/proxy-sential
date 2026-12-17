package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/store"
)

const (
	openVerdictConfirmed = "confirmed"
	openVerdictSuspected = "suspected"
	openVerdictNone      = "none"

	openDefaultWindowDays = 7
	openMaxWindowDays     = 30
	openMaxBatchItems     = 100
	openBatchConcurrency  = 6
	openHistoryCacheTTL   = 15 * time.Second
	openHistoryCacheMax   = 2000
)

type openHistoryCacheEntry struct {
	records  []OpenHistoricalRecord
	cachedAt time.Time
}

type openHistoryCache struct {
	mu      sync.RWMutex
	entries map[string]openHistoryCacheEntry
}

func (c *openHistoryCache) get(key string, now time.Time) ([]OpenHistoricalRecord, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || now.Sub(entry.cachedAt) >= openHistoryCacheTTL {
		return nil, false
	}
	out := make([]OpenHistoricalRecord, len(entry.records))
	copy(out, entry.records)
	return out, true
}

func (c *openHistoryCache) set(key string, records []OpenHistoricalRecord, now time.Time) {
	copied := make([]OpenHistoricalRecord, len(records))
	copy(copied, records)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]openHistoryCacheEntry{}
	}
	if len(c.entries) >= openHistoryCacheMax {
		for k, v := range c.entries {
			if now.Sub(v.cachedAt) >= openHistoryCacheTTL {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= openHistoryCacheMax {
			c.entries = map[string]openHistoryCacheEntry{}
		}
	}
	c.entries[key] = openHistoryCacheEntry{records: copied, cachedAt: now}
}

var globalOpenHistoryCache openHistoryCache

// OpenCurrentIPStatus 表示目标 IP 或物理终端当前认证在线状态与实时判定。
type OpenCurrentIPStatus struct {
	Online             bool     `json:"online"`
	IP                 string   `json:"ip"`
	IPFamily           string   `json:"ip_family,omitempty"`
	IPv4               string   `json:"ipv4,omitempty"`
	IPv6               string   `json:"ipv6,omitempty"`
	IPs                []string `json:"ips,omitempty"`
	AccountID          string   `json:"account_id,omitempty"`
	CampusID           string   `json:"campus_id,omitempty"`
	EndpointID         string   `json:"endpoint_id,omitempty"`
	MAC                string   `json:"mac,omitempty"`
	VLAN               string   `json:"vlan,omitempty"`
	NASIP              string   `json:"nas_ip,omitempty"`
	RouterVerdict      string   `json:"router_verdict"`
	SharedProxyVerdict string   `json:"shared_proxy_verdict"`
	IsRouter           bool     `json:"is_router"`
	DeviceType         string   `json:"device_type,omitempty"`
	Brand              string   `json:"brand,omitempty"`
	Model              string   `json:"model,omitempty"`
	Confidence         int      `json:"confidence"`
	RiskStatus         string   `json:"risk_status,omitempty"`
	EvidenceSummary    []string `json:"evidence_summary"`
	StartedAt          string   `json:"started_at,omitempty"`
	LastSeen           string   `json:"last_seen,omitempty"`
}

// OpenHistoricalRecord 表示近 N 天内的历史路由器或共享代理观测记录。
type OpenHistoricalRecord struct {
	Source                string   `json:"source"`
	RecordID              string   `json:"record_id"`
	IP                    string   `json:"ip,omitempty"`
	AccountID             string   `json:"account_id,omitempty"`
	MAC                   string   `json:"mac,omitempty"`
	VLAN                  string   `json:"vlan,omitempty"`
	RouterVerdict         string   `json:"router_verdict"`
	SharedProxyVerdict    string   `json:"shared_proxy_verdict"`
	Brand                 string   `json:"brand,omitempty"`
	Model                 string   `json:"model,omitempty"`
	Confidence            int      `json:"confidence"`
	EvidenceSummary       []string `json:"evidence_summary"`
	FirstSeen             string   `json:"first_seen,omitempty"`
	LastSeen              string   `json:"last_seen,omitempty"`
	MatchesCurrentAccount *bool    `json:"matches_current_account,omitempty"`
}

// OpenHistorySummary 汇总指定回溯窗口内的历史观测结论与明细。
type OpenHistorySummary struct {
	WindowDays         int                    `json:"window_days"`
	RouterVerdict      string                 `json:"router_verdict"`
	SharedProxyVerdict string                 `json:"shared_proxy_verdict"`
	RecordCount        int                    `json:"record_count"`
	Records            []OpenHistoricalRecord `json:"records"`
}

// OpenIPQueryMeta 描述按 IP 查询的归一化请求参数。
type OpenIPQueryMeta struct {
	IP             string `json:"ip"`
	Days           int    `json:"days"`
	IncludeHistory bool   `json:"include_history"`
}

// OpenIPRouterStatusResponse 是 GET /api/v1/open/router-status/by-ip 的响应结构。
type OpenIPRouterStatusResponse struct {
	Query              OpenIPQueryMeta     `json:"query"`
	AsOf               string              `json:"as_of"`
	UsingRouter        bool                `json:"using_router"`
	SuspectedRouter    bool                `json:"suspected_router"`
	UsingSharedProxy   bool                `json:"using_shared_proxy"`
	RouterVerdict      string              `json:"router_verdict"`
	SharedProxyVerdict string              `json:"shared_proxy_verdict"`
	VerdictScope       string              `json:"verdict_scope"` // current | history | none
	Summary            string              `json:"summary"`
	Current            OpenCurrentIPStatus `json:"current"`
	History            OpenHistorySummary  `json:"history"`
}

// OpenAccountQueryMeta 描述按账号查询的归一化请求参数。
type OpenAccountQueryMeta struct {
	AccountID      string `json:"account_id"`
	Days           int    `json:"days"`
	IncludeHistory bool   `json:"include_history"`
}

// OpenAccountRouterStatusResponse 是 GET /api/v1/open/router-status/by-account 的响应结构。
type OpenAccountRouterStatusResponse struct {
	Query              OpenAccountQueryMeta  `json:"query"`
	AsOf               string                `json:"as_of"`
	UsingRouter        bool                  `json:"using_router"`
	SuspectedRouter    bool                  `json:"suspected_router"`
	UsingSharedProxy   bool                  `json:"using_shared_proxy"`
	RouterVerdict      string                `json:"router_verdict"`
	SharedProxyVerdict string                `json:"shared_proxy_verdict"`
	VerdictScope       string                `json:"verdict_scope"` // current | history | none
	Summary            string                `json:"summary"`
	Online             bool                  `json:"online"`
	CampusID           string                `json:"campus_id,omitempty"`
	OnlineDeviceCount  int                   `json:"online_device_count"`
	OnlineDevices      []OpenCurrentIPStatus `json:"online_devices"`
	History            OpenHistorySummary    `json:"history"`
}

// OpenBatchRouterStatusRequest 是 POST /api/v1/open/router-status/batch 的请求结构。
type OpenBatchRouterStatusRequest struct {
	IPs            []string `json:"ips,omitempty"`
	AccountIDs     []string `json:"account_ids,omitempty"`
	Days           int      `json:"days,omitempty"`
	IncludeHistory *bool    `json:"include_history,omitempty"`
}

// OpenBatchRouterStatusResponse 是批量查询的响应结构。
type OpenBatchRouterStatusResponse struct {
	AsOf     string                            `json:"as_of"`
	Days     int                               `json:"days"`
	IPs      []OpenIPRouterStatusResponse      `json:"ips"`
	Accounts []OpenAccountRouterStatusResponse `json:"accounts"`
}

// OpenRouterListItem 表示全量路由器/共享名单分页接口中的单条记录。
type OpenRouterListItem struct {
	Online             bool     `json:"online"`
	IP                 string   `json:"ip"`
	IPFamily           string   `json:"ip_family,omitempty"`
	IPv4               string   `json:"ipv4,omitempty"`
	IPv6               string   `json:"ipv6,omitempty"`
	IPs                []string `json:"ips,omitempty"`
	AccountID          string   `json:"account_id,omitempty"`
	CampusID           string   `json:"campus_id,omitempty"`
	EndpointID         string   `json:"endpoint_id,omitempty"`
	MAC                string   `json:"mac,omitempty"`
	VLAN               string   `json:"vlan,omitempty"`
	NASIP              string   `json:"nas_ip,omitempty"`
	RouterVerdict      string   `json:"router_verdict"`
	SharedProxyVerdict string   `json:"shared_proxy_verdict"`
	Brand              string   `json:"brand,omitempty"`
	Model              string   `json:"model,omitempty"`
	Confidence         int      `json:"confidence"`
	EvidenceSummary    []string `json:"evidence_summary"`
	LastSeen           string   `json:"last_seen,omitempty"`
}

// OpenRouterListPage 描述分页元信息。
type OpenRouterListPage struct {
	Page    int  `json:"page"`
	Limit   int  `json:"limit"`
	Total   int  `json:"total"`
	HasMore bool `json:"has_more"`
}

// OpenRouterListCounts 汇总筛选前的核心分布计数。
type OpenRouterListCounts struct {
	Total             int `json:"total"`
	Online            int `json:"online"`
	RouterConfirmed   int `json:"router_confirmed"`
	RouterSuspected   int `json:"router_suspected"`
	SharedConfirmed   int `json:"shared_confirmed"`
	SharedSuspected   int `json:"shared_suspected"`
}

// OpenRouterListResponse 是 GET /api/v1/open/routers 的响应结构。
type OpenRouterListResponse struct {
	AsOf   string               `json:"as_of"`
	Counts OpenRouterListCounts `json:"counts"`
	Items  []OpenRouterListItem `json:"items"`
	Page   OpenRouterListPage   `json:"page"`
}

func verdictRank(v string) int {
	switch v {
	case openVerdictConfirmed:
		return 2
	case openVerdictSuspected:
		return 1
	default:
		return 0
	}
}

func maxVerdict(a, b string) string {
	if verdictRank(b) > verdictRank(a) {
		return b
	}
	if a == "" {
		return openVerdictNone
	}
	return a
}

func parseOpenDays(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return openDefaultWindowDays, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v < 1 || v > openMaxWindowDays {
		return 0, fmt.Errorf("days 必须是 1 到 %d 之间的整数", openMaxWindowDays)
	}
	return v, nil
}

func normalizeOpenIP(raw string) (string, string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	parsed := net.ParseIP(trimmed)
	if parsed == nil {
		return "", "", false
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String(), "ipv4", true
	}
	return parsed.String(), "ipv6", true
}

func normalizeConfidencePercent(score float64) int {
	if score <= 0 {
		return 0
	}
	if score <= 1.0 {
		return int(math.Round(score * 100))
	}
	if score > 100 {
		return 100
	}
	return int(math.Round(score))
}

func classifyOnlineIPVerdicts(item store.OnlineIPItem) (routerVerdict string, sharedVerdict string, brand string, model string, evidenceLines []string) {
	routerVerdict = openVerdictNone
	sharedVerdict = openVerdictNone

	brand = strings.TrimSpace(item.RouterBrand)
	if brand == "" {
		brand = strings.TrimSpace(item.Brand)
	}
	model = strings.TrimSpace(item.RouterModel)
	if model == "" {
		model = strings.TrimSpace(item.Model)
	}

	routerStatus := strings.ToLower(strings.TrimSpace(item.RouterStatus))
	riskStatus := strings.ToLower(strings.TrimSpace(item.RiskStatus))
	sharedOutcome := strings.ToLower(strings.TrimSpace(item.SharedOutcome))
	sharedBasis := strings.ToLower(strings.TrimSpace(item.SharedBasis))
	deviceType := strings.ToLower(strings.TrimSpace(item.DeviceType))
	conf := normalizeConfidencePercent(item.ConfidenceScore)
	confirmedRouterBasis := sharedOutcome == "confirmed" && strings.Contains(sharedBasis, "router")

	if confirmedRouterBasis || item.IsRouter || routerStatus == "confirmed" || routerStatus == "likely" || routerStatus == "candidate" || deviceType == "router" || sharedOutcome == "router_pending" || riskStatus == "router" {
		if confirmedRouterBasis || routerStatus == "confirmed" || (item.IsRouter && (riskStatus == "confirmed" || conf >= 80)) {
			routerVerdict = openVerdictConfirmed
		} else {
			routerVerdict = openVerdictSuspected
		}
	}

	switch sharedOutcome {
	case "confirmed":
		sharedVerdict = openVerdictConfirmed
	case "likely", "candidate", "suspected", "router_pending":
		sharedVerdict = openVerdictSuspected
	case "exempt":
		sharedVerdict = openVerdictNone
	default:
		if routerVerdict == openVerdictNone {
			if riskStatus == "confirmed" {
				sharedVerdict = openVerdictConfirmed
			} else if riskStatus == "suspected" {
				sharedVerdict = openVerdictSuspected
			}
		}
	}

	evidenceLines = []string{}
	if reason := strings.TrimSpace(item.RiskReason); reason != "" {
		evidenceLines = append(evidenceLines, reason)
	}
	if routerVerdict == openVerdictConfirmed && len(evidenceLines) == 0 {
		label := strings.TrimSpace(strings.TrimSpace(brand) + " " + strings.TrimSpace(model))
		if label != "" {
			evidenceLines = append(evidenceLines, "识别为路由器设备（"+label+"）")
		} else {
			evidenceLines = append(evidenceLines, "识别为路由器设备")
		}
	} else if routerVerdict == openVerdictSuspected && len(evidenceLines) == 0 {
		evidenceLines = append(evidenceLines, "存在路由器特征线索，建议进一步核实")
	}
	if sharedVerdict == openVerdictConfirmed && len(evidenceLines) == 0 {
		evidenceLines = append(evidenceLines, "存在多终端共享上网特征")
	} else if sharedVerdict == openVerdictSuspected && len(evidenceLines) == 0 {
		evidenceLines = append(evidenceLines, "存在疑似共享上网特征，建议进一步核实")
	}
	return routerVerdict, sharedVerdict, brand, model, evidenceLines
}

func onlineIPItemToOpenCurrent(item store.OnlineIPItem) OpenCurrentIPStatus {
	routerVerdict, sharedVerdict, brand, model, evidenceLines := classifyOnlineIPVerdicts(item)
	lastSeen := strings.TrimSpace(item.LastSeen)
	if lastSeen == "" {
		lastSeen = strings.TrimSpace(item.LastConfirmedAt)
	}
	ip := strings.TrimSpace(item.IP)
	ipFamily := strings.ToLower(strings.TrimSpace(item.IPFamily))
	var ipv4, ipv6 string
	var ips []string
	if ip != "" {
		if normIP, family, ok := normalizeOpenIP(ip); ok {
			ip = normIP
			if ipFamily == "" {
				ipFamily = family
			}
			if family == "ipv4" {
				ipv4 = normIP
			} else if family == "ipv6" {
				ipv6 = normIP
			}
		} else if ipFamily == "ipv4" {
			ipv4 = ip
		} else if ipFamily == "ipv6" {
			ipv6 = ip
		}
		ips = []string{ip}
	}
	return OpenCurrentIPStatus{
		Online:             true,
		IP:                 ip,
		IPFamily:           ipFamily,
		IPv4:               ipv4,
		IPv6:               ipv6,
		IPs:                ips,
		AccountID:          item.AccountID,
		CampusID:           item.CampusID,
		EndpointID:         item.EndpointID,
		MAC:                item.MAC,
		VLAN:               item.VLAN,
		NASIP:              item.NASIP,
		RouterVerdict:      routerVerdict,
		SharedProxyVerdict: sharedVerdict,
		IsRouter:           routerVerdict != openVerdictNone,
		DeviceType:         item.DeviceType,
		Brand:              brand,
		Model:              model,
		Confidence:         normalizeConfidencePercent(item.ConfidenceScore),
		RiskStatus:         item.RiskStatus,
		EvidenceSummary:    evidenceLines,
		StartedAt:          item.StartedAt,
		LastSeen:           lastSeen,
	}
}

func normalizeOpenMACKey(mac, endpointID string) string {
	raw := strings.TrimSpace(mac)
	if raw == "" {
		ep := strings.TrimSpace(endpointID)
		if len(ep) > 4 && strings.EqualFold(ep[:4], "mac:") {
			raw = strings.TrimSpace(ep[4:])
		}
	}
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch r {
		case ':', '-', '.', ' ':
			continue
		default:
			if r >= 'A' && r <= 'Z' {
				r = r - 'A' + 'a'
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

func openPhysicalDeviceKeyFromFields(mac, endpointID, ip string) string {
	if macKey := normalizeOpenMACKey(mac, endpointID); macKey != "" {
		return "mac:" + macKey
	}
	if ep := strings.ToLower(strings.TrimSpace(endpointID)); ep != "" {
		return "ep:" + ep
	}
	if normIP, _, ok := normalizeOpenIP(ip); ok {
		return "ip:" + strings.ToLower(normIP)
	}
	return "ip:" + strings.ToLower(strings.TrimSpace(ip))
}

func openPhysicalDeviceKey(cur OpenCurrentIPStatus) string {
	return openPhysicalDeviceKeyFromFields(cur.MAC, cur.EndpointID, cur.IP)
}

func openRiskStatusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "confirmed":
		return 4
	case "suspected":
		return 3
	case "router":
		return 2
	case "normal":
		return 1
	default:
		return 0
	}
}

func isValidOpenMetaValue(v string) bool {
	s := strings.TrimSpace(v)
	return s != "" && !strings.EqualFold(s, "unknown")
}

func pickEarlierOpenTime(a, b string) string {
	sa := strings.TrimSpace(a)
	sb := strings.TrimSpace(b)
	if sa == "" {
		return sb
	}
	if sb == "" {
		return sa
	}
	ta, errA := parseOpenTimestamp(sa)
	tb, errB := parseOpenTimestamp(sb)
	if errA == nil && errB == nil {
		if tb.Before(ta) {
			return sb
		}
		return sa
	}
	if sb < sa {
		return sb
	}
	return sa
}

func pickLaterOpenTime(a, b string) string {
	sa := strings.TrimSpace(a)
	sb := strings.TrimSpace(b)
	if sa == "" {
		return sb
	}
	if sb == "" {
		return sa
	}
	ta, errA := parseOpenTimestamp(sa)
	tb, errB := parseOpenTimestamp(sb)
	if errA == nil && errB == nil {
		if tb.After(ta) {
			return sb
		}
		return sa
	}
	if sb > sa {
		return sb
	}
	return sa
}

func parseOpenTimestamp(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, raw)
}

func mergeOpenIPs(a, b OpenCurrentIPStatus) (primaryIP, primaryFamily, ipv4, ipv6 string, ips []string) {
	seen := make(map[string]struct{}, len(a.IPs)+len(b.IPs)+4)
	v4List := make([]string, 0, 2)
	v6List := make([]string, 0, 2)
	otherList := make([]string, 0, 2)

	addIP := func(raw string, familyHint string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		normIP, fam, ok := normalizeOpenIP(trimmed)
		if !ok {
			normIP = trimmed
			fam = strings.ToLower(strings.TrimSpace(familyHint))
		}
		lowerKey := strings.ToLower(normIP)
		if _, exists := seen[lowerKey]; exists {
			return
		}
		seen[lowerKey] = struct{}{}
		switch fam {
		case "ipv4":
			v4List = append(v4List, normIP)
		case "ipv6":
			v6List = append(v6List, normIP)
		default:
			otherList = append(otherList, normIP)
		}
	}

	for _, ip := range a.IPs {
		addIP(ip, "")
	}
	addIP(a.IPv4, "ipv4")
	addIP(a.IPv6, "ipv6")
	addIP(a.IP, a.IPFamily)

	for _, ip := range b.IPs {
		addIP(ip, "")
	}
	addIP(b.IPv4, "ipv4")
	addIP(b.IPv6, "ipv6")
	addIP(b.IP, b.IPFamily)

	sort.Strings(v4List)
	sort.Strings(v6List)
	sort.Strings(otherList)

	ips = make([]string, 0, len(v4List)+len(v6List)+len(otherList))
	ips = append(ips, v4List...)
	ips = append(ips, v6List...)
	ips = append(ips, otherList...)

	if len(v4List) > 0 {
		ipv4 = v4List[0]
	}
	if len(v6List) > 0 {
		ipv6 = v6List[0]
	}
	if ipv4 != "" {
		primaryIP = ipv4
		primaryFamily = "ipv4"
	} else if ipv6 != "" {
		primaryIP = ipv6
		primaryFamily = "ipv6"
	} else if len(otherList) > 0 {
		primaryIP = otherList[0]
		primaryFamily = a.IPFamily
		if primaryFamily == "" {
			primaryFamily = b.IPFamily
		}
	}
	return primaryIP, primaryFamily, ipv4, ipv6, ips
}

func mergeOpenEvidence(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, line := range list {
			s := strings.TrimSpace(line)
			if s == "" {
				continue
			}
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// mergeOpenOnlineDevices 将同一物理设备（同 MAC / EndpointID）的 IPv4 与 IPv6 双栈会话合并为单条设备记录。
func mergeOpenOnlineDevices(items []store.OnlineIPItem) []OpenCurrentIPStatus {
	if len(items) == 0 {
		return []OpenCurrentIPStatus{}
	}
	order := make([]string, 0, len(items))
	byKey := make(map[string]OpenCurrentIPStatus, len(items))

	for _, item := range items {
		cur := onlineIPItemToOpenCurrent(item)
		key := openPhysicalDeviceKey(cur)
		existing, exists := byKey[key]
		if !exists {
			order = append(order, key)
			byKey[key] = cur
			continue
		}

		curStrongerRouter := verdictRank(cur.RouterVerdict) > verdictRank(existing.RouterVerdict)

		existing.Online = existing.Online || cur.Online
		existing.IP, existing.IPFamily, existing.IPv4, existing.IPv6, existing.IPs = mergeOpenIPs(existing, cur)
		existing.RouterVerdict = maxVerdict(existing.RouterVerdict, cur.RouterVerdict)
		existing.SharedProxyVerdict = maxVerdict(existing.SharedProxyVerdict, cur.SharedProxyVerdict)
		existing.IsRouter = existing.IsRouter || cur.IsRouter || existing.RouterVerdict != openVerdictNone
		if cur.Confidence > existing.Confidence {
			existing.Confidence = cur.Confidence
		}
		if openRiskStatusRank(cur.RiskStatus) > openRiskStatusRank(existing.RiskStatus) {
			existing.RiskStatus = cur.RiskStatus
		}
		existing.EvidenceSummary = mergeOpenEvidence(existing.EvidenceSummary, cur.EvidenceSummary)

		if strings.TrimSpace(existing.AccountID) == "" && strings.TrimSpace(cur.AccountID) != "" {
			existing.AccountID = cur.AccountID
		}
		if strings.TrimSpace(existing.CampusID) == "" && strings.TrimSpace(cur.CampusID) != "" {
			existing.CampusID = cur.CampusID
		}
		if strings.TrimSpace(existing.EndpointID) == "" && strings.TrimSpace(cur.EndpointID) != "" {
			existing.EndpointID = cur.EndpointID
		}
		if strings.TrimSpace(existing.MAC) == "" && strings.TrimSpace(cur.MAC) != "" {
			existing.MAC = cur.MAC
		}
		if strings.TrimSpace(existing.VLAN) == "" && strings.TrimSpace(cur.VLAN) != "" {
			existing.VLAN = cur.VLAN
		}
		if strings.TrimSpace(existing.NASIP) == "" && strings.TrimSpace(cur.NASIP) != "" {
			existing.NASIP = cur.NASIP
		}
		if (!isValidOpenMetaValue(existing.DeviceType) || curStrongerRouter) && isValidOpenMetaValue(cur.DeviceType) {
			existing.DeviceType = cur.DeviceType
		}
		if (!isValidOpenMetaValue(existing.Brand) || curStrongerRouter) && isValidOpenMetaValue(cur.Brand) {
			existing.Brand = cur.Brand
		}
		if (!isValidOpenMetaValue(existing.Model) || curStrongerRouter) && isValidOpenMetaValue(cur.Model) {
			existing.Model = cur.Model
		}

		existing.StartedAt = pickEarlierOpenTime(existing.StartedAt, cur.StartedAt)
		existing.LastSeen = pickLaterOpenTime(existing.LastSeen, cur.LastSeen)
		byKey[key] = existing
	}

	out := make([]OpenCurrentIPStatus, 0, len(order))
	for _, key := range order {
		out = append(out, byKey[key])
	}
	return out
}

func assessmentToHistoricalRecord(a evidence.RouterAssessment, currentAccountID string, currentOnline bool) OpenHistoricalRecord {
	routerVerdict := openVerdictNone
	if a.ConfirmedRouter || strings.EqualFold(a.Status, "confirmed") {
		routerVerdict = openVerdictConfirmed
	} else if strings.EqualFold(a.Status, "likely") || strings.EqualFold(a.Status, "candidate") {
		routerVerdict = openVerdictSuspected
	}

	sharedVerdict := openVerdictNone
	if a.SharedSummary != nil {
		st := strings.ToLower(strings.TrimSpace(a.SharedSummary.Status))
		switch st {
		case "confirmed":
			sharedVerdict = openVerdictConfirmed
		case "likely", "candidate", "suspected", "router_pending":
			sharedVerdict = openVerdictSuspected
		}
	}

	accountID := ""
	if len(a.AuthBindings) > 0 {
		accountID = strings.TrimSpace(a.AuthBindings[0].AccountID)
	}
	vlan := ""
	if len(a.VLANs) > 0 {
		vlan = strings.TrimSpace(a.VLANs[0])
	}

	lines := []string{}
	if len(a.Sources) > 0 {
		lines = append(lines, "命中特征来源: "+strings.Join(a.Sources, " / "))
	}
	for _, ev := range a.Evidence {
		if len(lines) >= 4 {
			break
		}
		summary := strings.TrimSpace(ev.Explanation)
		if summary == "" {
			summary = strings.TrimSpace(ev.RawValue)
		}
		if summary != "" {
			lines = append(lines, summary)
		}
	}
	if len(lines) == 0 && routerVerdict != openVerdictNone {
		lines = append(lines, "路由评估记录状态: "+a.Status)
	}

	var matchesCurrent *bool
	if currentOnline && currentAccountID != "" && accountID != "" {
		same := strings.EqualFold(currentAccountID, accountID)
		matchesCurrent = &same
	}

	return OpenHistoricalRecord{
		Source:                "router_assessment",
		RecordID:              a.AssessmentID,
		IP:                    a.IP,
		AccountID:             accountID,
		MAC:                   a.MAC,
		VLAN:                  vlan,
		RouterVerdict:         routerVerdict,
		SharedProxyVerdict:    sharedVerdict,
		Brand:                 strings.TrimSpace(a.Brand),
		Model:                 strings.TrimSpace(a.Model),
		Confidence:            a.Confidence,
		EvidenceSummary:       lines,
		FirstSeen:             a.FirstSeen,
		LastSeen:              a.LastSeen,
		MatchesCurrentAccount: matchesCurrent,
	}
}

func (s *Server) openQueryDB() *sql.DB {
	if s.readDB != nil {
		return s.readDB
	}
	if s.operations != nil && s.operations.db != nil {
		return s.operations.db
	}
	return nil
}

// classifySharedObservationVerdicts 统一将 shared_behavior_observations.status（confirmed/likely/candidate）
// 与 shared_access_findings.outcome（confirmed/candidate/router_pending/exempt/unattributed）映射为开放接口判定。
func classifySharedObservationVerdicts(status, outcome, basis string) (routerVerdict string, sharedVerdict string) {
	routerVerdict = openVerdictNone
	sharedVerdict = openVerdictNone

	st := strings.ToLower(strings.TrimSpace(status))
	out := strings.ToLower(strings.TrimSpace(outcome))
	bs := strings.ToLower(strings.TrimSpace(basis))

	if out == "exempt" {
		return openVerdictNone, openVerdictNone
	}

	switch out {
	case "confirmed":
		sharedVerdict = openVerdictConfirmed
	case "candidate", "router_pending", "suspected":
		sharedVerdict = openVerdictSuspected
	default:
		switch st {
		case "confirmed":
			sharedVerdict = openVerdictConfirmed
		case "likely", "candidate", "suspected":
			sharedVerdict = openVerdictSuspected
		}
	}

	if out == "router_pending" {
		routerVerdict = openVerdictSuspected
	} else if strings.Contains(bs, "router") && sharedVerdict != openVerdictNone {
		routerVerdict = sharedVerdict
	}
	return routerVerdict, sharedVerdict
}

// sharedFindingBaselineConfidence 按 shared_access_findings.outcome 映射稳定基线置信度，
// 避免开放查询为了展示置信度而回表点查 32GB 级的 shared_behavior_observations 巨表。
func sharedFindingBaselineConfidence(outcome string) int {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "confirmed":
		return 90
	case "router_pending":
		return 75
	case "candidate":
		return 60
	default:
		return 0
	}
}

// fetchHistoricalSharedObservations 单表直查常驻内存的 shared_access_findings（不 JOIN 32GB 的 shared_behavior_observations）：
// 按 IP 查命中部分索引 shared_findings_ip_observed_idx(ip, observed_at DESC, observation_id DESC)；
// 按账号查命中部分索引 shared_findings_account_observed_idx(account_id, observed_at DESC, observation_id DESC)。
// 无论冷盘还是热盘均可稳定亚 5ms 返回，彻底消除机械盘随机点查触发的 3s 超时与历史记录丢失。
func (s *Server) fetchHistoricalSharedObservations(ctx context.Context, ip, accountID string, since time.Time, currentAccountID string, currentOnline bool) ([]OpenHistoricalRecord, error) {
	db := s.openQueryDB()
	if db == nil {
		return nil, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var (
		rows *sql.Rows
		err  error
	)
	if ip != "" {
		rows, err = db.QueryContext(qCtx, `
			SELECT f.observation_id,
			       COALESCE(host(f.ip), ''),
			       COALESCE(f.account_id, ''),
			       COALESCE(f.outcome, ''),
			       COALESCE(f.basis, ''),
			       COALESCE(f.reason, ''),
			       f.observed_at
			FROM shared_access_findings f
			WHERE f.ip = $1::inet
			  AND f.observed_at >= $2
			  AND f.outcome IN ('confirmed', 'candidate', 'router_pending')
			ORDER BY f.observed_at DESC, f.observation_id DESC
			LIMIT 20
		`, ip, since)
	} else if accountID != "" {
		rows, err = db.QueryContext(qCtx, `
			SELECT f.observation_id,
			       COALESCE(host(f.ip), ''),
			       COALESCE(f.account_id, ''),
			       COALESCE(f.outcome, ''),
			       COALESCE(f.basis, ''),
			       COALESCE(f.reason, ''),
			       f.observed_at
			FROM shared_access_findings f
			WHERE f.account_id <> ''
			  AND f.account_id = $1
			  AND f.observed_at >= $2
			  AND f.outcome IN ('confirmed', 'candidate', 'router_pending')
			ORDER BY f.observed_at DESC, f.observation_id DESC
			LIMIT 30
		`, accountID, since)
	} else {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []OpenHistoricalRecord{}
	for rows.Next() {
		var obsID, obsIP, obsAccount, outcome, basis, reason string
		var observedAt time.Time
		if scanErr := rows.Scan(&obsID, &obsIP, &obsAccount, &outcome, &basis, &reason, &observedAt); scanErr != nil {
			return out, scanErr
		}
		routerVerdict, sharedVerdict := classifySharedObservationVerdicts("", outcome, basis)
		if routerVerdict == openVerdictNone && sharedVerdict == openVerdictNone {
			continue
		}
		summary := []string{}
		if basis = strings.TrimSpace(basis); basis != "" {
			summary = append(summary, "判定依据: "+basis)
		}
		if reason = strings.TrimSpace(reason); reason != "" && reason != basis {
			summary = append(summary, reason)
		}
		if len(summary) == 0 {
			switch strings.ToLower(strings.TrimSpace(outcome)) {
			case "confirmed":
				summary = append(summary, "历史共享上网行为确认命中")
			case "router_pending":
				summary = append(summary, "存在待复核路由器共享接入特征")
			default:
				summary = append(summary, "历史共享上网行为观测命中")
			}
		}
		var matchesCurrent *bool
		if currentOnline && currentAccountID != "" && obsAccount != "" {
			same := strings.EqualFold(currentAccountID, obsAccount)
			matchesCurrent = &same
		}
		observedStr := observedAt.UTC().Format(time.RFC3339Nano)
		out = append(out, OpenHistoricalRecord{
			Source:                "shared_observation",
			RecordID:              obsID,
			IP:                    obsIP,
			AccountID:             obsAccount,
			RouterVerdict:         routerVerdict,
			SharedProxyVerdict:    sharedVerdict,
			Confidence:            sharedFindingBaselineConfidence(outcome),
			EvidenceSummary:       summary,
			FirstSeen:             observedStr,
			LastSeen:              observedStr,
			MatchesCurrentAccount: matchesCurrent,
		})
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func buildIPSummaryText(resp OpenIPRouterStatusResponse) string {
	devLabel := strings.TrimSpace(strings.TrimSpace(resp.Current.Brand) + " " + strings.TrimSpace(resp.Current.Model))
	if resp.Current.Online {
		acctSuffix := ""
		if resp.Current.AccountID != "" {
			acctSuffix = "（当前绑定账号 " + resp.Current.AccountID + "）"
		}
		switch resp.Current.RouterVerdict {
		case openVerdictConfirmed:
			if devLabel != "" {
				return "当前在线且已确认使用 " + devLabel + " 路由器" + acctSuffix
			}
			return "当前在线且已确认使用路由器" + acctSuffix
		case openVerdictSuspected:
			return "当前在线且存在疑似路由器特征" + acctSuffix
		}
		switch resp.Current.SharedProxyVerdict {
		case openVerdictConfirmed:
			return "当前在线，未确认硬件路由器但已确认存在共享上网代理行为" + acctSuffix
		case openVerdictSuspected:
			return "当前在线，存在疑似共享上网特征" + acctSuffix
		}
		if resp.History.RouterVerdict != openVerdictNone || resp.History.SharedProxyVerdict != openVerdictNone {
			return fmt.Sprintf("当前在线会话未发现路由器或共享特征%s；但近 %d 天历史记录中曾出现相关观测（请注意动态 IP 复用归属）", acctSuffix, resp.History.WindowDays)
		}
		return "当前在线，未发现路由器或共享上网特征" + acctSuffix
	}
	switch resp.History.RouterVerdict {
	case openVerdictConfirmed:
		return fmt.Sprintf("当前不在线；近 %d 天历史记录中曾确认该 IP 使用过路由器", resp.History.WindowDays)
	case openVerdictSuspected:
		return fmt.Sprintf("当前不在线；近 %d 天历史记录中曾出现疑似路由器线索", resp.History.WindowDays)
	}
	switch resp.History.SharedProxyVerdict {
	case openVerdictConfirmed:
		return fmt.Sprintf("当前不在线；近 %d 天历史记录中曾确认存在共享上网行为", resp.History.WindowDays)
	case openVerdictSuspected:
		return fmt.Sprintf("当前不在线；近 %d 天历史记录中曾出现疑似共享上网线索", resp.History.WindowDays)
	}
	return fmt.Sprintf("当前不在线，且近 %d 天未发现该 IP 使用路由器或共享上网记录", resp.History.WindowDays)
}

func buildAccountSummaryText(resp OpenAccountRouterStatusResponse) string {
	if resp.Online {
		switch resp.RouterVerdict {
		case openVerdictConfirmed:
			if resp.VerdictScope == "current" {
				return fmt.Sprintf("账号当前在线（%d 台设备），已确认正在使用路由器", resp.OnlineDeviceCount)
			}
			return fmt.Sprintf("账号当前在线（%d 台设备），当前会话未发现路由器，但近 %d 天曾确认使用路由器", resp.OnlineDeviceCount, resp.History.WindowDays)
		case openVerdictSuspected:
			if resp.VerdictScope == "current" {
				return fmt.Sprintf("账号当前在线（%d 台设备），发现疑似路由器接入线索", resp.OnlineDeviceCount)
			}
			return fmt.Sprintf("账号当前在线（%d 台设备），近 %d 天曾出现疑似路由器线索", resp.OnlineDeviceCount, resp.History.WindowDays)
		}
		if resp.SharedProxyVerdict == openVerdictConfirmed {
			return fmt.Sprintf("账号当前在线（%d 台设备），未确认硬件路由器但已确认存在共享上网代理行为", resp.OnlineDeviceCount)
		}
		if resp.SharedProxyVerdict == openVerdictSuspected {
			return fmt.Sprintf("账号当前在线（%d 台设备），存在疑似共享上网特征", resp.OnlineDeviceCount)
		}
		return fmt.Sprintf("账号当前在线（%d 台设备），当前及近 %d 天未发现路由器或共享上网特征", resp.OnlineDeviceCount, resp.History.WindowDays)
	}
	switch resp.History.RouterVerdict {
	case openVerdictConfirmed:
		return fmt.Sprintf("账号当前不在线；近 %d 天历史记录中曾确认使用路由器", resp.History.WindowDays)
	case openVerdictSuspected:
		return fmt.Sprintf("账号当前不在线；近 %d 天历史记录中曾出现疑似路由器线索", resp.History.WindowDays)
	}
	switch resp.History.SharedProxyVerdict {
	case openVerdictConfirmed:
		return fmt.Sprintf("账号当前不在线；近 %d 天历史记录中曾确认存在共享上网行为", resp.History.WindowDays)
	case openVerdictSuspected:
		return fmt.Sprintf("账号当前不在线；近 %d 天历史记录中曾出现疑似共享上网线索", resp.History.WindowDays)
	}
	return fmt.Sprintf("账号当前不在线，且近 %d 天未发现路由器或共享上网记录", resp.History.WindowDays)
}

// lookupOpenOnlineIPExact 优先走 O(1) 精确索引查找单个在线 IP；
// 若底层 reader 仅实现旧分页接口，则完整翻页直至精确命中，避免模糊子串 + 小 Limit 截断短前缀 IP。
func (s *Server) lookupOpenOnlineIPExact(ctx context.Context, ip string) (store.OnlineIPItem, bool, string, error) {
	if exactReader, ok := s.reader.(store.OnlineIPExactReader); ok && exactReader != nil {
		return exactReader.GetOnlineIPExact(ctx, ip)
	}
	reader, ok := s.reader.(store.OnlineIPReader)
	if !ok || reader == nil {
		return store.OnlineIPItem{}, false, "", nil
	}
	asOf := ""
	for p := 1; p <= 50; p++ {
		if err := ctx.Err(); err != nil {
			return store.OnlineIPItem{}, false, asOf, err
		}
		onlinePage, err := reader.ListOnlineIPs(ctx, store.OnlineIPQuery{
			Q:     ip,
			Page:  p,
			Limit: 50,
		})
		if err != nil {
			return store.OnlineIPItem{}, false, asOf, err
		}
		if asOf == "" && onlinePage.AsOf != "" {
			asOf = onlinePage.AsOf
		}
		for _, item := range onlinePage.Items {
			if strings.EqualFold(strings.TrimSpace(item.IP), ip) {
				return item, true, asOf, nil
			}
		}
		if !onlinePage.Page.HasMore {
			break
		}
	}
	return store.OnlineIPItem{}, false, asOf, nil
}

// lookupOpenOnlineIPsByAccountExact 优先走 O(1) 精确索引返回目标账号名下全部当前在线 IP，
// 避免短前缀账号（如 202301）在模糊搜索中被前 50 条截断而误判离线。
func (s *Server) lookupOpenOnlineIPsByAccountExact(ctx context.Context, accountID string) ([]store.OnlineIPItem, string, error) {
	if exactReader, ok := s.reader.(store.OnlineIPExactReader); ok && exactReader != nil {
		return exactReader.ListOnlineIPsByAccountExact(ctx, accountID)
	}
	reader, ok := s.reader.(store.OnlineIPReader)
	if !ok || reader == nil {
		return nil, "", nil
	}
	asOf := ""
	matched := []store.OnlineIPItem{}
	for p := 1; p <= 50; p++ {
		if err := ctx.Err(); err != nil {
			return nil, asOf, err
		}
		page, err := reader.ListOnlineIPs(ctx, store.OnlineIPQuery{
			Q:     accountID,
			Page:  p,
			Limit: 50,
		})
		if err != nil {
			return nil, asOf, err
		}
		if asOf == "" && page.AsOf != "" {
			asOf = page.AsOf
		}
		for _, item := range page.Items {
			if strings.EqualFold(strings.TrimSpace(item.AccountID), accountID) {
				matched = append(matched, item)
			}
		}
		if !page.Page.HasMore {
			break
		}
	}
	return matched, asOf, nil
}

// lookupOpenRiskOnlineIPs 优先单次读取内存风险索引切片，消除最多 40 次全快照重扫与 1000 条截断。
func (s *Server) lookupOpenRiskOnlineIPs(ctx context.Context, q string) ([]store.OnlineIPItem, string, error) {
	if exactReader, ok := s.reader.(store.OnlineIPExactReader); ok && exactReader != nil {
		return exactReader.ListRiskOnlineIPs(ctx, q)
	}
	reader, ok := s.reader.(store.OnlineIPReader)
	if !ok || reader == nil {
		return nil, "", nil
	}
	asOf := ""
	out := []store.OnlineIPItem{}
	for _, scope := range []string{"confirmed", "suspected"} {
		for p := 1; p <= 50; p++ {
			if err := ctx.Err(); err != nil {
				return nil, asOf, err
			}
			res, err := reader.ListOnlineIPs(ctx, store.OnlineIPQuery{
				RiskScope: scope,
				Q:         q,
				Page:      p,
				Limit:     50,
			})
			if err != nil {
				return nil, asOf, err
			}
			if res.AsOf != "" {
				asOf = res.AsOf
			}
			out = append(out, res.Items...)
			if !res.Page.HasMore {
				break
			}
		}
	}
	return out, asOf, nil
}

// queryOpenIPRouterStatus 执行单 IP 实时 + 历史聚合查询（供 Open API 与 MCP 共用）。
func (s *Server) queryOpenIPRouterStatus(ctx context.Context, ip string, ipFamily string, days int) (OpenIPRouterStatusResponse, error) {
	return s.queryOpenIPRouterStatusWithOptions(ctx, ip, ipFamily, days, true)
}

func (s *Server) queryOpenIPRouterStatusWithOptions(ctx context.Context, ip string, ipFamily string, days int, includeHistory bool) (OpenIPRouterStatusResponse, error) {
	now := time.Now().UTC()
	since := now.Add(-time.Duration(days) * 24 * time.Hour)

	resp := OpenIPRouterStatusResponse{
		Query:              OpenIPQueryMeta{IP: ip, Days: days, IncludeHistory: includeHistory},
		AsOf:               now.Format(time.RFC3339Nano),
		RouterVerdict:      openVerdictNone,
		SharedProxyVerdict: openVerdictNone,
		VerdictScope:       openVerdictNone,
		Current: OpenCurrentIPStatus{
			Online:             false,
			IP:                 ip,
			IPFamily:           ipFamily,
			RouterVerdict:      openVerdictNone,
			SharedProxyVerdict: openVerdictNone,
			EvidenceSummary:    []string{},
		},
		History: OpenHistorySummary{
			WindowDays:         days,
			RouterVerdict:      openVerdictNone,
			SharedProxyVerdict: openVerdictNone,
			Records:            []OpenHistoricalRecord{},
		},
	}

	// 1. 实时状态：基于 O(1) 精确内存索引匹配目标 IP，失败时显式上抛，严禁静默吞错返回假离线。
	onlineItem, onlineFound, asOf, onlineErr := s.lookupOpenOnlineIPExact(ctx, ip)
	if onlineErr != nil {
		return OpenIPRouterStatusResponse{}, fmt.Errorf("查询在线 IP 实时状态失败: %w", onlineErr)
	}
	if asOf != "" {
		resp.AsOf = asOf
	}
	if onlineFound {
		resp.Current = onlineIPItemToOpenCurrent(onlineItem)
	}

	// 2. 近期历史：仅在 includeHistory=true 时查路由评估与共享行为观测（并启用 15s 短缓存免疫 PG 抖动）。
	historyRecords := []OpenHistoricalRecord{}
	if includeHistory {
		cacheKey := fmt.Sprintf("ip:%s:%d:%s:%t", ip, days, resp.Current.AccountID, resp.Current.Online)
		if cached, hit := globalOpenHistoryCache.get(cacheKey, now); hit {
			historyRecords = cached
		} else {
			seenKeys := map[string]bool{}
			if routerReader, ok := s.reader.(store.RouterObservationReader); ok && routerReader != nil {
				infraFalse := false
				page, err := routerReader.ListRouterObservations(ctx, store.RouterQuery{
					IP:                    ip,
					LastSeenFrom:          since.Format(time.RFC3339),
					IncludeCandidates:     true,
					IncludeExpired:        true,
					Infrastructure:        &infraFalse,
					SkipEndpointLibraries: true,
					SkipSharedSummary:     true,
					Limit:                 20,
				})
				if err != nil {
					return OpenIPRouterStatusResponse{}, fmt.Errorf("查询 IP 历史路由器评估失败: %w", err)
				}
				for _, item := range page.Items {
					rec := assessmentToHistoricalRecord(item, resp.Current.AccountID, resp.Current.Online)
					key := rec.Source + ":" + rec.RecordID
					if !seenKeys[key] {
						seenKeys[key] = true
						historyRecords = append(historyRecords, rec)
					}
				}
			}
			sharedRecords, sharedErr := s.fetchHistoricalSharedObservations(ctx, ip, "", since, resp.Current.AccountID, resp.Current.Online)
			if sharedErr != nil {
				return OpenIPRouterStatusResponse{}, fmt.Errorf("查询 IP 历史共享观测失败: %w", sharedErr)
			}
			for _, rec := range sharedRecords {
				key := rec.Source + ":" + rec.RecordID
				if !seenKeys[key] {
					seenKeys[key] = true
					historyRecords = append(historyRecords, rec)
				}
			}
			// 无 DB 回退：若无历史记录且提供 IPSharedRiskFallbackReader，补充共享回退摘要。
			if len(historyRecords) == 0 && !resp.Current.Online {
				if fb, ok := s.reader.(store.IPSharedRiskFallbackReader); ok && fb != nil {
					if snap, found, err := fb.GetIPSharedRiskFallback(ctx, ip); err == nil && found {
						updatedAt, parseErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(snap.UpdatedAt))
						if parseErr != nil {
							updatedAt, parseErr = time.Parse(time.RFC3339, strings.TrimSpace(snap.UpdatedAt))
						}
						if parseErr != nil || !updatedAt.Before(since) {
							v := openVerdictSuspected
							if strings.EqualFold(snap.Level, "high") || strings.EqualFold(snap.Level, "confirmed") || snap.Score >= 80 {
								v = openVerdictConfirmed
							}
							summaryLines := []string{}
							if strings.TrimSpace(snap.Summary) != "" {
								summaryLines = append(summaryLines, strings.TrimSpace(snap.Summary))
							}
							historyRecords = append(historyRecords, OpenHistoricalRecord{
								Source:             "shared_observation",
								RecordID:           "risk:" + ip,
								IP:                 ip,
								AccountID:          snap.AccountID,
								RouterVerdict:      openVerdictNone,
								SharedProxyVerdict: v,
								Confidence:         snap.Score,
								EvidenceSummary:    summaryLines,
								LastSeen:           snap.UpdatedAt,
							})
						}
					}
				}
			}
			sort.Slice(historyRecords, func(i, j int) bool {
				return historyRecords[i].LastSeen > historyRecords[j].LastSeen
			})
			if s.openQueryDB() != nil {
				globalOpenHistoryCache.set(cacheKey, historyRecords, now)
			}
		}
	}

	for _, rec := range historyRecords {
		resp.History.RouterVerdict = maxVerdict(resp.History.RouterVerdict, rec.RouterVerdict)
		resp.History.SharedProxyVerdict = maxVerdict(resp.History.SharedProxyVerdict, rec.SharedProxyVerdict)
	}
	resp.History.Records = historyRecords
	resp.History.RecordCount = len(historyRecords)

	// 3. 顶层主结论：当前在线时以当前实时结论为主（避免动态 IP 前任用户的历史污染当前无辜用户），
	//    当前不在线时才回退展示历史窗口结论并显式标记 verdict_scope = "history"。
	if resp.Current.Online {
		resp.RouterVerdict = resp.Current.RouterVerdict
		resp.SharedProxyVerdict = resp.Current.SharedProxyVerdict
		if resp.RouterVerdict != openVerdictNone || resp.SharedProxyVerdict != openVerdictNone {
			resp.VerdictScope = "current"
		}
	} else {
		resp.RouterVerdict = resp.History.RouterVerdict
		resp.SharedProxyVerdict = resp.History.SharedProxyVerdict
		if resp.RouterVerdict != openVerdictNone || resp.SharedProxyVerdict != openVerdictNone {
			resp.VerdictScope = "history"
		}
	}
	resp.UsingRouter = resp.RouterVerdict == openVerdictConfirmed
	resp.SuspectedRouter = resp.RouterVerdict == openVerdictConfirmed || resp.RouterVerdict == openVerdictSuspected
	resp.UsingSharedProxy = resp.SharedProxyVerdict == openVerdictConfirmed
	resp.Summary = buildIPSummaryText(resp)
	return resp, nil
}

// queryOpenAccountRouterStatus 执行单账号实时 + 历史聚合查询（供 Open API 与 MCP 共用）。
func (s *Server) queryOpenAccountRouterStatus(ctx context.Context, accountID string, days int) (OpenAccountRouterStatusResponse, error) {
	return s.queryOpenAccountRouterStatusWithOptions(ctx, accountID, days, true)
}

func (s *Server) queryOpenAccountRouterStatusWithOptions(ctx context.Context, accountID string, days int, includeHistory bool) (OpenAccountRouterStatusResponse, error) {
	now := time.Now().UTC()
	since := now.Add(-time.Duration(days) * 24 * time.Hour)

	resp := OpenAccountRouterStatusResponse{
		Query:              OpenAccountQueryMeta{AccountID: accountID, Days: days, IncludeHistory: includeHistory},
		AsOf:               now.Format(time.RFC3339Nano),
		RouterVerdict:      openVerdictNone,
		SharedProxyVerdict: openVerdictNone,
		VerdictScope:       openVerdictNone,
		OnlineDevices:      []OpenCurrentIPStatus{},
		History: OpenHistorySummary{
			WindowDays:         days,
			RouterVerdict:      openVerdictNone,
			SharedProxyVerdict: openVerdictNone,
			Records:            []OpenHistoricalRecord{},
		},
	}

	currentRouterVerdict := openVerdictNone
	currentSharedVerdict := openVerdictNone

	// 1. 实时在线：通过精确索引查询该账号名下全部当前认证在线 IP，失败时显式上抛。
	onlineItems, asOf, onlineErr := s.lookupOpenOnlineIPsByAccountExact(ctx, accountID)
	if onlineErr != nil {
		return OpenAccountRouterStatusResponse{}, fmt.Errorf("查询账号在线设备失败: %w", onlineErr)
	}
	if asOf != "" {
		resp.AsOf = asOf
	}
	resp.OnlineDevices = mergeOpenOnlineDevices(onlineItems)
	for _, cur := range resp.OnlineDevices {
		if resp.CampusID == "" && cur.CampusID != "" {
			resp.CampusID = cur.CampusID
		}
		currentRouterVerdict = maxVerdict(currentRouterVerdict, cur.RouterVerdict)
		currentSharedVerdict = maxVerdict(currentSharedVerdict, cur.SharedProxyVerdict)
	}
	resp.OnlineDeviceCount = len(resp.OnlineDevices)
	resp.Online = resp.OnlineDeviceCount > 0

	// 2. 近期历史：仅在 includeHistory=true 时查历史路由评估与共享观测（并启用 15s 短缓存）。
	historyRecords := []OpenHistoricalRecord{}
	if includeHistory {
		cacheKey := fmt.Sprintf("acct:%s:%d:%t", strings.ToLower(accountID), days, resp.Online)
		if cached, hit := globalOpenHistoryCache.get(cacheKey, now); hit {
			historyRecords = cached
		} else {
			seenKeys := map[string]bool{}
			if routerReader, ok := s.reader.(store.RouterObservationReader); ok && routerReader != nil {
				infraFalse := false
				seedEndpoints := make([]string, 0, len(resp.OnlineDevices))
				seedMACs := make([]string, 0, len(resp.OnlineDevices))
				for _, dev := range resp.OnlineDevices {
					if ep := strings.TrimSpace(dev.EndpointID); ep != "" {
						seedEndpoints = append(seedEndpoints, ep)
					}
					if mac := strings.TrimSpace(dev.MAC); mac != "" {
						seedMACs = append(seedMACs, mac)
					}
				}
				page, err := routerReader.ListRouterObservations(ctx, store.RouterQuery{
					AccountID:             accountID,
					SeedEndpoints:         seedEndpoints,
					SeedMACs:              seedMACs,
					LastSeenFrom:          since.Format(time.RFC3339),
					IncludeCandidates:     true,
					IncludeExpired:        true,
					Infrastructure:        &infraFalse,
					SkipAuthBindings:      true,
					SkipEndpointLibraries: true,
					SkipSharedSummary:     true,
					Limit:                 30,
				})
				if err != nil {
					return OpenAccountRouterStatusResponse{}, fmt.Errorf("查询账号历史路由器评估失败: %w", err)
				}
				for _, item := range page.Items {
					rec := assessmentToHistoricalRecord(item, accountID, resp.Online)
					// 按账号精准关联返回的评估（含离线历史评估 AuthBindings 为空场景）均归属目标账号。
					rec.AccountID = accountID
					if resp.Online && rec.MatchesCurrentAccount == nil {
						same := true
						rec.MatchesCurrentAccount = &same
					}
					key := rec.Source + ":" + rec.RecordID
					if !seenKeys[key] {
						seenKeys[key] = true
						historyRecords = append(historyRecords, rec)
					}
				}
			}
			sharedRecords, sharedErr := s.fetchHistoricalSharedObservations(ctx, "", accountID, since, accountID, resp.Online)
			if sharedErr != nil {
				return OpenAccountRouterStatusResponse{}, fmt.Errorf("查询账号历史共享观测失败: %w", sharedErr)
			}
			for _, rec := range sharedRecords {
				key := rec.Source + ":" + rec.RecordID
				if !seenKeys[key] {
					seenKeys[key] = true
					historyRecords = append(historyRecords, rec)
				}
			}
			sort.Slice(historyRecords, func(i, j int) bool {
				return historyRecords[i].LastSeen > historyRecords[j].LastSeen
			})
			if s.openQueryDB() != nil {
				globalOpenHistoryCache.set(cacheKey, historyRecords, now)
			}
		}
	}
	for _, rec := range historyRecords {
		resp.History.RouterVerdict = maxVerdict(resp.History.RouterVerdict, rec.RouterVerdict)
		resp.History.SharedProxyVerdict = maxVerdict(resp.History.SharedProxyVerdict, rec.SharedProxyVerdict)
	}
	resp.History.Records = historyRecords
	resp.History.RecordCount = len(historyRecords)

	// 3. 账号归属不存在动态 IP 复用错配，因此当前无命中或仅 suspected 而近 N 天历史已 confirmed 时，
	//    综合展示更强结论并明确 verdict_scope（历史升级时标记为 history）。
	if currentRouterVerdict != openVerdictNone || currentSharedVerdict != openVerdictNone {
		resp.RouterVerdict = currentRouterVerdict
		resp.SharedProxyVerdict = currentSharedVerdict
		resp.VerdictScope = "current"
		if verdictRank(resp.History.RouterVerdict) > verdictRank(resp.RouterVerdict) {
			resp.RouterVerdict = resp.History.RouterVerdict
			resp.VerdictScope = "history"
		}
		if verdictRank(resp.History.SharedProxyVerdict) > verdictRank(resp.SharedProxyVerdict) {
			resp.SharedProxyVerdict = resp.History.SharedProxyVerdict
			resp.VerdictScope = "history"
		}
	} else if resp.History.RouterVerdict != openVerdictNone || resp.History.SharedProxyVerdict != openVerdictNone {
		resp.RouterVerdict = resp.History.RouterVerdict
		resp.SharedProxyVerdict = resp.History.SharedProxyVerdict
		resp.VerdictScope = "history"
	}
	resp.UsingRouter = resp.RouterVerdict == openVerdictConfirmed
	resp.SuspectedRouter = resp.RouterVerdict == openVerdictConfirmed || resp.RouterVerdict == openVerdictSuspected
	resp.UsingSharedProxy = resp.SharedProxyVerdict == openVerdictConfirmed
	resp.Summary = buildAccountSummaryText(resp)
	return resp, nil
}

// queryOpenBatchRouterStatus 校验去重并以有界并发池执行批量查询（供 Open API 与 MCP 共用），
// 任意目标查询失败或超时立即中止并向上返回错误，严禁把超时后未完成目标静默返回 none。
func (s *Server) queryOpenBatchRouterStatus(ctx context.Context, req OpenBatchRouterStatusRequest) (OpenBatchRouterStatusResponse, string, string, error) {
	totalItems := len(req.IPs) + len(req.AccountIDs)
	if totalItems == 0 {
		return OpenBatchRouterStatusResponse{}, "empty_batch_request", "ips 与 account_ids 不能同时为空", nil
	}
	if totalItems > openMaxBatchItems {
		return OpenBatchRouterStatusResponse{}, "batch_limit_exceeded", fmt.Sprintf("单次批量查询最多支持 %d 个目标", openMaxBatchItems), nil
	}
	days := req.Days
	if days == 0 {
		days = openDefaultWindowDays
	}
	if days < 1 || days > openMaxWindowDays {
		return OpenBatchRouterStatusResponse{}, "invalid_days", fmt.Sprintf("days 必须是 1 到 %d 之间的整数", openMaxWindowDays), nil
	}
	includeHistory := true
	if req.IncludeHistory != nil {
		includeHistory = *req.IncludeHistory
	}

	type ipTarget struct {
		ip     string
		family string
	}
	ipTargets := make([]ipTarget, 0, len(req.IPs))
	seenIP := make(map[string]bool, len(req.IPs))
	for _, rawIP := range req.IPs {
		ip, family, ok := normalizeOpenIP(rawIP)
		if !ok {
			return OpenBatchRouterStatusResponse{}, "invalid_ip", "批量参数中包含非法 IP: " + strings.TrimSpace(rawIP), nil
		}
		if seenIP[ip] {
			continue
		}
		seenIP[ip] = true
		ipTargets = append(ipTargets, ipTarget{ip: ip, family: family})
	}
	acctTargets := make([]string, 0, len(req.AccountIDs))
	seenAcct := make(map[string]bool, len(req.AccountIDs))
	for _, rawAcct := range req.AccountIDs {
		acct := strings.TrimSpace(rawAcct)
		if acct == "" || len(acct) > 128 {
			return OpenBatchRouterStatusResponse{}, "invalid_account_id", "批量参数中包含无效账号", nil
		}
		if seenAcct[acct] {
			continue
		}
		seenAcct[acct] = true
		acctTargets = append(acctTargets, acct)
	}

	ipResults := make([]OpenIPRouterStatusResponse, len(ipTargets))
	acctResults := make([]OpenAccountRouterStatusResponse, len(acctTargets))

	batchCtx, batchCancel := context.WithCancel(ctx)
	defer batchCancel()

	type workItem struct {
		isAccount bool
		idx       int
	}
	workCh := make(chan workItem, len(ipTargets)+len(acctTargets))
	for i := range ipTargets {
		workCh <- workItem{isAccount: false, idx: i}
	}
	for i := range acctTargets {
		workCh <- workItem{isAccount: true, idx: i}
	}
	close(workCh)

	workers := openBatchConcurrency
	if n := len(ipTargets) + len(acctTargets); n < workers {
		workers = n
	}
	if workers < 1 {
		workers = 1
	}

	var (
		firstErr error
		errOnce  sync.Once
		wg       sync.WaitGroup
	)
	recordErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			batchCancel()
		})
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range workCh {
				if batchCtx.Err() != nil {
					recordErr(batchCtx.Err())
					return
				}
				if !item.isAccount {
					target := ipTargets[item.idx]
					res, err := s.queryOpenIPRouterStatusWithOptions(batchCtx, target.ip, target.family, days, includeHistory)
					if err != nil {
						recordErr(err)
						return
					}
					ipResults[item.idx] = res
				} else {
					res, err := s.queryOpenAccountRouterStatusWithOptions(batchCtx, acctTargets[item.idx], days, includeHistory)
					if err != nil {
						recordErr(err)
						return
					}
					acctResults[item.idx] = res
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return OpenBatchRouterStatusResponse{}, "", "", firstErr
	}

	return OpenBatchRouterStatusResponse{
		AsOf:     time.Now().UTC().Format(time.RFC3339Nano),
		Days:     days,
		IPs:      ipResults,
		Accounts: acctResults,
	}, "", "", nil
}

// queryOpenRouterList 分页拉取当前在线或近 N 天路由器与共享名单（供 Open API 与 MCP 共用）。
func (s *Server) queryOpenRouterList(ctx context.Context, verdictFilter, categoryFilter string, onlineOnly bool, days int, q string, page, limit int) (OpenRouterListResponse, error) {
	now := time.Now().UTC()
	since := now.Add(-time.Duration(days) * 24 * time.Hour)
	asOf := now.Format(time.RFC3339Nano)
	qLower := strings.ToLower(strings.TrimSpace(q))

	itemsMap := map[string]OpenRouterListItem{}
	mergeItem := func(candidate OpenRouterListItem) {
		key := openPhysicalDeviceKeyFromFields(candidate.MAC, candidate.EndpointID, candidate.IP)
		if existing, ok := itemsMap[key]; ok {
			candidateStrongerRouter := verdictRank(candidate.RouterVerdict) > verdictRank(existing.RouterVerdict)
			candidatePromotesOnline := candidate.Online && !existing.Online

			existing.Online = existing.Online || candidate.Online
			existing.IP, existing.IPFamily, existing.IPv4, existing.IPv6, existing.IPs = mergeOpenIPs(
				OpenCurrentIPStatus{IP: existing.IP, IPFamily: existing.IPFamily, IPv4: existing.IPv4, IPv6: existing.IPv6, IPs: existing.IPs},
				OpenCurrentIPStatus{IP: candidate.IP, IPFamily: candidate.IPFamily, IPv4: candidate.IPv4, IPv6: candidate.IPv6, IPs: candidate.IPs},
			)
			existing.RouterVerdict = maxVerdict(existing.RouterVerdict, candidate.RouterVerdict)
			existing.SharedProxyVerdict = maxVerdict(existing.SharedProxyVerdict, candidate.SharedProxyVerdict)
			if candidate.Confidence > existing.Confidence {
				existing.Confidence = candidate.Confidence
			}
			existing.EvidenceSummary = mergeOpenEvidence(existing.EvidenceSummary, candidate.EvidenceSummary)
			if (strings.TrimSpace(existing.AccountID) == "" || candidatePromotesOnline) && strings.TrimSpace(candidate.AccountID) != "" {
				existing.AccountID = candidate.AccountID
			}
			if (strings.TrimSpace(existing.CampusID) == "" || candidatePromotesOnline) && strings.TrimSpace(candidate.CampusID) != "" {
				existing.CampusID = candidate.CampusID
			}
			if strings.TrimSpace(existing.EndpointID) == "" && strings.TrimSpace(candidate.EndpointID) != "" {
				existing.EndpointID = candidate.EndpointID
			}
			if strings.TrimSpace(existing.MAC) == "" && strings.TrimSpace(candidate.MAC) != "" {
				existing.MAC = candidate.MAC
			}
			if (strings.TrimSpace(existing.VLAN) == "" || candidatePromotesOnline) && strings.TrimSpace(candidate.VLAN) != "" {
				existing.VLAN = candidate.VLAN
			}
			if (strings.TrimSpace(existing.NASIP) == "" || candidatePromotesOnline) && strings.TrimSpace(candidate.NASIP) != "" {
				existing.NASIP = candidate.NASIP
			}
			if (!isValidOpenMetaValue(existing.Brand) || candidateStrongerRouter) && isValidOpenMetaValue(candidate.Brand) {
				existing.Brand = candidate.Brand
			}
			if (!isValidOpenMetaValue(existing.Model) || candidateStrongerRouter) && isValidOpenMetaValue(candidate.Model) {
				existing.Model = candidate.Model
			}
			existing.LastSeen = pickLaterOpenTime(existing.LastSeen, candidate.LastSeen)
			itemsMap[key] = existing
			return
		}
		itemsMap[key] = candidate
	}

	// 1. 单次读取当前在线快照中的全部风险设备（confirmed/suspected/router），按物理终端合并双栈后再入表。
	riskRows, riskAsOf, riskErr := s.lookupOpenRiskOnlineIPs(ctx, q)
	if riskErr != nil {
		return OpenRouterListResponse{}, fmt.Errorf("查询当前在线路由器/共享名单失败: %w", riskErr)
	}
	if riskAsOf != "" {
		asOf = riskAsOf
	}
	for _, cur := range mergeOpenOnlineDevices(riskRows) {
		if cur.RouterVerdict == openVerdictNone && cur.SharedProxyVerdict == openVerdictNone {
			continue
		}
		mergeItem(OpenRouterListItem{
			Online:             true,
			IP:                 cur.IP,
			IPFamily:           cur.IPFamily,
			IPv4:               cur.IPv4,
			IPv6:               cur.IPv6,
			IPs:                cur.IPs,
			AccountID:          cur.AccountID,
			CampusID:           cur.CampusID,
			EndpointID:         cur.EndpointID,
			MAC:                cur.MAC,
			VLAN:               cur.VLAN,
			NASIP:              cur.NASIP,
			RouterVerdict:      cur.RouterVerdict,
			SharedProxyVerdict: cur.SharedProxyVerdict,
			Brand:              cur.Brand,
			Model:              cur.Model,
			Confidence:         cur.Confidence,
			EvidenceSummary:    cur.EvidenceSummary,
			LastSeen:           cur.LastSeen,
		})
	}

	// 2. 若包含离线历史，按 seek 游标完整补充近 days 天内的路由评估记录（最多 5 页 / 500 条），不再硬截断 100 条或静默吞错。
	if !onlineOnly {
		if routerReader, ok := s.reader.(store.RouterObservationReader); ok && routerReader != nil {
			infraFalse := false
			seekCursor := ""
			for p := 0; p < 5; p++ {
				if err := ctx.Err(); err != nil {
					return OpenRouterListResponse{}, err
				}
				res, err := routerReader.ListRouterObservations(ctx, store.RouterQuery{
					Keyword:               q,
					LastSeenFrom:          since.Format(time.RFC3339),
					IncludeCandidates:     true,
					Infrastructure:        &infraFalse,
					SkipEndpointLibraries: true,
					SkipSharedSummary:     true,
					SeekCursor:            seekCursor,
					Limit:                 100,
				})
				if err != nil {
					return OpenRouterListResponse{}, fmt.Errorf("查询历史路由器评估列表失败: %w", err)
				}
				for _, a := range res.Items {
					rec := assessmentToHistoricalRecord(a, "", false)
					if rec.RouterVerdict == openVerdictNone && rec.SharedProxyVerdict == openVerdictNone {
						continue
					}
					ip := strings.TrimSpace(rec.IP)
					var family, ipv4, ipv6 string
					var ips []string
					if ip != "" {
						if normIP, fam, ok := normalizeOpenIP(ip); ok {
							ip = normIP
							family = fam
							if fam == "ipv4" {
								ipv4 = normIP
							} else if fam == "ipv6" {
								ipv6 = normIP
							}
						}
						ips = []string{ip}
					}
					mergeItem(OpenRouterListItem{
						Online:             false,
						IP:                 ip,
						IPFamily:           family,
						IPv4:               ipv4,
						IPv6:               ipv6,
						IPs:                ips,
						AccountID:          rec.AccountID,
						EndpointID:         a.EndpointID,
						MAC:                rec.MAC,
						VLAN:               rec.VLAN,
						RouterVerdict:      rec.RouterVerdict,
						SharedProxyVerdict: rec.SharedProxyVerdict,
						Brand:              rec.Brand,
						Model:              rec.Model,
						Confidence:         rec.Confidence,
						EvidenceSummary:    rec.EvidenceSummary,
						LastSeen:           rec.LastSeen,
					})
				}
				if !res.Page.HasMore || res.Page.NextCursor == nil || strings.TrimSpace(*res.Page.NextCursor) == "" {
					break
				}
				seekCursor = strings.TrimSpace(*res.Page.NextCursor)
			}
		}
	}

	counts := OpenRouterListCounts{}
	filtered := make([]OpenRouterListItem, 0, len(itemsMap))
	for _, item := range itemsMap {
		if qLower != "" {
			fields := append([]string{item.IP, item.IPv4, item.IPv6, item.AccountID, item.MAC, item.Brand, item.Model, item.VLAN}, item.IPs...)
			blob := strings.ToLower(strings.Join(fields, " "))
			if !strings.Contains(blob, qLower) {
				continue
			}
		}
		counts.Total++
		if item.Online {
			counts.Online++
		}
		if item.RouterVerdict == openVerdictConfirmed {
			counts.RouterConfirmed++
		} else if item.RouterVerdict == openVerdictSuspected {
			counts.RouterSuspected++
		}
		if item.SharedProxyVerdict == openVerdictConfirmed {
			counts.SharedConfirmed++
		} else if item.SharedProxyVerdict == openVerdictSuspected {
			counts.SharedSuspected++
		}

		// 按 category 过滤
		switch categoryFilter {
		case "router":
			if item.RouterVerdict == openVerdictNone {
				continue
			}
		case "shared_proxy":
			if item.SharedProxyVerdict == openVerdictNone {
				continue
			}
		}
		// 按 verdict 过滤
		effective := maxVerdict(item.RouterVerdict, item.SharedProxyVerdict)
		if categoryFilter == "router" {
			effective = item.RouterVerdict
		} else if categoryFilter == "shared_proxy" {
			effective = item.SharedProxyVerdict
		}
		if verdictFilter == openVerdictConfirmed && effective != openVerdictConfirmed {
			continue
		}
		if verdictFilter == openVerdictSuspected && effective != openVerdictSuspected {
			continue
		}
		filtered = append(filtered, item)
	}

	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Online != filtered[j].Online {
			return filtered[i].Online
		}
		ri := verdictRank(maxVerdict(filtered[i].RouterVerdict, filtered[i].SharedProxyVerdict))
		rj := verdictRank(maxVerdict(filtered[j].RouterVerdict, filtered[j].SharedProxyVerdict))
		if ri != rj {
			return ri > rj
		}
		if filtered[i].Confidence != filtered[j].Confidence {
			return filtered[i].Confidence > filtered[j].Confidence
		}
		if filtered[i].LastSeen != filtered[j].LastSeen {
			return filtered[i].LastSeen > filtered[j].LastSeen
		}
		return filtered[i].IP < filtered[j].IP
	})

	total := len(filtered)
	start := (page - 1) * limit
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	return OpenRouterListResponse{
		AsOf:   asOf,
		Counts: counts,
		Items:  filtered[start:end],
		Page: OpenRouterListPage{
			Page:    page,
			Limit:   limit,
			Total:   total,
			HasMore: end < total,
		},
	}, nil
}

func writeOpenQueryError(w http.ResponseWriter, err error) {
	if errors.Is(err, context.DeadlineExceeded) {
		writeError(w, http.StatusServiceUnavailable, "open_query_timeout", "开放查询超时，请稍后重试或缩小查询窗口")
		return
	}
	writeError(w, http.StatusServiceUnavailable, "open_query_unavailable", "开放查询暂不可用，请稍后重试")
}

// handleOpenAPI 统一分发 /api/v1/open/* 只读开放查询接口。
func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case r.Method == http.MethodGet && path == "/open/router-status/by-ip":
		rawIP := r.URL.Query().Get("ip")
		ip, family, ok := normalizeOpenIP(rawIP)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_ip", "请提供合法的 IPv4 或 IPv6 地址")
			return
		}
		days, err := parseOpenDays(r.URL.Query().Get("days"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_days", err.Error())
			return
		}
		includeHistory := true
		if rawHist := strings.TrimSpace(r.URL.Query().Get("include_history")); rawHist != "" {
			parsed, parseErr := strconv.ParseBool(rawHist)
			if parseErr != nil {
				writeError(w, http.StatusBadRequest, "invalid_include_history", "include_history 必须是 true 或 false")
				return
			}
			includeHistory = parsed
		}
		setAPITokenCallTrace(r.Context(), "", "ip="+ip)
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		resp, qErr := s.queryOpenIPRouterStatusWithOptions(ctx, ip, family, days, includeHistory)
		if qErr != nil {
			writeOpenQueryError(w, qErr)
			return
		}
		writeJSON(w, http.StatusOK, resp)

	case r.Method == http.MethodGet && path == "/open/router-status/by-account":
		accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
		if accountID == "" || len(accountID) > 128 {
			writeError(w, http.StatusBadRequest, "invalid_account_id", "请提供有效的认证账号")
			return
		}
		days, err := parseOpenDays(r.URL.Query().Get("days"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_days", err.Error())
			return
		}
		includeHistory := true
		if rawHist := strings.TrimSpace(r.URL.Query().Get("include_history")); rawHist != "" {
			parsed, parseErr := strconv.ParseBool(rawHist)
			if parseErr != nil {
				writeError(w, http.StatusBadRequest, "invalid_include_history", "include_history 必须是 true 或 false")
				return
			}
			includeHistory = parsed
		}
		setAPITokenCallTrace(r.Context(), "", "account="+accountID)
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		resp, qErr := s.queryOpenAccountRouterStatusWithOptions(ctx, accountID, days, includeHistory)
		if qErr != nil {
			writeOpenQueryError(w, qErr)
			return
		}
		writeJSON(w, http.StatusOK, resp)

	case r.Method == http.MethodPost && path == "/open/router-status/batch":
		var req OpenBatchRouterStatusRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_batch_request", "批量查询请求体格式无效")
			return
		}
		setAPITokenCallTrace(r.Context(), "", fmt.Sprintf("batch:%dip,%dacct", len(req.IPs), len(req.AccountIDs)))
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		resp, errCode, errMsg, qErr := s.queryOpenBatchRouterStatus(ctx, req)
		if errCode != "" {
			writeError(w, http.StatusBadRequest, errCode, errMsg)
			return
		}
		if qErr != nil {
			writeOpenQueryError(w, qErr)
			return
		}
		writeJSON(w, http.StatusOK, resp)

	case r.Method == http.MethodGet && path == "/open/routers":
		values := r.URL.Query()
		verdict := strings.ToLower(strings.TrimSpace(values.Get("verdict")))
		switch verdict {
		case "", "all", openVerdictConfirmed, openVerdictSuspected:
		default:
			writeError(w, http.StatusBadRequest, "invalid_verdict", "verdict 仅支持 all / confirmed / suspected")
			return
		}
		category := strings.ToLower(strings.TrimSpace(values.Get("category")))
		switch category {
		case "", "all", "router", "shared_proxy":
		default:
			writeError(w, http.StatusBadRequest, "invalid_category", "category 仅支持 all / router / shared_proxy")
			return
		}
		onlineOnly := true
		if raw := strings.TrimSpace(values.Get("online_only")); raw != "" {
			parsed, err := strconv.ParseBool(raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_online_only", "online_only 必须是 true 或 false")
				return
			}
			onlineOnly = parsed
		}
		days, err := parseOpenDays(values.Get("days"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_days", err.Error())
			return
		}
		page, err := boundedInt(values.Get("page"), 1, 1, 100000)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_page", "page 参数无效")
			return
		}
		limit, err := boundedInt(values.Get("limit"), 20, 1, 100)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit 必须在 1 到 100 之间")
			return
		}
		qStr := strings.TrimSpace(values.Get("q"))
		if qStr != "" {
			setAPITokenCallTrace(r.Context(), "", "q="+qStr)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		resp, qErr := s.queryOpenRouterList(ctx, verdict, category, onlineOnly, days, qStr, page, limit)
		if qErr != nil {
			writeOpenQueryError(w, qErr)
			return
		}
		writeJSON(w, http.StatusOK, resp)

	case r.Method == http.MethodGet && (path == "/open/docs/guide.md" || path == "/open/docs/openapi.yaml"):
		s.handleOpenAPIDocs(w, r, path)

	default:
		writeError(w, http.StatusNotFound, "not_found", "open api endpoint not found")
	}
}
