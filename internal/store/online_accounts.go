package store

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// OnlineAccountQuery 定义「认证在线账号与终端」主列表的筛选与分页参数。
type OnlineAccountQuery struct {
	RiskScope  string
	Q          string
	DeviceType string
	Brand      string
	Page       int
	Limit      int
	Refresh    bool
}

// OnlineAccountTypeCount 表示某在线账号名下按设备类型汇总的台数。
type OnlineAccountTypeCount struct {
	DeviceType string `json:"device_type"`
	Count      int    `json:"count"`
}

// OnlineAccountDevice 表示某认证在线账号名下合并 IPv4/IPv6 双栈后的一台在线终端。
type OnlineAccountDevice struct {
	DeviceKey       string   `json:"device_key"`
	EndpointID      string   `json:"endpoint_id,omitempty"`
	MAC             string   `json:"mac,omitempty"`
	IPv4            string   `json:"ipv4,omitempty"`
	IPv6            string   `json:"ipv6,omitempty"`
	IPs             []string `json:"ips"`
	VLAN            string   `json:"vlan,omitempty"`
	NASIP           string   `json:"nas_ip,omitempty"`
	StartedAt       string   `json:"started_at,omitempty"`
	LastConfirmedAt string   `json:"last_confirmed_at,omitempty"`
	LastSeen        string   `json:"last_seen,omitempty"`
	DeviceName      string   `json:"device_name,omitempty"`
	DeviceType      string   `json:"device_type,omitempty"`
	Brand           string   `json:"brand,omitempty"`
	Model           string   `json:"model,omitempty"`
	OSFamily        string   `json:"os_family,omitempty"`
	ConfidenceScore float64  `json:"confidence_score,omitempty"`
	ConfidenceTier  int      `json:"confidence_tier,omitempty"`
	IsRouter        bool     `json:"is_router"`
	RouterStatus    string   `json:"router_status,omitempty"`
	RouterBrand     string   `json:"router_brand,omitempty"`
	RouterModel     string   `json:"router_model,omitempty"`
	SharedOutcome   string   `json:"shared_outcome,omitempty"`
	SharedBasis     string   `json:"shared_basis,omitempty"`
}

// OnlineAccountItem 表示防代理主列表中的一行「当前认证在线账号」。
type OnlineAccountItem struct {
	AccountID         string                   `json:"account_id"`
	CampusID          string                   `json:"campus_id,omitempty"`
	DeviceCount       int                      `json:"device_count"`
	SessionCount      int                      `json:"session_count"`
	RiskStatus        string                   `json:"risk_status"`
	RiskReason        string                   `json:"risk_reason,omitempty"`
	HasRouter         bool                     `json:"has_router"`
	IPs               []string                 `json:"ips"`
	VLANs             []string                 `json:"vlans,omitempty"`
	NASIPs            []string                 `json:"nas_ips,omitempty"`
	DeviceTypeSummary []OnlineAccountTypeCount `json:"device_type_summary,omitempty"`
	LatestStartedAt   string                   `json:"latest_started_at,omitempty"`
	LastConfirmedAt   string                   `json:"last_confirmed_at,omitempty"`
	LastFindingAt     string                   `json:"last_finding_at,omitempty"`
	Devices           []OnlineAccountDevice    `json:"devices"`
	searchBlob        string                   // 预构建小写检索串，用于内存毫秒级过滤
	typeSet           map[string]struct{}      // 预构建设备类型集合
	brandSet          map[string]struct{}      // 预构建小写品牌集合
}

// OnlineAccountCounts 表示顶部快捷分组胶囊与盘子汇总数字。
type OnlineAccountCounts struct {
	TotalAccounts int `json:"total_accounts"`
	TotalDevices  int `json:"total_devices"`
	Confirmed     int `json:"confirmed"`
	Suspected     int `json:"suspected"`
	MultiDevice   int `json:"multi_device"`
	Normal        int `json:"normal"`
	Exempt        int `json:"exempt"`
}

// OnlineAccountFacets 表示当前在线盘子的筛选候选项。
type OnlineAccountFacets struct {
	Brands      []string `json:"brands"`
	DeviceTypes []string `json:"device_types"`
}

// OnlineAccountPage 表示在线账号列表的分页元信息。
type OnlineAccountPage struct {
	Page    int  `json:"page"`
	Limit   int  `json:"limit"`
	Total   int  `json:"total"`
	HasMore bool `json:"has_more"`
}

// OnlineAccountListResponse 是 GET /api/v1/online-accounts 的完整响应结构。
type OnlineAccountListResponse struct {
	AsOf              string              `json:"as_of"`
	IdentityConnected bool                `json:"identity_connected"`
	Counts            OnlineAccountCounts `json:"counts"`
	Facets            OnlineAccountFacets `json:"facets"`
	Items             []OnlineAccountItem `json:"items"`
	Page              OnlineAccountPage   `json:"page"`
}

// OnlineIPQuery 定义「认证在线 IP」主列表的筛选与分页参数。
type OnlineIPQuery struct {
	RiskScope  string
	IPFamily   string
	Q          string
	DeviceType string
	Brand      string
	Page       int
	Limit      int
	Refresh    bool
}

// OnlineIPItem 表示防代理主列表中的一行「当前认证在线 IP」（严格一 IP 一行，IPv4 与 IPv6 独立展示）。
type OnlineIPItem struct {
	IP              string  `json:"ip"`
	IPFamily        string  `json:"ip_family"`
	AccountID       string  `json:"account_id"`
	CampusID        string  `json:"campus_id,omitempty"`
	EndpointID      string  `json:"endpoint_id,omitempty"`
	MAC             string  `json:"mac,omitempty"`
	VLAN            string  `json:"vlan,omitempty"`
	NASIP           string  `json:"nas_ip,omitempty"`
	DeviceName      string  `json:"device_name,omitempty"`
	DeviceType      string  `json:"device_type,omitempty"`
	Brand           string  `json:"brand,omitempty"`
	Model           string  `json:"model,omitempty"`
	OSFamily        string  `json:"os_family,omitempty"`
	ConfidenceScore float64 `json:"confidence_score,omitempty"`
	ConfidenceTier  int     `json:"confidence_tier,omitempty"`
	IsRouter        bool    `json:"is_router"`
	RouterStatus    string  `json:"router_status,omitempty"`
	RouterBrand     string  `json:"router_brand,omitempty"`
	RouterModel     string  `json:"router_model,omitempty"`
	RiskStatus      string  `json:"risk_status"`
	RiskReason      string  `json:"risk_reason,omitempty"`
	SharedOutcome   string  `json:"shared_outcome,omitempty"`
	SharedBasis     string  `json:"shared_basis,omitempty"`
	StartedAt       string  `json:"started_at,omitempty"`
	LastConfirmedAt string  `json:"last_confirmed_at,omitempty"`
	LastSeen        string  `json:"last_seen,omitempty"`
	LastFindingAt   string  `json:"last_finding_at,omitempty"`
	searchBlob      string
	deviceTypeKey   string
	brandKey        string
}

// OnlineIPCounts 表示认证在线 IP 列表的快捷分组与盘子基数统计。
type OnlineIPCounts struct {
	TotalIPs      int `json:"total_ips"`
	IPv4IPs       int `json:"ipv4_ips"`
	IPv6IPs       int `json:"ipv6_ips"`
	TotalAccounts int `json:"total_accounts"`
	TotalDevices  int `json:"total_devices"`
	Confirmed     int `json:"confirmed"`
	Suspected     int `json:"suspected"`
	Normal        int `json:"normal"`
	Exempt        int `json:"exempt"`
}

// OnlineIPListResponse 是 GET /api/v1/online-ips 的完整响应结构。
type OnlineIPListResponse struct {
	AsOf              string              `json:"as_of"`
	IdentityConnected bool                `json:"identity_connected"`
	Counts            OnlineIPCounts      `json:"counts"`
	Facets            OnlineAccountFacets `json:"facets"`
	Items             []OnlineIPItem      `json:"items"`
	Page              OnlineAccountPage   `json:"page"`
}

// OnlineIPReader 由存储层实现，供控制面读取按认证在线 IP 展示的主列表。
type OnlineIPReader interface {
	ListOnlineIPs(ctx context.Context, query OnlineIPQuery) (OnlineIPListResponse, error)
}

// OnlineIPExactReader 提供基于内存快照 O(1) 哈希索引的精确 IP、精确账号与风险全集查询，
// 避免开放接口与 MCP 误用模糊子串搜索 + 小 Limit 截断造成短前缀漏判或重复全快照扫描。
type OnlineIPExactReader interface {
	GetOnlineIPExact(ctx context.Context, ip string) (OnlineIPItem, bool, string, error)
	ListOnlineIPsByAccountExact(ctx context.Context, accountID string) ([]OnlineIPItem, string, error)
	ListRiskOnlineIPs(ctx context.Context, q string) ([]OnlineIPItem, string, error)
}

// OnlineAccountReader 由存储层实现，供控制面读取认证在线账号列表与预热快照。
type OnlineAccountReader interface {
	ListOnlineAccounts(ctx context.Context, query OnlineAccountQuery) (OnlineAccountListResponse, error)
}

// OnlineAccountSnapshotWarmer 由存储层实现，供后台预热线程定期刷新认证在线账号快照。
type OnlineAccountSnapshotWarmer interface {
	WarmOnlineAccountSnapshot(ctx context.Context) error
}

type onlineAccountSnapshot struct {
	asOf              time.Time
	identityConnected bool
	accounts          []OnlineAccountItem
	counts            OnlineAccountCounts
	ips               []OnlineIPItem
	ipIndex           map[string]int   // 精确小写 IP -> ips 下标
	accountIPIndex    map[string][]int // 精确小写 account_id -> ips 下标列表
	riskIPIndices     []int            // 所有 confirmed/suspected/router 在线 IP 下标
	ipCounts          OnlineIPCounts
	facets            OnlineAccountFacets
	summary           DeviceRecognitionSummary
}

type onlineAccountCache struct {
	mu       sync.Mutex
	snapshot *onlineAccountSnapshot
	loading  chan struct{}
	err      error
	failedAt time.Time
}

const (
	onlineAccountRefreshAfter = 20 * time.Second
	onlineAccountStaleLimit   = 15 * time.Minute
	onlineAccountLoadLimit    = 20 * time.Second
	onlineAccountColdWait     = 4 * time.Second
	onlineAccountRetryDelay   = 5 * time.Second
	authOnlineWindowName      = "auth_online"
)

func normalizeOnlineMAC(raw string) string {
	cleaned := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(raw)))
	return cleaned
}

// onlineDeviceMergeKey 计算在线物理终端的合并键：优先使用归一化 MAC（含 mac: 前缀 endpoint_id），
// 避免同一双栈设备因 endpoint_id 缺失、带/不带冒号、大小写差异或退化为 ip: 前缀被拆成多台设备。
func onlineDeviceMergeKey(sess rawOnlineSession) string {
	normMAC := normalizeOnlineMAC(sess.mac)
	epID := strings.TrimSpace(sess.endpointID)
	epLower := strings.ToLower(epID)
	if normMAC == "" && strings.HasPrefix(epLower, "mac:") {
		normMAC = normalizeOnlineMAC(epID[4:])
	}
	if normMAC != "" {
		return "mac:" + normMAC
	}
	if epLower != "" {
		return epLower
	}
	return "ip:" + strings.TrimSpace(sess.ip)
}

func preferOnlineEndpointID(current, candidate string) string {
	current = strings.TrimSpace(current)
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return current
	}
	if current == "" {
		return candidate
	}
	if strings.HasPrefix(strings.ToLower(current), "ip:") && strings.HasPrefix(strings.ToLower(candidate), "mac:") {
		return candidate
	}
	return current
}

func isIPv6Address(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	return ip != nil && ip.To4() == nil
}

func accountRiskRank(item OnlineAccountItem) int {
	switch item.RiskStatus {
	case "confirmed":
		return 0
	case "router":
		return 1
	case "suspected":
		return 2
	case "normal":
		if item.DeviceCount >= 2 {
			return 3
		}
		return 4
	case "exempt":
		return 5
	default:
		return 6
	}
}

func sharedOutcomeRank(outcome string) int {
	switch outcome {
	case "confirmed":
		return 3
	case "router_pending":
		return 2
	case "candidate":
		return 1
	case "exempt":
		return 0
	default:
		return -1
	}
}

func ipRiskRank(status string) int {
	switch status {
	case "confirmed":
		return 0
	case "router":
		return 1
	case "suspected":
		return 2
	case "normal":
		return 3
	case "exempt":
		return 4
	default:
		return 5
	}
}

// WarmOnlineAccountSnapshot 在后台隔离连接池刷新一次认证在线账号快照。
func (s *DBStore) WarmOnlineAccountSnapshot(ctx context.Context) error {
	if s == nil || s.pg == nil {
		return nil
	}
	return s.pg.WarmOnlineAccountSnapshot(ctx)
}

// ListOnlineIPs 读取按单个认证在线 IP 展示的主列表（内存快照毫秒级过滤分页）。
func (s *DBStore) ListOnlineIPs(ctx context.Context, query OnlineIPQuery) (OnlineIPListResponse, error) {
	if s == nil || s.pg == nil {
		return OnlineIPListResponse{}, errors.New("online ips store unavailable")
	}
	return s.pg.ListOnlineIPs(ctx, query)
}

// GetOnlineIPExact 按精确 IP 从已预热内存快照 O(1) 读取当前认证在线状态。
func (s *DBStore) GetOnlineIPExact(ctx context.Context, ip string) (OnlineIPItem, bool, string, error) {
	if s == nil || s.pg == nil {
		return OnlineIPItem{}, false, "", errors.New("online ips store unavailable")
	}
	return s.pg.GetOnlineIPExact(ctx, ip)
}

// ListOnlineIPsByAccountExact 按精确认证账号从已预热内存快照 O(1) 读取名下全部当前在线 IP。
func (s *DBStore) ListOnlineIPsByAccountExact(ctx context.Context, accountID string) ([]OnlineIPItem, string, error) {
	if s == nil || s.pg == nil {
		return nil, "", errors.New("online ips store unavailable")
	}
	return s.pg.ListOnlineIPsByAccountExact(ctx, accountID)
}

// ListRiskOnlineIPs 单次读取内存快照中全部已确认或疑似风险在线 IP（支持关键词过滤），避免分页重扫。
func (s *DBStore) ListRiskOnlineIPs(ctx context.Context, q string) ([]OnlineIPItem, string, error) {
	if s == nil || s.pg == nil {
		return nil, "", errors.New("online ips store unavailable")
	}
	return s.pg.ListRiskOnlineIPs(ctx, q)
}

// ListOnlineAccounts 读取认证在线账号主列表（内存快照过滤分页，交互毫秒级响应）。
func (s *DBStore) ListOnlineAccounts(ctx context.Context, query OnlineAccountQuery) (OnlineAccountListResponse, error) {
	if s == nil || s.pg == nil {
		return OnlineAccountListResponse{}, errors.New("online accounts store unavailable")
	}
	return s.pg.ListOnlineAccounts(ctx, query)
}

func (s *PostgresStore) WarmOnlineAccountSnapshot(ctx context.Context) error {
	cache := &s.onlineAccounts
	cache.mu.Lock()
	if cache.snapshot != nil && time.Since(cache.snapshot.asOf) < onlineAccountRefreshAfter {
		cache.mu.Unlock()
		return nil
	}
	if cache.loading != nil {
		done := cache.loading
		cache.mu.Unlock()
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	cache.loading = make(chan struct{})
	cache.mu.Unlock()
	_, err := s.fillOnlineAccountSnapshot(WithBackgroundPool(ctx))
	return err
}

func (s *PostgresStore) getOnlineAccountSnapshot(ctx context.Context, forceRefresh bool) (*onlineAccountSnapshot, error) {
	cache := &s.onlineAccounts
	cache.mu.Lock()
	snap := cache.snapshot
	if snap != nil && !forceRefresh {
		age := time.Since(snap.asOf)
		if age < onlineAccountStaleLimit {
			if age >= onlineAccountRefreshAfter && cache.loading == nil &&
				(cache.err == nil || time.Since(cache.failedAt) >= onlineAccountRetryDelay) {
				cache.loading = make(chan struct{})
				go s.fillOnlineAccountSnapshot(WithBackgroundPool(context.Background()))
			}
			cache.mu.Unlock()
			return snap, nil
		}
	}
	if cache.loading == nil {
		if !forceRefresh && cache.err != nil && time.Since(cache.failedAt) < onlineAccountRetryDelay && snap == nil {
			err := cache.err
			cache.mu.Unlock()
			return nil, err
		}
		cache.loading = make(chan struct{})
		go s.fillOnlineAccountSnapshot(WithBackgroundPool(context.Background()))
	}
	done := cache.loading
	cache.mu.Unlock()

	timer := time.NewTimer(onlineAccountColdWait)
	defer timer.Stop()
	select {
	case <-done:
		cache.mu.Lock()
		latest, err := cache.snapshot, cache.err
		cache.mu.Unlock()
		if latest != nil {
			return latest, nil
		}
		if err != nil {
			return nil, err
		}
		return nil, errors.New("online accounts snapshot unavailable")
	case <-timer.C:
		cache.mu.Lock()
		fallback := cache.snapshot
		cache.mu.Unlock()
		if fallback != nil {
			return fallback, nil
		}
		return nil, errors.New("online accounts snapshot loading")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *PostgresStore) fillOnlineAccountSnapshot(ctx context.Context) (*onlineAccountSnapshot, error) {
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), onlineAccountLoadLimit)
	defer cancel()
	snap, err := s.loadOnlineAccountSnapshot(loadCtx)

	cache := &s.onlineAccounts
	cache.mu.Lock()
	if err == nil && snap != nil {
		cache.snapshot = snap
		cache.err = nil
		cache.failedAt = time.Time{}
	} else if err != nil {
		cache.err = err
		cache.failedAt = time.Now()
	}
	if cache.loading != nil {
		close(cache.loading)
		cache.loading = nil
	}
	latest := cache.snapshot
	cache.mu.Unlock()
	return latest, err
}

// OnlineAccountRecognitionSummary 返回严格以「当前认证在线终端」为基准分母的设备识别覆盖率与分布。
func (s *PostgresStore) OnlineAccountRecognitionSummary(ctx context.Context) (DeviceRecognitionSummary, time.Time, error) {
	snap, err := s.getOnlineAccountSnapshot(ctx, false)
	if err != nil {
		return DeviceRecognitionSummary{}, time.Time{}, err
	}
	return snap.summary, snap.asOf, nil
}

// ListOnlineIPs 基于已预热的认证在线快照在内存完成筛选与分页（严格一 IP 一行，IPv4 与 IPv6 独立展示）。
func (s *PostgresStore) ListOnlineIPs(ctx context.Context, query OnlineIPQuery) (OnlineIPListResponse, error) {
	snap, err := s.getOnlineAccountSnapshot(ctx, query.Refresh)
	if err != nil {
		return OnlineIPListResponse{}, err
	}
	page := query.Page
	if page < 1 {
		page = 1
	}
	limit := query.Limit
	if limit < 1 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	riskScope := strings.ToLower(strings.TrimSpace(query.RiskScope))
	if riskScope == "" {
		riskScope = "all"
	}
	ipFamily := strings.ToLower(strings.TrimSpace(query.IPFamily))
	if ipFamily == "" {
		ipFamily = "all"
	}
	keyword := strings.ToLower(strings.TrimSpace(query.Q))
	keywordMAC := normalizeOnlineMAC(keyword)
	deviceType := strings.ToLower(strings.TrimSpace(query.DeviceType))
	brand := strings.ToLower(strings.TrimSpace(query.Brand))

	filtered := make([]OnlineIPItem, 0, min(len(snap.ips), 64))
	for _, item := range snap.ips {
		switch riskScope {
		case "all":
		case "confirmed":
			if item.RiskStatus != "confirmed" {
				continue
			}
		case "suspected":
			if item.RiskStatus != "suspected" && item.RiskStatus != "router" {
				continue
			}
		case "normal":
			if item.RiskStatus != "normal" {
				continue
			}
		case "exempt":
			if item.RiskStatus != "exempt" {
				continue
			}
		}
		if ipFamily != "all" && item.IPFamily != ipFamily {
			continue
		}
		if deviceType != "" && item.deviceTypeKey != deviceType {
			continue
		}
		if brand != "" && item.brandKey != brand {
			continue
		}
		if keyword != "" {
			matched := strings.Contains(item.searchBlob, keyword)
			if !matched && len(keywordMAC) >= 6 {
				matched = strings.Contains(item.searchBlob, keywordMAC)
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, item)
	}

	total := len(filtered)
	offset := (page - 1) * limit
	var pageItems []OnlineIPItem
	if offset >= total {
		pageItems = []OnlineIPItem{}
	} else {
		end := min(offset+limit, total)
		pageItems = append([]OnlineIPItem(nil), filtered[offset:end]...)
	}

	return OnlineIPListResponse{
		AsOf:              snap.asOf.UTC().Format(time.RFC3339Nano),
		IdentityConnected: snap.identityConnected,
		Counts:            snap.ipCounts,
		Facets:            snap.facets,
		Items:             pageItems,
		Page: OnlineAccountPage{
			Page:    page,
			Limit:   limit,
			Total:   total,
			HasMore: offset+len(pageItems) < total,
		},
	}, nil
}

// GetOnlineIPExact 通过内存哈希索引 O(1) 精确匹配单个在线 IP，消除模糊子串截断漏判。
func (s *PostgresStore) GetOnlineIPExact(ctx context.Context, ip string) (OnlineIPItem, bool, string, error) {
	snap, err := s.getOnlineAccountSnapshot(ctx, false)
	if err != nil {
		return OnlineIPItem{}, false, "", err
	}
	asOf := snap.asOf.UTC().Format(time.RFC3339Nano)
	key := strings.ToLower(strings.TrimSpace(ip))
	if key == "" {
		return OnlineIPItem{}, false, asOf, nil
	}
	if idx, ok := snap.ipIndex[key]; ok && idx >= 0 && idx < len(snap.ips) {
		return snap.ips[idx], true, asOf, nil
	}
	return OnlineIPItem{}, false, asOf, nil
}

// ListOnlineIPsByAccountExact 通过内存哈希索引 O(1) 精确返回目标账号名下全部当前在线 IP。
func (s *PostgresStore) ListOnlineIPsByAccountExact(ctx context.Context, accountID string) ([]OnlineIPItem, string, error) {
	snap, err := s.getOnlineAccountSnapshot(ctx, false)
	if err != nil {
		return nil, "", err
	}
	asOf := snap.asOf.UTC().Format(time.RFC3339Nano)
	key := strings.ToLower(strings.TrimSpace(accountID))
	if key == "" {
		return []OnlineIPItem{}, asOf, nil
	}
	indices := snap.accountIPIndex[key]
	if len(indices) == 0 {
		return []OnlineIPItem{}, asOf, nil
	}
	out := make([]OnlineIPItem, 0, len(indices))
	for _, idx := range indices {
		if idx >= 0 && idx < len(snap.ips) {
			out = append(out, snap.ips[idx])
		}
	}
	return out, asOf, nil
}

// ListRiskOnlineIPs 直接基于预构建风险下标切片导出所有 confirmed/suspected/router 在线 IP，
// 消除多次分页遍历全量在线快照及 1000 条静默截断。
func (s *PostgresStore) ListRiskOnlineIPs(ctx context.Context, q string) ([]OnlineIPItem, string, error) {
	snap, err := s.getOnlineAccountSnapshot(ctx, false)
	if err != nil {
		return nil, "", err
	}
	asOf := snap.asOf.UTC().Format(time.RFC3339Nano)
	keyword := strings.ToLower(strings.TrimSpace(q))
	keywordMAC := normalizeOnlineMAC(keyword)
	out := make([]OnlineIPItem, 0, len(snap.riskIPIndices))
	for _, idx := range snap.riskIPIndices {
		if idx < 0 || idx >= len(snap.ips) {
			continue
		}
		item := snap.ips[idx]
		if keyword != "" {
			matched := strings.Contains(item.searchBlob, keyword)
			if !matched && len(keywordMAC) >= 6 {
				matched = strings.Contains(item.searchBlob, keywordMAC)
			}
			if !matched {
				continue
			}
		}
		out = append(out, item)
	}
	return out, asOf, nil
}

// ListOnlineAccounts 基于已预热的认证在线快照在内存完成筛选与分页，保证亚 10ms 响应。
func (s *PostgresStore) ListOnlineAccounts(ctx context.Context, query OnlineAccountQuery) (OnlineAccountListResponse, error) {
	snap, err := s.getOnlineAccountSnapshot(ctx, query.Refresh)
	if err != nil {
		return OnlineAccountListResponse{}, err
	}
	page := query.Page
	if page < 1 {
		page = 1
	}
	limit := query.Limit
	if limit < 1 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	riskScope := strings.ToLower(strings.TrimSpace(query.RiskScope))
	if riskScope == "" {
		riskScope = "all"
	}
	keyword := strings.ToLower(strings.TrimSpace(query.Q))
	keywordMAC := normalizeOnlineMAC(keyword)
	deviceType := strings.ToLower(strings.TrimSpace(query.DeviceType))
	brand := strings.ToLower(strings.TrimSpace(query.Brand))

	filtered := make([]OnlineAccountItem, 0, min(len(snap.accounts), 64))
	for _, item := range snap.accounts {
		switch riskScope {
		case "all":
		case "confirmed":
			if item.RiskStatus != "confirmed" {
				continue
			}
		case "suspected":
			if item.RiskStatus != "suspected" && item.RiskStatus != "router" {
				continue
			}
		case "multi_device":
			if item.DeviceCount < 2 {
				continue
			}
		case "normal":
			if item.RiskStatus != "normal" || item.DeviceCount >= 2 {
				continue
			}
		case "exempt":
			if item.RiskStatus != "exempt" {
				continue
			}
		}
		if deviceType != "" {
			if _, ok := item.typeSet[deviceType]; !ok {
				continue
			}
		}
		if brand != "" {
			if _, ok := item.brandSet[brand]; !ok {
				continue
			}
		}
		if keyword != "" {
			matched := strings.Contains(item.searchBlob, keyword)
			if !matched && len(keywordMAC) >= 6 {
				matched = strings.Contains(item.searchBlob, keywordMAC)
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, item)
	}

	total := len(filtered)
	offset := (page - 1) * limit
	var pageItems []OnlineAccountItem
	if offset >= total {
		pageItems = []OnlineAccountItem{}
	} else {
		end := min(offset+limit, total)
		pageItems = append([]OnlineAccountItem(nil), filtered[offset:end]...)
	}

	return OnlineAccountListResponse{
		AsOf:              snap.asOf.UTC().Format(time.RFC3339Nano),
		IdentityConnected: snap.identityConnected,
		Counts:            snap.counts,
		Facets:            snap.facets,
		Items:             pageItems,
		Page: OnlineAccountPage{
			Page:    page,
			Limit:   limit,
			Total:   total,
			HasMore: offset+len(pageItems) < total,
		},
	}, nil
}

type rawOnlineSession struct {
	accountID   string
	ip          string
	endpointID  string
	mac         string
	vlan        string
	nasIP       string
	campusID    string
	startedAt   time.Time
	confirmedAt time.Time
}

type onlineEndpointMeta struct {
	deviceRole      string
	filterBrand     string
	rawBrand        string
	filterOSFamily  string
	deviceName      string
	model           string
	ecosystemHint   string
	conflict        bool
	confidenceScore float64
	confidenceTier  int
	lastSeen        time.Time
}

type onlineRouterMeta struct {
	role              string
	status            string
	brand             string
	model             string
	confidence        int
	protocolConfirmed bool
}

// cleanOnlineDisplayValue 过滤物化表中的占位文本（如 "unknown"），避免透出到前端或拦截路由器品牌回填。
func cleanOnlineDisplayValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	switch strings.ToLower(trimmed) {
	case "", "unknown", "other_unknown", "-", "—", "n/a", "none", "未知", "未识别", "未获取", "未关联", "未观测":
		return ""
	default:
		return trimmed
	}
}

// onlineRouterLiftedConfidence 与控制面 device_router_enrichment.go 的 routerProtocolLiftedConfidence 严格同构，
// 确保认证在线 IP、在线账号、全部终端检索与终端档案的「识别度」完全同值。
func onlineRouterLiftedConfidence(rm onlineRouterMeta) float64 {
	if !rm.protocolConfirmed {
		return 0
	}
	base := float64(rm.confidence) / 100.0
	var floor float64
	switch strings.ToLower(strings.TrimSpace(rm.status)) {
	case "confirmed":
		floor = 0.95
	case "likely":
		floor = 0.88
	case "candidate":
		if cleanOnlineDisplayValue(rm.brand) != "" || cleanOnlineDisplayValue(rm.model) != "" {
			floor = 0.85
		} else {
			floor = 0.75
		}
	default:
		return 0
	}
	lifted := max(base, floor)
	if lifted > 0.99 {
		return 0.99
	}
	return lifted
}

func mappedOnlineRouterType(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "access_point", "ap":
		return "access_point"
	case "router", "gateway":
		return "router"
	default:
		return ""
	}
}

type onlineAccountFindingSummary struct {
	confirmed     bool
	exempt        bool
	suspected     bool
	hasRouter     bool
	lastFindingAt time.Time
	ipOutcome     map[string]string
	ipBasis       map[string]string
	ipFindingAt   map[string]time.Time
}

func sharedBasisRank(basis string) int {
	switch strings.ToLower(strings.TrimSpace(basis)) {
	case "authenticated_router":
		return 4
	case "persistent_router_oui_nat":
		return 3
	case "ieee1905_association":
		return 2
	case "persistent_cross_ttl_nat":
		return 1
	default:
		return 0
	}
}

func (s *PostgresStore) loadOnlineAccountSnapshot(ctx context.Context) (*onlineAccountSnapshot, error) {
	db := s.queryDB(ctx)
	if db == nil {
		return nil, errors.New("postgres store unavailable")
	}
	started := time.Now().UTC()

	// 1. 检查是否已接入有效认证投影源（用于空态降级提示）。
	var hasProjectionSource bool
	_ = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM account_identity_projection_sources)`).Scan(&hasProjectionSource)

	// 2. 读取当前深澜认证未下线在线会话（主数据源，命中活跃部分索引）。
	sessions := make([]rawOnlineSession, 0, 2048)
	projRows, err := db.QueryContext(ctx, `SELECT
 p.account_id,
 p.ip,
 COALESCE(p.document->>'endpoint_id',''),
 COALESCE(p.document->>'mac',''),
 COALESCE(p.document->>'vlan',''),
 COALESCE(p.document->>'nas_ip',''),
 COALESCE(NULLIF(p.document->>'campus_id',''), p.campus_id, ''),
 COALESCE(NULLIF(p.document->>'started_at',''), ''),
 p.confirmed_at
FROM account_identity_session_projection p
JOIN account_identity_projection_sources src USING(source,sensor_id,campus_id,access_domain)
WHERE COALESCE(p.document->>'ended_at','')=''
  AND p.account_id<>''
  AND `+projectionCurrentSQL)
	if err != nil {
		return nil, err
	}
	for projRows.Next() {
		var row rawOnlineSession
		var rawStarted string
		if err = projRows.Scan(&row.accountID, &row.ip, &row.endpointID, &row.mac, &row.vlan, &row.nasIP, &row.campusID, &rawStarted, &row.confirmedAt); err != nil {
			projRows.Close()
			return nil, err
		}
		if rawStarted != "" {
			if parsed, parseErr := time.Parse(time.RFC3339Nano, rawStarted); parseErr == nil {
				row.startedAt = parsed
			} else if parsed, parseErr := time.Parse(time.RFC3339, rawStarted); parseErr == nil {
				row.startedAt = parsed
			}
		}
		if row.startedAt.IsZero() {
			row.startedAt = row.confirmedAt
		}
		sessions = append(sessions, row)
	}
	if err = projRows.Err(); err != nil {
		projRows.Close()
		return nil, err
	}
	projRows.Close()

	// 3. 合并 account_sessions 中的实时未下线登录事件（覆盖尚未进入最新一次快照的刚上线会话）。
	sessRows, err := db.QueryContext(ctx, `SELECT
 s.account_id,
 COALESCE(host(s.ip),''),
 COALESCE(s.endpoint_id,''),
 COALESCE(s.mac,''),
 COALESCE(s.vlan,''),
 COALESCE(host(s.nas_ip),''),
 COALESCE(s.campus_id::text,''),
 s.started_at,
 COALESCE(s.last_confirmed_at, s.updated_at, s.started_at)
FROM account_sessions s
WHERE s.ended_at IS NULL
  AND s.account_id <> ''
  AND (s.last_confirmed_at > now() - interval '2 hours' OR (s.last_confirmed_at IS NULL AND s.updated_at > now() - interval '2 hours'))`)
	if err == nil {
		for sessRows.Next() {
			var row rawOnlineSession
			var startedNull, confirmedNull sql.NullTime
			if scanErr := sessRows.Scan(&row.accountID, &row.ip, &row.endpointID, &row.mac, &row.vlan, &row.nasIP, &row.campusID, &startedNull, &confirmedNull); scanErr != nil {
				break
			}
			if startedNull.Valid {
				row.startedAt = startedNull.Time
			}
			if confirmedNull.Valid {
				row.confirmedAt = confirmedNull.Time
			}
			if row.startedAt.IsZero() {
				row.startedAt = row.confirmedAt
			}
			sessions = append(sessions, row)
		}
		sessRows.Close()
	}

	// 4. 收集涉及到的 endpoint_id，单次批量读取识别信息。
	epIDSet := make(map[string]struct{}, len(sessions))
	for _, sess := range sessions {
		if sess.endpointID != "" {
			epIDSet[sess.endpointID] = struct{}{}
		}
	}
	epMeta := make(map[string]onlineEndpointMeta, len(epIDSet))
	if len(epIDSet) > 0 {
		epIDs := make([]string, 0, len(epIDSet))
		for id := range epIDSet {
			epIDs = append(epIDs, id)
		}
		metaRows, metaErr := db.QueryContext(ctx, `SELECT
 i.endpoint_id,
 COALESCE(i.device_role,''),
 COALESCE(i.filter_brand,''),
 COALESCE(i.list_item->>'brand',''),
 COALESCE(i.filter_os_family,''),
 COALESCE(i.device_name,''),
 COALESCE(i.list_item->>'model',''),
 COALESCE(i.ecosystem_hint,''),
 COALESCE((i.list_item->>'recognition_conflict')::boolean, false),
 COALESCE(i.confidence_score, 0),
 COALESCE(i.confidence_tier, 0),
 i.last_seen
FROM endpoint_inventory_lookup i
WHERE i.endpoint_id = ANY($1::text[])`, epIDs)
		if metaErr != nil {
			return nil, metaErr
		}
		for metaRows.Next() {
			var id string
			var m onlineEndpointMeta
			var lastSeen sql.NullTime
			if err = metaRows.Scan(&id, &m.deviceRole, &m.filterBrand, &m.rawBrand, &m.filterOSFamily, &m.deviceName, &m.model, &m.ecosystemHint, &m.conflict, &m.confidenceScore, &m.confidenceTier, &lastSeen); err != nil {
				metaRows.Close()
				return nil, err
			}
			if lastSeen.Valid {
				m.lastSeen = lastSeen.Time
			}
			epMeta[id] = m
		}
		if err = metaRows.Err(); err != nil {
			metaRows.Close()
			return nil, err
		}
		metaRows.Close()
	}

	// 5. 读取近 24 小时共享发现风险态（命中 shared_findings_report_cov 覆盖索引）。
	findingsByAccount := map[string]*onlineAccountFindingSummary{}
	findingRows, fErr := db.QueryContext(ctx, `SELECT
 account_id,
 host(ip),
 outcome,
 COALESCE(basis,''),
 observed_at
FROM shared_access_findings
WHERE observed_at >= now() - interval '24 hours'
  AND account_id <> ''`)
	if fErr == nil {
		for findingRows.Next() {
			var acct, ip, outcome, basis string
			var observedAt time.Time
			if scanErr := findingRows.Scan(&acct, &ip, &outcome, &basis, &observedAt); scanErr != nil {
				break
			}
			entry := findingsByAccount[acct]
			if entry == nil {
				entry = &onlineAccountFindingSummary{ipOutcome: map[string]string{}, ipBasis: map[string]string{}, ipFindingAt: map[string]time.Time{}}
				findingsByAccount[acct] = entry
			}
			switch outcome {
			case "confirmed":
				entry.confirmed = true
			case "exempt":
				entry.exempt = true
			case "candidate", "router_pending":
				entry.suspected = true
			}
			if basis == "authenticated_router" || basis == "persistent_router_oui_nat" || outcome == "router_pending" {
				entry.hasRouter = true
			}
			if observedAt.After(entry.lastFindingAt) {
				entry.lastFindingAt = observedAt
			}
			if ip != "" {
				newRank := sharedOutcomeRank(outcome)
				curRank := sharedOutcomeRank(entry.ipOutcome[ip])
				if newRank > curRank || (newRank == curRank && sharedBasisRank(basis) > sharedBasisRank(entry.ipBasis[ip])) {
					entry.ipOutcome[ip] = outcome
					entry.ipBasis[ip] = basis
				}
			}
			if ip != "" && observedAt.After(entry.ipFindingAt[ip]) {
				entry.ipFindingAt[ip] = observedAt
			}
		}
		findingRows.Close()
	}

	// 6. 读取有效期内路由/接入设备评估（命中 router_assessments_active_role_idx），
	// 并判定是否存在有效未冲突的独立协议证据以对齐终端档案的识别度抬升口径。
	routerByEP := map[string]onlineRouterMeta{}
	routerByMAC := map[string]onlineRouterMeta{}
	routerRows, rErr := db.QueryContext(ctx, `SELECT
 COALESCE(r.endpoint_id,''),
 COALESCE(r.mac,''),
 COALESCE(r.role,''),
 r.status,
 COALESCE(NULLIF(trim(r.brand),''),''),
 COALESCE(NULLIF(trim(r.model),''),''),
 COALESCE(r.confidence, 0),
 EXISTS (
   SELECT 1
   FROM router_evidence_facts f
   WHERE f.assessment_id = r.assessment_id
     AND f.expires_at > now()
     AND f.conflict = false
     AND f.exclusion = false
     AND COALESCE(f.data->>'brand_reference_only', 'false') = 'false'
     AND f.data->>'role' = r.role
 ) AS protocol_confirmed
FROM router_assessments r
WHERE r.expires_at > now()
  AND NOT r.brand_reference_only
  AND NOT r.infrastructure
  AND NOT r.ambiguous
  AND r.role IN ('router', 'access_point', 'gateway')
ORDER BY r.status_rank DESC, r.confidence DESC`)
	if rErr == nil {
		for routerRows.Next() {
			var epID, mac string
			var rm onlineRouterMeta
			if scanErr := routerRows.Scan(&epID, &mac, &rm.role, &rm.status, &rm.brand, &rm.model, &rm.confidence, &rm.protocolConfirmed); scanErr != nil {
				break
			}
			rm.role = strings.ToLower(strings.TrimSpace(rm.role))
			rm.brand = cleanOnlineDisplayValue(rm.brand)
			rm.model = cleanOnlineDisplayValue(rm.model)
			if epID != "" {
				if _, exists := routerByEP[epID]; !exists {
					routerByEP[epID] = rm
				}
			}
			if norm := normalizeOnlineMAC(mac); norm != "" {
				if _, exists := routerByMAC[norm]; !exists {
					routerByMAC[norm] = rm
				}
			}
		}
		routerRows.Close()
	}

	return buildOnlineAccountSnapshot(started, hasProjectionSource || len(sessions) > 0, sessions, epMeta, findingsByAccount, routerByEP, routerByMAC), nil
}

func buildOnlineAccountSnapshot(
	asOf time.Time,
	identityConnected bool,
	sessions []rawOnlineSession,
	epMeta map[string]onlineEndpointMeta,
	findingsByAccount map[string]*onlineAccountFindingSummary,
	routerByEP map[string]onlineRouterMeta,
	routerByMAC map[string]onlineRouterMeta,
) *onlineAccountSnapshot {
	type deviceAcc struct {
		key             string
		endpointID      string
		mac             string
		ipv4            string
		ipv6            string
		ipSet           map[string]struct{}
		ips             []string
		vlan            string
		nasIP           string
		startedAt       time.Time
		lastConfirmedAt time.Time
		sessionCount    int
	}
	type accountAcc struct {
		accountID       string
		campusID        string
		devices         map[string]*deviceAcc
		sessionCount    int
		latestStartedAt time.Time
		lastConfirmedAt time.Time
	}

	accts := make(map[string]*accountAcc, len(sessions)/2+1)
	for _, sess := range sessions {
		accountID := strings.TrimSpace(sess.accountID)
		if accountID == "" {
			continue
		}
		a := accts[accountID]
		if a == nil {
			a = &accountAcc{accountID: accountID, campusID: sess.campusID, devices: map[string]*deviceAcc{}}
			accts[accountID] = a
		}
		if a.campusID == "" && sess.campusID != "" {
			a.campusID = sess.campusID
		}
		a.sessionCount++
		if sess.startedAt.After(a.latestStartedAt) {
			a.latestStartedAt = sess.startedAt
		}
		if sess.confirmedAt.After(a.lastConfirmedAt) {
			a.lastConfirmedAt = sess.confirmedAt
		}

		// 以归一化 MAC -> endpoint_id -> IP 为合并键，自动归并同一台物理终端的 IPv4/IPv6 双栈会话。
		devKey := onlineDeviceMergeKey(sess)
		d := a.devices[devKey]
		if d == nil {
			d = &deviceAcc{
				key:        devKey,
				endpointID: strings.TrimSpace(sess.endpointID),
				mac:        strings.TrimSpace(sess.mac),
				ipSet:      map[string]struct{}{},
			}
			a.devices[devKey] = d
		}
		d.sessionCount++
		d.endpointID = preferOnlineEndpointID(d.endpointID, sess.endpointID)
		if d.mac == "" && sess.mac != "" {
			d.mac = strings.TrimSpace(sess.mac)
		}
		if ip := strings.TrimSpace(sess.ip); ip != "" {
			if _, exists := d.ipSet[ip]; !exists {
				d.ipSet[ip] = struct{}{}
				d.ips = append(d.ips, ip)
			}
			if isIPv6Address(ip) {
				if d.ipv6 == "" {
					d.ipv6 = ip
				}
			} else if d.ipv4 == "" {
				d.ipv4 = ip
			}
		}
		if d.vlan == "" && sess.vlan != "" {
			d.vlan = sess.vlan
		}
		if d.nasIP == "" && sess.nasIP != "" {
			d.nasIP = sess.nasIP
		}
		if !sess.startedAt.IsZero() && (d.startedAt.IsZero() || sess.startedAt.Before(d.startedAt)) {
			d.startedAt = sess.startedAt
		}
		if sess.confirmedAt.After(d.lastConfirmedAt) {
			d.lastConfirmedAt = sess.confirmedAt
		}
	}

	var (
		counts                                                                          OnlineAccountCounts
		brandFacetCount                                                                 = map[string]int{}
		typeFacetCount                                                                  = map[string]int{}
		osCount                                                                         = map[string]int{}
		brandCount                                                                      = map[string]int{}
		typeBrandCount                                                                  = map[string]int{}
		brandKnown, inferredBrandKnown, modelKnown, typeKnown, osKnown, ecoKnown        int
		items                                                                           = make([]OnlineAccountItem, 0, len(accts))
	)

	for _, a := range accts {
		finding := findingsByAccount[a.accountID]
		devices := make([]OnlineAccountDevice, 0, len(a.devices))
		typeCounter := map[string]int{}
		typeSet := map[string]struct{}{}
		brandSet := map[string]struct{}{}
		acctIPSet := map[string]struct{}{}
		acctIPs := make([]string, 0, len(a.devices))
		vlanSet := map[string]struct{}{}
		vlans := make([]string, 0, 2)
		nasSet := map[string]struct{}{}
		nasIPs := make([]string, 0, 2)
		hasRouter := finding != nil && finding.hasRouter

		var searchParts []string
		searchParts = append(searchParts, strings.ToLower(a.accountID))
		if a.campusID != "" {
			searchParts = append(searchParts, strings.ToLower(a.campusID))
		}

		for _, d := range a.devices {
			meta := epMeta[d.endpointID]
			rm, okNetDevice := routerByEP[d.endpointID]
			if !okNetDevice && d.mac != "" {
				rm, okNetDevice = routerByMAC[normalizeOnlineMAC(d.mac)]
			}
			// 仅 role=='router'（或旧单测未填 role 时默认 router）归入挂接路由器共享风控。
			okRouter := okNetDevice && (rm.role == "" || rm.role == "router")
			if okRouter {
				hasRouter = true
			}

			liftedConf := 0.0
			if okNetDevice {
				liftedConf = onlineRouterLiftedConfidence(rm)
			}
			effConf := meta.confidenceScore
			effTier := meta.confidenceTier
			if liftedConf > effConf {
				effConf = liftedConf
				effTier = int(computeConfidenceTier(effConf))
			}

			devRole := strings.ToLower(strings.TrimSpace(meta.deviceRole))
			if okNetDevice {
				mappedType := mappedOnlineRouterType(rm.role)
				if mappedType == "" && okRouter {
					mappedType = "router"
				}
				if mappedType != "" && (devRole == "" || devRole == "unknown" || (liftedConf > 0 && meta.confidenceScore < liftedConf)) {
					devRole = mappedType
				}
			}
			cleanRawBrand := cleanOnlineDisplayValue(meta.rawBrand)
			cleanFilterBrand := cleanOnlineDisplayValue(meta.filterBrand)
			displayBrand := firstNonEmpty(cleanFilterBrand, cleanRawBrand)
			if okNetDevice && rm.brand != "" && (displayBrand == "" || (liftedConf > 0 && meta.confidenceScore < liftedConf)) {
				displayBrand = rm.brand
			}
			displayModel := cleanOnlineDisplayValue(meta.model)
			if okNetDevice && rm.model != "" && (displayModel == "" || (liftedConf > 0 && meta.confidenceScore < liftedConf)) {
				displayModel = rm.model
			}
			displayOS := cleanOnlineDisplayValue(meta.filterOSFamily)
			displayName := cleanOnlineDisplayValue(meta.deviceName)

			// 统计认证在线终端识别覆盖率（严格以当前认证在线终端总台数为分母）。
			counts.TotalDevices++
			lowerRawBrand := strings.ToLower(cleanRawBrand)
			lowerFilterBrand := strings.ToLower(displayBrand)
			lowerModel := strings.ToLower(displayModel)
			lowerOS := strings.ToLower(displayOS)
			if !meta.conflict && lowerRawBrand != "" {
				brandKnown++
			} else if lowerFilterBrand != "" {
				inferredBrandKnown++
			}
			if !meta.conflict && lowerModel != "" {
				modelKnown++
			}
			if devRole != "" && devRole != "unknown" {
				typeKnown++
				typeCounter[devRole]++
				typeSet[devRole] = struct{}{}
				typeFacetCount[devRole]++
				tbBrand := displayBrand
				if tbBrand == "" {
					tbBrand = "unknown"
				}
				typeBrandCount[devRole+"\x00"+tbBrand]++
			} else {
				typeSet["unknown"] = struct{}{}
				typeFacetCount["unknown"]++
			}
			if lowerOS != "" {
				osKnown++
				osCount[displayOS]++
			}
			if lowerFilterBrand != "" {
				brandSet[lowerFilterBrand] = struct{}{}
				brandCount[displayBrand]++
				brandFacetCount[displayBrand]++
			}
			if strings.TrimSpace(meta.ecosystemHint) != "" {
				ecoKnown++
			}

			// 识别该终端对应的共享判定结果与确认依据。
			devOutcome := ""
			devBasis := ""
			if finding != nil {
				for _, ip := range d.ips {
					out := finding.ipOutcome[ip]
					b := ""
					if finding.ipBasis != nil {
						b = finding.ipBasis[ip]
					}
					if sharedOutcomeRank(out) > sharedOutcomeRank(devOutcome) ||
						(sharedOutcomeRank(out) == sharedOutcomeRank(devOutcome) && sharedBasisRank(b) > sharedBasisRank(devBasis)) {
						devOutcome = out
						devBasis = b
					}
				}
			}

			sort.Strings(d.ips)
			primaryIP := firstNonEmpty(d.ipv4, d.ipv6)
			if primaryIP != "" {
				if _, ok := acctIPSet[primaryIP]; !ok {
					acctIPSet[primaryIP] = struct{}{}
					acctIPs = append(acctIPs, primaryIP)
				}
			}
			if d.vlan != "" {
				if _, ok := vlanSet[d.vlan]; !ok {
					vlanSet[d.vlan] = struct{}{}
					vlans = append(vlans, d.vlan)
				}
			}
			if d.nasIP != "" {
				if _, ok := nasSet[d.nasIP]; !ok {
					nasSet[d.nasIP] = struct{}{}
					nasIPs = append(nasIPs, d.nasIP)
				}
			}

			isConfirmedRouterBasis := devOutcome == "confirmed" && strings.Contains(strings.ToLower(strings.TrimSpace(devBasis)), "router")
			effectiveDevRouter := okRouter || isConfirmedRouterBasis
			if effectiveDevRouter {
				hasRouter = true
			}

			dev := OnlineAccountDevice{
				DeviceKey:       d.key,
				EndpointID:      d.endpointID,
				MAC:             d.mac,
				IPv4:            d.ipv4,
				IPv6:            d.ipv6,
				IPs:             d.ips,
				VLAN:            d.vlan,
				NASIP:           d.nasIP,
				DeviceName:      displayName,
				DeviceType:      devRole,
				Brand:           displayBrand,
				Model:           displayModel,
				OSFamily:        displayOS,
				ConfidenceScore: effConf,
				ConfidenceTier:  effTier,
				IsRouter:        effectiveDevRouter,
				RouterStatus:    rm.status,
				RouterBrand:     rm.brand,
				RouterModel:     rm.model,
				SharedOutcome:   devOutcome,
				SharedBasis:     devBasis,
			}
			if !d.startedAt.IsZero() {
				dev.StartedAt = d.startedAt.UTC().Format(time.RFC3339)
			}
			if !d.lastConfirmedAt.IsZero() {
				dev.LastConfirmedAt = d.lastConfirmedAt.UTC().Format(time.RFC3339)
			}
			if !meta.lastSeen.IsZero() {
				dev.LastSeen = meta.lastSeen.UTC().Format(time.RFC3339)
			}
			devices = append(devices, dev)

			for _, ip := range d.ips {
				searchParts = append(searchParts, strings.ToLower(ip))
			}
			if d.mac != "" {
				searchParts = append(searchParts, strings.ToLower(d.mac), normalizeOnlineMAC(d.mac))
			}
			if displayBrand != "" {
				searchParts = append(searchParts, strings.ToLower(displayBrand))
			}
			if displayModel != "" {
				searchParts = append(searchParts, strings.ToLower(displayModel))
			}
			if meta.deviceName != "" {
				searchParts = append(searchParts, strings.ToLower(meta.deviceName))
			}
			if d.vlan != "" {
				searchParts = append(searchParts, strings.ToLower(d.vlan))
			}
			if d.nasIP != "" {
				searchParts = append(searchParts, strings.ToLower(d.nasIP))
			}
		}

		// 展开子终端按风险与上线时间排序：共享命中/路由器优先，其次按 IPv4/上线时间排序。
		sort.Slice(devices, func(i, j int) bool {
			ri := sharedOutcomeRank(devices[i].SharedOutcome)
			rj := sharedOutcomeRank(devices[j].SharedOutcome)
			if ri != rj {
				return ri > rj
			}
			if devices[i].IsRouter != devices[j].IsRouter {
				return devices[i].IsRouter
			}
			if devices[i].StartedAt != devices[j].StartedAt {
				return devices[i].StartedAt > devices[j].StartedAt
			}
			return devices[i].DeviceKey < devices[j].DeviceKey
		})

		typeSummary := make([]OnlineAccountTypeCount, 0, len(typeCounter))
		for k, v := range typeCounter {
			typeSummary = append(typeSummary, OnlineAccountTypeCount{DeviceType: k, Count: v})
		}
		sort.Slice(typeSummary, func(i, j int) bool {
			if typeSummary[i].Count != typeSummary[j].Count {
				return typeSummary[i].Count > typeSummary[j].Count
			}
			return typeSummary[i].DeviceType < typeSummary[j].DeviceType
		})
		sort.Strings(acctIPs)
		sort.Strings(vlans)
		sort.Strings(nasIPs)

		riskStatus := "normal"
		riskReason := ""
		switch {
		case finding != nil && finding.confirmed:
			riskStatus = "confirmed"
			if hasRouter {
				riskReason = "确认路由器共享"
			} else {
				riskReason = "确认共享上网"
			}
		case hasRouter:
			riskStatus = "router"
			riskReason = "挂接路由器"
		case finding != nil && finding.suspected:
			riskStatus = "suspected"
			riskReason = "疑似共享"
		case finding != nil && finding.exempt:
			riskStatus = "exempt"
			riskReason = "白名单豁免"
		}

		item := OnlineAccountItem{
			AccountID:         a.accountID,
			CampusID:          a.campusID,
			DeviceCount:       len(devices),
			SessionCount:      a.sessionCount,
			RiskStatus:        riskStatus,
			RiskReason:        riskReason,
			HasRouter:         hasRouter,
			IPs:               acctIPs,
			VLANs:             vlans,
			NASIPs:            nasIPs,
			DeviceTypeSummary: typeSummary,
			Devices:           devices,
			searchBlob:        strings.Join(searchParts, " "),
			typeSet:           typeSet,
			brandSet:          brandSet,
		}
		if !a.latestStartedAt.IsZero() {
			item.LatestStartedAt = a.latestStartedAt.UTC().Format(time.RFC3339)
		}
		if !a.lastConfirmedAt.IsZero() {
			item.LastConfirmedAt = a.lastConfirmedAt.UTC().Format(time.RFC3339)
		}
		if finding != nil && !finding.lastFindingAt.IsZero() {
			item.LastFindingAt = finding.lastFindingAt.UTC().Format(time.RFC3339)
		}

		counts.TotalAccounts++
		switch riskStatus {
		case "confirmed":
			counts.Confirmed++
		case "router", "suspected":
			counts.Suspected++
		case "exempt":
			counts.Exempt++
		default:
			if item.DeviceCount < 2 {
				counts.Normal++
			}
		}
		if item.DeviceCount >= 2 {
			counts.MultiDevice++
		}
		items = append(items, item)
	}

	// 默认按防代理风险优先排序：确认共享 -> 挂接路由 -> 疑似共享 -> 多端登录 -> 正常单端 -> 白名单豁免。
	sort.Slice(items, func(i, j int) bool {
		ri, rj := accountRiskRank(items[i]), accountRiskRank(items[j])
		if ri != rj {
			return ri < rj
		}
		if items[i].DeviceCount != items[j].DeviceCount && (ri <= 3) {
			return items[i].DeviceCount > items[j].DeviceCount
		}
		if items[i].LatestStartedAt != items[j].LatestStartedAt {
			return items[i].LatestStartedAt > items[j].LatestStartedAt
		}
		return items[i].AccountID < items[j].AccountID
	})

	// 构建前端筛选项与同源 DeviceRecognitionSummary（供总览与报表零漂移复用）。
	topTypeBrands := make([]RecognitionTypeBrandCount, 0, len(typeBrandCount))
	for key, cnt := range typeBrandCount {
		parts := strings.SplitN(key, "\x00", 2)
		topTypeBrands = append(topTypeBrands, RecognitionTypeBrandCount{DeviceType: parts[0], Brand: parts[1], Count: cnt})
	}
	sort.Slice(topTypeBrands, func(i, j int) bool {
		if topTypeBrands[i].Count != topTypeBrands[j].Count {
			return topTypeBrands[i].Count > topTypeBrands[j].Count
		}
		if topTypeBrands[i].DeviceType != topTypeBrands[j].DeviceType {
			return topTypeBrands[i].DeviceType < topTypeBrands[j].DeviceType
		}
		return topTypeBrands[i].Brand < topTypeBrands[j].Brand
	})
	if len(topTypeBrands) > 32 {
		topTypeBrands = topTypeBrands[:32]
	}

	topBrands := make([]RecognitionBrandCount, 0, len(brandCount))
	for b, cnt := range brandCount {
		topBrands = append(topBrands, RecognitionBrandCount{Brand: b, Count: cnt})
	}
	sort.Slice(topBrands, func(i, j int) bool {
		if topBrands[i].Count != topBrands[j].Count {
			return topBrands[i].Count > topBrands[j].Count
		}
		return topBrands[i].Brand < topBrands[j].Brand
	})
	if len(topBrands) > 24 {
		topBrands = topBrands[:24]
	}

	topOS := make([]RecognitionOSCount, 0, len(osCount))
	for o, cnt := range osCount {
		topOS = append(topOS, RecognitionOSCount{OS: o, Count: cnt})
	}
	sort.Slice(topOS, func(i, j int) bool {
		if topOS[i].Count != topOS[j].Count {
			return topOS[i].Count > topOS[j].Count
		}
		return topOS[i].OS < topOS[j].OS
	})
	if len(topOS) > 16 {
		topOS = topOS[:16]
	}

	brandFacets := make([]string, 0, len(topBrands))
	for _, b := range topBrands {
		brandFacets = append(brandFacets, b.Brand)
	}
	typeFacetPairs := make([]OnlineAccountTypeCount, 0, len(typeFacetCount))
	for k, v := range typeFacetCount {
		typeFacetPairs = append(typeFacetPairs, OnlineAccountTypeCount{DeviceType: k, Count: v})
	}
	sort.Slice(typeFacetPairs, func(i, j int) bool {
		if typeFacetPairs[i].Count != typeFacetPairs[j].Count {
			return typeFacetPairs[i].Count > typeFacetPairs[j].Count
		}
		return typeFacetPairs[i].DeviceType < typeFacetPairs[j].DeviceType
	})
	typeFacets := make([]string, 0, len(typeFacetPairs))
	for _, tp := range typeFacetPairs {
		typeFacets = append(typeFacets, tp.DeviceType)
	}

	// 同步按「单个认证在线 IP（严格一 IP 一行，不合并 IPv4/IPv6 双栈）」构建在线 IP 列表。
	type ipRowAcc struct {
		ip              string
		accountID       string
		campusID        string
		endpointID      string
		mac             string
		vlan            string
		nasIP           string
		startedAt       time.Time
		lastConfirmedAt time.Time
	}
	ipAccMap := make(map[string]*ipRowAcc, len(sessions))
	for _, sess := range sessions {
		accountID := strings.TrimSpace(sess.accountID)
		ip := strings.TrimSpace(sess.ip)
		if accountID == "" || ip == "" {
			continue
		}
		key := ip + "\x00" + accountID
		r := ipAccMap[key]
		if r == nil {
			r = &ipRowAcc{
				ip:              ip,
				accountID:       accountID,
				campusID:        sess.campusID,
				endpointID:      strings.TrimSpace(sess.endpointID),
				mac:             strings.TrimSpace(sess.mac),
				vlan:            sess.vlan,
				nasIP:           sess.nasIP,
				startedAt:       sess.startedAt,
				lastConfirmedAt: sess.confirmedAt,
			}
			ipAccMap[key] = r
			continue
		}
		if r.campusID == "" && sess.campusID != "" {
			r.campusID = sess.campusID
		}
		if r.endpointID == "" && sess.endpointID != "" {
			r.endpointID = strings.TrimSpace(sess.endpointID)
		}
		if r.mac == "" && sess.mac != "" {
			r.mac = strings.TrimSpace(sess.mac)
		}
		if r.vlan == "" && sess.vlan != "" {
			r.vlan = sess.vlan
		}
		if r.nasIP == "" && sess.nasIP != "" {
			r.nasIP = sess.nasIP
		}
		if !sess.startedAt.IsZero() && (r.startedAt.IsZero() || sess.startedAt.Before(r.startedAt)) {
			r.startedAt = sess.startedAt
		}
		if sess.confirmedAt.After(r.lastConfirmedAt) {
			r.lastConfirmedAt = sess.confirmedAt
		}
	}

	ipCounts := OnlineIPCounts{
		TotalAccounts: counts.TotalAccounts,
		TotalDevices:  counts.TotalDevices,
	}
	ipItems := make([]OnlineIPItem, 0, len(ipAccMap))
	for _, r := range ipAccMap {
		meta := epMeta[r.endpointID]
		rm, okNetDevice := routerByEP[r.endpointID]
		if !okNetDevice && r.mac != "" {
			rm, okNetDevice = routerByMAC[normalizeOnlineMAC(r.mac)]
		}
		okRouter := okNetDevice && (rm.role == "" || rm.role == "router")
		liftedConf := 0.0
		if okNetDevice {
			liftedConf = onlineRouterLiftedConfidence(rm)
		}
		effConf := meta.confidenceScore
		effTier := meta.confidenceTier
		if liftedConf > effConf {
			effConf = liftedConf
			effTier = int(computeConfidenceTier(effConf))
		}

		devRole := strings.ToLower(strings.TrimSpace(meta.deviceRole))
		if okNetDevice {
			mappedType := mappedOnlineRouterType(rm.role)
			if mappedType == "" && okRouter {
				mappedType = "router"
			}
			if mappedType != "" && (devRole == "" || devRole == "unknown" || (liftedConf > 0 && meta.confidenceScore < liftedConf)) {
				devRole = mappedType
			}
		}
		devTypeKey := devRole
		if devTypeKey == "" {
			devTypeKey = "unknown"
		}
		displayBrand := firstNonEmpty(cleanOnlineDisplayValue(meta.filterBrand), cleanOnlineDisplayValue(meta.rawBrand))
		if okNetDevice && rm.brand != "" && (displayBrand == "" || (liftedConf > 0 && meta.confidenceScore < liftedConf)) {
			displayBrand = rm.brand
		}
		displayModel := cleanOnlineDisplayValue(meta.model)
		if okNetDevice && rm.model != "" && (displayModel == "" || (liftedConf > 0 && meta.confidenceScore < liftedConf)) {
			displayModel = rm.model
		}
		displayOS := cleanOnlineDisplayValue(meta.filterOSFamily)
		displayName := cleanOnlineDisplayValue(meta.deviceName)
		family := "ipv4"
		if isIPv6Address(r.ip) {
			family = "ipv6"
			ipCounts.IPv6IPs++
		} else {
			ipCounts.IPv4IPs++
		}
		ipCounts.TotalIPs++

		finding := findingsByAccount[r.accountID]
		ipOutcome := ""
		ipBasis := ""
		var ipFindingAt time.Time
		if finding != nil {
			ipOutcome = finding.ipOutcome[r.ip]
			if finding.ipBasis != nil {
				ipBasis = finding.ipBasis[r.ip]
			}
			ipFindingAt = finding.ipFindingAt[r.ip]
		}
		isConfirmedRouterBasis := ipOutcome == "confirmed" && strings.Contains(strings.ToLower(strings.TrimSpace(ipBasis)), "router")
		effectiveRouter := okRouter || isConfirmedRouterBasis
		riskStatus := "normal"
		riskReason := ""
		switch {
		case ipOutcome == "confirmed":
			riskStatus = "confirmed"
			if effectiveRouter {
				riskReason = "确认路由器共享"
			} else {
				riskReason = "确认共享上网"
			}
			ipCounts.Confirmed++
		case okRouter:
			riskStatus = "router"
			riskReason = "挂接路由器"
			ipCounts.Suspected++
		case ipOutcome == "router_pending":
			riskStatus = "router"
			riskReason = "待复核路由"
			ipCounts.Suspected++
		case ipOutcome == "candidate":
			riskStatus = "suspected"
			riskReason = "疑似共享"
			ipCounts.Suspected++
		case ipOutcome == "exempt":
			riskStatus = "exempt"
			riskReason = "白名单豁免"
			ipCounts.Exempt++
		default:
			ipCounts.Normal++
		}

		var ipSearchParts []string
		ipSearchParts = append(ipSearchParts, strings.ToLower(r.ip), strings.ToLower(r.accountID))
		if r.campusID != "" {
			ipSearchParts = append(ipSearchParts, strings.ToLower(r.campusID))
		}
		if r.mac != "" {
			ipSearchParts = append(ipSearchParts, strings.ToLower(r.mac), normalizeOnlineMAC(r.mac))
		}
		if displayBrand != "" {
			ipSearchParts = append(ipSearchParts, strings.ToLower(displayBrand))
		}
		if displayModel != "" {
			ipSearchParts = append(ipSearchParts, strings.ToLower(displayModel))
		}
		if displayOS != "" {
			ipSearchParts = append(ipSearchParts, strings.ToLower(displayOS))
		}
		if displayName != "" {
			ipSearchParts = append(ipSearchParts, strings.ToLower(displayName))
		}
		if r.vlan != "" {
			ipSearchParts = append(ipSearchParts, strings.ToLower(r.vlan))
		}
		if r.nasIP != "" {
			ipSearchParts = append(ipSearchParts, strings.ToLower(r.nasIP))
		}

		ipItem := OnlineIPItem{
			IP:              r.ip,
			IPFamily:        family,
			AccountID:       r.accountID,
			CampusID:        r.campusID,
			EndpointID:      r.endpointID,
			MAC:             r.mac,
			VLAN:            r.vlan,
			NASIP:           r.nasIP,
			DeviceName:      displayName,
			DeviceType:      devRole,
			Brand:           displayBrand,
			Model:           displayModel,
			OSFamily:        displayOS,
			ConfidenceScore: effConf,
			ConfidenceTier:  effTier,
			IsRouter:        effectiveRouter,
			RouterStatus:    rm.status,
			RouterBrand:     rm.brand,
			RouterModel:     rm.model,
			RiskStatus:      riskStatus,
			RiskReason:      riskReason,
			SharedOutcome:   ipOutcome,
			SharedBasis:     ipBasis,
			searchBlob:      strings.Join(ipSearchParts, " "),
			deviceTypeKey:   devTypeKey,
			brandKey:        strings.ToLower(displayBrand),
		}
		if !r.startedAt.IsZero() {
			ipItem.StartedAt = r.startedAt.UTC().Format(time.RFC3339)
		}
		if !r.lastConfirmedAt.IsZero() {
			ipItem.LastConfirmedAt = r.lastConfirmedAt.UTC().Format(time.RFC3339)
		}
		if !meta.lastSeen.IsZero() {
			ipItem.LastSeen = meta.lastSeen.UTC().Format(time.RFC3339)
		}
		if !ipFindingAt.IsZero() {
			ipItem.LastFindingAt = ipFindingAt.UTC().Format(time.RFC3339)
		}
		ipItems = append(ipItems, ipItem)
	}

	sort.Slice(ipItems, func(i, j int) bool {
		ri, rj := ipRiskRank(ipItems[i].RiskStatus), ipRiskRank(ipItems[j].RiskStatus)
		if ri != rj {
			return ri < rj
		}
		if ipItems[i].StartedAt != ipItems[j].StartedAt {
			return ipItems[i].StartedAt > ipItems[j].StartedAt
		}
		if ipItems[i].IP != ipItems[j].IP {
			return ipItems[i].IP < ipItems[j].IP
		}
		return ipItems[i].AccountID < ipItems[j].AccountID
	})

	totalDevices := counts.TotalDevices
	summary := DeviceRecognitionSummary{
		TotalEndpoints:      totalDevices,
		AuthOnlineIPs:       ipCounts.TotalIPs,
		AuthOnlineEndpoints: totalDevices,
		AuthOnlineAccounts:  counts.TotalAccounts,
		Coverage: map[string]RecognitionCoverage{
			"vendor":         coverage(brandKnown, totalDevices),
			"brand":          coverage(brandKnown, totalDevices),
			"brand_inferred": coverage(inferredBrandKnown, totalDevices),
			"model":          coverage(modelKnown, totalDevices),
			"device_type":    coverage(typeKnown, totalDevices),
			"os_family":      coverage(osKnown, totalDevices),
			"ecosystem":      coverage(ecoKnown, totalDevices),
		},
		TopTypeBrands: topTypeBrands,
		TopBrands:     topBrands,
		TopOS:         topOS,
		AsOf:          asOf.UTC().Format(time.RFC3339Nano),
		Window:        authOnlineWindowName,
	}

	ipIndex := make(map[string]int, len(ipItems))
	accountIPIndex := make(map[string][]int, len(items))
	riskIPIndices := make([]int, 0, ipCounts.Confirmed+ipCounts.Suspected)
	for i, item := range ipItems {
		if k := strings.ToLower(strings.TrimSpace(item.IP)); k != "" {
			if _, exists := ipIndex[k]; !exists {
				ipIndex[k] = i
			}
		}
		if ak := strings.ToLower(strings.TrimSpace(item.AccountID)); ak != "" {
			accountIPIndex[ak] = append(accountIPIndex[ak], i)
		}
		if item.RiskStatus == "confirmed" || item.RiskStatus == "suspected" || item.RiskStatus == "router" {
			riskIPIndices = append(riskIPIndices, i)
		}
	}

	return &onlineAccountSnapshot{
		asOf:              asOf,
		identityConnected: identityConnected,
		accounts:          items,
		counts:            counts,
		ips:               ipItems,
		ipIndex:           ipIndex,
		accountIPIndex:    accountIPIndex,
		riskIPIndices:     riskIPIndices,
		ipCounts:          ipCounts,
		facets: OnlineAccountFacets{
			Brands:      brandFacets,
			DeviceTypes: typeFacets,
		},
		summary: summary,
	}
}
