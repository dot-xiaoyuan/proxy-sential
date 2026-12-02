package store

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const networkZoneCacheTTL = 60 * time.Second

// networkZoneRule 表示一条启用的组织拓扑网络区域匹配规则。
type networkZoneRule struct {
	NetworkZoneID string
	CampusID      string
	BuildingID    string
	Prefixes      []netip.Prefix
	VLANs         map[string]struct{}
	SSIDs         map[string]struct{}
}

// networkZoneCache 缓存启用状态的网络区域拓扑规则，避免在每条设备投影或身份解析时重复查表。
type networkZoneCache struct {
	mu        sync.RWMutex
	refreshMu sync.Mutex
	loadedAt  time.Time
	rules     []networkZoneRule
}

func parseNetworkZoneRules(rows []struct {
	zoneID     string
	campusID   string
	buildingID string
	cidrsRaw   string
	ssidsRaw   string
	vlansRaw   string
}) []networkZoneRule {
	rules := make([]networkZoneRule, 0, len(rows))
	for _, row := range rows {
		rule := networkZoneRule{
			NetworkZoneID: strings.TrimSpace(row.zoneID),
			CampusID:      strings.TrimSpace(row.campusID),
			BuildingID:    strings.TrimSpace(row.buildingID),
			VLANs:         make(map[string]struct{}),
			SSIDs:         make(map[string]struct{}),
		}
		var cidrs []string
		if json.Unmarshal([]byte(row.cidrsRaw), &cidrs) == nil {
			for _, raw := range cidrs {
				if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
					rule.Prefixes = append(rule.Prefixes, p.Masked())
				}
			}
		}
		var vlans []string
		if json.Unmarshal([]byte(row.vlansRaw), &vlans) == nil {
			for _, v := range vlans {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					rule.VLANs[strings.ToLower(trimmed)] = struct{}{}
				}
			}
		}
		var ssids []string
		if json.Unmarshal([]byte(row.ssidsRaw), &ssids) == nil {
			for _, ssid := range ssids {
				if trimmed := strings.TrimSpace(ssid); trimmed != "" {
					rule.SSIDs[strings.ToLower(trimmed)] = struct{}{}
				}
			}
		}
		if len(rule.Prefixes) == 0 && len(rule.VLANs) == 0 && len(rule.SSIDs) == 0 {
			continue
		}
		rules = append(rules, rule)
	}
	return rules
}

// matchNetworkZoneRules 按“最长匹配 CIDR 前缀 > 精确 VLAN > 忽略大小写 SSID”的优先级匹配网络区域。
func matchNetworkZoneRules(rules []networkZoneRule, ip, vlan, ssid string) (networkZoneRule, bool) {
	if len(rules) == 0 {
		return networkZoneRule{}, false
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
		addr = addr.Unmap()
		bestBits := -1
		var best networkZoneRule
		for _, rule := range rules {
			for _, prefix := range rule.Prefixes {
				if prefix.Contains(addr) && prefix.Bits() > bestBits {
					bestBits = prefix.Bits()
					best = rule
				}
			}
		}
		if bestBits >= 0 {
			return best, true
		}
	}
	if normalizedVLAN := strings.ToLower(strings.TrimSpace(vlan)); normalizedVLAN != "" {
		for _, rule := range rules {
			if _, ok := rule.VLANs[normalizedVLAN]; ok {
				return rule, true
			}
		}
	}
	if normalizedSSID := strings.ToLower(strings.TrimSpace(ssid)); normalizedSSID != "" {
		for _, rule := range rules {
			if _, ok := rule.SSIDs[normalizedSSID]; ok {
				return rule, true
			}
		}
	}
	return networkZoneRule{}, false
}

// loadNetworkZoneRules 读取并缓存启用状态的 network_zones；查询失败时静默返回 nil，不影响主流程。
func (s *PostgresStore) loadNetworkZoneRules(ctx context.Context) []networkZoneRule {
	if s == nil || s.db == nil {
		return nil
	}
	s.networkZones.mu.RLock()
	if !s.networkZones.loadedAt.IsZero() && time.Since(s.networkZones.loadedAt) < networkZoneCacheTTL {
		rules := s.networkZones.rules
		s.networkZones.mu.RUnlock()
		return rules
	}
	s.networkZones.mu.RUnlock()

	s.networkZones.refreshMu.Lock()
	defer s.networkZones.refreshMu.Unlock()

	s.networkZones.mu.RLock()
	if !s.networkZones.loadedAt.IsZero() && time.Since(s.networkZones.loadedAt) < networkZoneCacheTTL {
		rules := s.networkZones.rules
		s.networkZones.mu.RUnlock()
		return rules
	}
	s.networkZones.mu.RUnlock()

	rows, err := s.db.QueryContext(ctx, `SELECT network_zone_id,campus_id,COALESCE(building_id,''),COALESCE(cidrs::text,'[]'),COALESCE(ssids::text,'[]'),COALESCE(vlans::text,'[]')
FROM network_zones WHERE enabled=true ORDER BY campus_id,network_zone_id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	rawRows := make([]struct {
		zoneID     string
		campusID   string
		buildingID string
		cidrsRaw   string
		ssidsRaw   string
		vlansRaw   string
	}, 0, 16)
	for rows.Next() {
		var item struct {
			zoneID     string
			campusID   string
			buildingID string
			cidrsRaw   string
			ssidsRaw   string
			vlansRaw   string
		}
		if scanErr := rows.Scan(&item.zoneID, &item.campusID, &item.buildingID, &item.cidrsRaw, &item.ssidsRaw, &item.vlansRaw); scanErr != nil {
			return nil
		}
		rawRows = append(rawRows, item)
	}
	if rows.Err() != nil {
		return nil
	}
	rules := parseNetworkZoneRules(rawRows)
	s.networkZones.mu.Lock()
	s.networkZones.rules = rules
	s.networkZones.loadedAt = time.Now()
	s.networkZones.mu.Unlock()
	return rules
}

// enrichDimensionsFromZones 仅补齐缺失的校区、楼宇与网络区域字段，不覆盖上游认证已提供的定位值。
func enrichDimensionsFromZones(rules []networkZoneRule, dims map[string]string, ip string) {
	if len(rules) == 0 || dims == nil {
		return
	}
	if dims["campus_id"] != "" && dims["building_id"] != "" && dims["network_zone_id"] != "" {
		return
	}
	rule, ok := matchNetworkZoneRules(rules, ip, dims["vlan"], dims["ssid"])
	if !ok {
		return
	}
	if dims["campus_id"] == "" && rule.CampusID != "" {
		dims["campus_id"] = rule.CampusID
	}
	if dims["building_id"] == "" && rule.BuildingID != "" {
		dims["building_id"] = rule.BuildingID
	}
	if dims["network_zone_id"] == "" && rule.NetworkZoneID != "" {
		dims["network_zone_id"] = rule.NetworkZoneID
	}
}

func (s *PostgresStore) enrichIdentityAttributionFromZones(ctx context.Context, attr *IdentityAttribution, ip string) {
	if attr == nil || (attr.CampusID != "" && attr.BuildingID != "" && attr.NetworkZoneID != "") {
		return
	}
	rules := s.loadNetworkZoneRules(ctx)
	rule, ok := matchNetworkZoneRules(rules, ip, attr.VLAN, attr.SSID)
	if !ok {
		return
	}
	if attr.CampusID == "" && rule.CampusID != "" {
		attr.CampusID = rule.CampusID
	}
	if attr.BuildingID == "" && rule.BuildingID != "" {
		attr.BuildingID = rule.BuildingID
	}
	if attr.NetworkZoneID == "" && rule.NetworkZoneID != "" {
		attr.NetworkZoneID = rule.NetworkZoneID
	}
}
