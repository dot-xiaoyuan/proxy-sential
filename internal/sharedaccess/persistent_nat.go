package sharedaccess

import (
	"net"
	"slices"
	"strings"

	"proxy-sentinel/internal/policy"
)

const (
	// PersistentRouterOUINAT 表示纯路由厂商 OUI 出口在同一认证会话下跨时段持续共现双 TTL 与多 TLS 共享特征。
	PersistentRouterOUINAT = "persistent_router_oui_nat"
	// PersistentCrossTTLNAT 表示同一认证会话下跨多日持续共现 64+128 双初始 TTL 簇与多 TLS 协议特征（排除已知单终端）。
	PersistentCrossTTLNAT = "persistent_cross_ttl_nat"
)

// PersistentNATProof 记录跨时段持久 NAT/共享行为与同会话设备身份的交叉印证依据。
// 该结构随 Window 持久化，确保策略决策与历史审计均可独立复核。
type PersistentNATProof struct {
	Basis          string `json:"basis"`
	Account        string `json:"account_id"`
	Session        string `json:"session_id"`
	MAC            string `json:"mac"`
	OUIVendor      string `json:"oui_vendor"`
	MatchedBrand   string `json:"matched_brand,omitempty"`
	ObservedCount  int    `json:"observed_count"`
	ObservedDays   int    `json:"observed_days"`
	ObservedHours  int    `json:"observed_hours"`
	CrossTTL64_128 bool   `json:"cross_ttl_64_128"`
}

// IsPersistentNATBasis 判断确认依据是否属于跨时段持久 NAT 确认通道。
func IsPersistentNATBasis(basis string) bool {
	return basis == PersistentRouterOUINAT || basis == PersistentCrossTTLNAT
}

// HasCrossTTL64And128 检查当前窗口同方向内是否反复共现初始 TTL=64 与初始 TTL=128 两簇。
func (w Window) HasCrossTTL64And128() bool {
	byDirection := map[string]struct {
		v64  []string
		v128 []string
	}{}
	for _, path := range w.TTLPaths {
		dir, initial, ok := TTLPathFamily(path)
		if !ok {
			continue
		}
		entry := byDirection[dir]
		if initial == 64 {
			entry.v64 = append(entry.v64, path)
		} else if initial == 128 {
			entry.v128 = append(entry.v128, path)
		}
		byDirection[dir] = entry
	}
	for _, entry := range byDirection {
		if len(entry.v64) == 0 || len(entry.v128) == 0 {
			continue
		}
		pair := append(append([]string{}, entry.v64...), entry.v128...)
		if w.repeatedTogether("ttl_path", pair) {
			return true
		}
	}
	return false
}

// HasPersistentNATProof 校验跨时段持久 NAT 确认依据的完整性、同源活动包、无冲突与频次门槛。
func (w Window) HasPersistentNATProof() bool {
	p, a := w.PersistentProof, w.Activity
	if p == nil || a == nil || !IsPersistentNATBasis(p.Basis) || p.Account == "" || p.Session == "" || strings.TrimSpace(p.OUIVendor) == "" ||
		normalizeMACForCompare(p.MAC) != normalizeMACForCompare(a.MAC) || w.MixedClientVLAN ||
		a.At.Before(w.From) || a.At.After(w.To) || !slices.Contains(w.EventIDs, a.EventID) {
		return false
	}
	mac, err := net.ParseMAC(a.MAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return false
	}
	for _, c := range w.Conflicts {
		if !strings.HasPrefix(c, "capture_interval_incomplete:") && !strings.HasPrefix(c, "capture_unlocated_loss:") && c != "feature_value_limit" {
			return false
		}
	}
	if !slices.ContainsFunc(w.Records, func(r RecordRef) bool {
		return r.EventID == a.EventID && r.Source == "handshake-sidecar" && r.InstanceID != ""
	}) {
		return false
	}
	if !w.HasRepeatedFeature("ttl_path") || !w.HasRepeatedFeature("tls_stack") {
		return false
	}
	switch p.Basis {
	case PersistentRouterOUINAT:
		// 纯路由厂商 OUI 出口：至少跨 2 天且 >=10 次，或 24h 内跨 >=3 独立小时且 >=10 次。
		return (p.ObservedDays >= 2 && p.ObservedCount >= 10) || (p.ObservedHours >= 3 && p.ObservedCount >= 10)
	case PersistentCrossTTLNAT:
		// 双栖路由厂商 OUI 出口：必须明确共现 64+128 双初始 TTL 簇，且满足多日持续或高密度跨时段共现。
		if !p.CrossTTL64_128 || !w.HasCrossTTL64And128() {
			return false
		}
		return (p.ObservedDays >= 3 && p.ObservedCount >= 5) ||
			(p.ObservedDays >= 2 && p.ObservedCount >= 20) ||
			(p.ObservedHours >= 6 && p.ObservedCount >= 30)
	default:
		return false
	}
}

func persistentNATSessionMatches(w Window, ss []policy.Session) bool {
	if w.PersistentProof == nil || w.Activity == nil {
		return false
	}
	proofMAC := normalizeMACForCompare(w.PersistentProof.MAC)
	if proofMAC == "" {
		return false
	}
	matched := false
	for _, s := range ss {
		if s.IP != w.IP || s.CampusID != w.CampusID || s.AccessDomain != w.AccessDomain {
			continue
		}
		if s.State(w.Activity.At) != "active" {
			continue
		}
		mac, err := net.ParseMAC(strings.TrimSpace(s.MAC))
		if err != nil || mac.String() != proofMAC || s.ID != w.PersistentProof.Session || s.AccountID != w.PersistentProof.Account {
			return false
		}
		matched = true
	}
	return matched
}
