package controlplane

import (
	"context"
	"fmt"
	"strings"

	"proxy-sentinel/internal/fingerprint"
	"proxy-sentinel/internal/store"
)

// enrichEndpointProfileWithRouterEvidence 在单个终端详情响应上清理路由器伪装 DHCP 假冲突并叠加有效路由协议证据。
func enrichEndpointProfileWithRouterEvidence(ctx context.Context, reader any, endpointID string, profile *store.EndpointIdentityProfile) {
	if profile == nil || endpointID == "" {
		return
	}
	sanitizeMasqueradedNetworkDHCPOnInventory(profile.Recognition)
	routerReader, ok := reader.(store.EndpointRouterEvidenceReader)
	if !ok {
		return
	}
	evidenceMap, err := routerReader.EndpointRouterEvidence(ctx, []store.RouterEndpointLookup{{
		EndpointID: endpointID,
		MAC:        profile.Endpoint.PrimaryMAC,
	}})
	if err != nil {
		return
	}
	ev, found := evidenceMap[endpointID]
	if !found {
		return
	}
	if profile.Recognition == nil {
		profile.Recognition = &store.EndpointDeviceInventory{
			EndpointID: endpointID,
			PrimaryMAC: profile.Endpoint.PrimaryMAC,
		}
	}
	applyRouterProtocolEvidenceToInventory(profile.Recognition, ev)
}

// routerProtocolLiftedConfidence 将有效路由协议证据转换为与终端台账同量纲（0–0.99）的置信度。
func routerProtocolLiftedConfidence(ev store.EndpointRouterEvidence) float64 {
	if !ev.ProtocolConfirmed {
		return 0
	}
	base := float64(ev.Confidence) / 100.0
	var floor float64
	switch strings.ToLower(strings.TrimSpace(ev.Status)) {
	case "confirmed":
		floor = 0.95
	case "likely":
		floor = 0.88
	case "candidate":
		if strings.TrimSpace(ev.Brand) != "" || strings.TrimSpace(ev.Model) != "" {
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

func mappedRouterDeviceType(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "access_point", "ap":
		return "access_point"
	case "router", "gateway":
		return "router"
	default:
		return ""
	}
}

func isPlaceholderInventoryValue(value string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	return trimmed == "" || trimmed == "unknown" || trimmed == "未知"
}

func routerProtocolSourceLabel(sources []string) string {
	mapping := map[string]string{
		"ssdp":            "SSDP/UPnP",
		"upnp":            "SSDP/UPnP",
		"http_management": "管理页指纹",
		"http":            "管理页指纹",
		"snmp":            "SNMP",
		"lldp":            "LLDP",
		"cdp":             "CDP",
		"mdns":            "mDNS",
		"ieee1905":        "IEEE 1905",
	}
	seen := map[string]struct{}{}
	labels := make([]string, 0, len(sources))
	for _, src := range sources {
		key := strings.ToLower(strings.TrimSpace(src))
		label := mapping[key]
		if label == "" {
			continue
		}
		if _, ok := seen[label]; !ok {
			seen[label] = struct{}{}
			labels = append(labels, label)
		}
	}
	if len(labels) == 0 {
		return "独立路由协议"
	}
	return strings.Join(labels, " / ")
}

// applyRouterProtocolEvidenceToListItem 将有效路由协议证据融合到终端台账列表项，
// 补齐类型、品牌与型号并同步提升设备识别度，与终端档案详情页保持统一口径。
func applyRouterProtocolEvidenceToListItem(item *store.DeviceInventoryListItem, ev store.EndpointRouterEvidence) {
	if item == nil || !ev.ProtocolConfirmed {
		return
	}
	lifted := routerProtocolLiftedConfidence(ev)
	if lifted <= 0 {
		return
	}
	if mappedType := mappedRouterDeviceType(ev.Role); mappedType != "" {
		if isPlaceholderInventoryValue(item.DeviceType) || item.DeviceTypeConfidence < lifted {
			item.DeviceType = mappedType
		}
		if item.DeviceTypeConfidence < lifted {
			item.DeviceTypeConfidence = lifted
		}
	}
	if brand := strings.TrimSpace(ev.Brand); brand != "" {
		if isPlaceholderInventoryValue(item.Brand) || item.BrandConfidence < lifted {
			item.Brand = brand
		}
		if item.BrandConfidence < lifted {
			item.BrandConfidence = lifted
		}
	}
	if model := strings.TrimSpace(ev.Model); model != "" {
		if isPlaceholderInventoryValue(item.Model) || item.ModelConfidence < lifted {
			item.Model = model
		}
		if item.ModelConfidence < lifted {
			item.ModelConfidence = lifted
		}
	}
}

// applyRouterProtocolEvidenceToInventory 将有效路由协议证据融合到终端识别完整档案，
// 并替换陈旧的“缺少独立协议确认”提示。
func applyRouterProtocolEvidenceToInventory(rec *store.EndpointDeviceInventory, ev store.EndpointRouterEvidence) {
	if rec == nil || !ev.ProtocolConfirmed {
		return
	}
	lifted := routerProtocolLiftedConfidence(ev)
	if lifted <= 0 {
		return
	}
	if mappedType := mappedRouterDeviceType(ev.Role); mappedType != "" {
		if isPlaceholderInventoryValue(rec.DeviceType) || rec.DeviceTypeConfidence < lifted {
			rec.DeviceType = mappedType
		}
		if rec.DeviceTypeConfidence < lifted {
			rec.DeviceTypeConfidence = lifted
		}
	}
	if brand := strings.TrimSpace(ev.Brand); brand != "" {
		if isPlaceholderInventoryValue(rec.Brand) || rec.BrandConfidence < lifted {
			rec.Brand = brand
		}
		if rec.BrandConfidence < lifted {
			rec.BrandConfidence = lifted
		}
	}
	if model := strings.TrimSpace(ev.Model); model != "" {
		if isPlaceholderInventoryValue(rec.Model) || rec.ModelConfidence < lifted {
			rec.Model = model
		}
		if rec.ModelConfidence < lifted {
			rec.ModelConfidence = lifted
		}
	}
	if rec.RecognitionConfidence < lifted {
		rec.RecognitionConfidence = lifted
	}

	filtered := make([]string, 0, len(rec.RecognitionEvidence)+1)
	for _, entry := range rec.RecognitionEvidence {
		if strings.Contains(entry, "网络设备类型缺少独立协议确认") {
			continue
		}
		filtered = append(filtered, entry)
	}
	target := strings.TrimSpace(strings.Join([]string{strings.TrimSpace(ev.Brand), strings.TrimSpace(ev.Model)}, " "))
	note := fmt.Sprintf("路由协议确认（%s）", routerProtocolSourceLabel(ev.Sources))
	if target != "" {
		note += "：" + target
	}
	already := false
	for _, existing := range filtered {
		if existing == note {
			already = true
			break
		}
	}
	if !already {
		filtered = append(filtered, note)
	}
	rec.RecognitionEvidence = filtered
}

// sanitizeMasqueradedNetworkDHCPOnInventory 读侧同步清洗历史物化记录中由家用路由器伪装 Windows DHCP 产生的假冲突，
// 保证已落盘终端（如 TP-Link TL-XDR3010）升级后立即消除「router vs desktop 冲突」与矛盾的 Windows 辅助线索。
func sanitizeMasqueradedNetworkDHCPOnInventory(rec *store.EndpointDeviceInventory) {
	if rec == nil {
		return
	}
	dt := strings.ToLower(strings.TrimSpace(rec.DeviceType))
	if dt != "router" && dt != "access_point" && dt != "switch" && dt != "firewall" {
		return
	}
	v := strings.ToLower(strings.TrimSpace(rec.Vendor))
	b := strings.ToLower(strings.TrimSpace(rec.Brand))
	if v == "" || b == "" || (!strings.Contains(v, b) && !strings.Contains(b, v)) {
		return
	}
	if strings.TrimSpace(rec.Model) == "" {
		return
	}

	isNetworkRole := func(role string) bool {
		switch strings.ToLower(strings.TrimSpace(role)) {
		case "router", "access_point", "switch", "firewall":
			return true
		default:
			return false
		}
	}

	removed := false
	hasNonDHCPTypeConflict := false
	if len(rec.DimensionEvidence) > 0 {
		filtered := make([]fingerprint.DimensionEvidence, 0, len(rec.DimensionEvidence))
		for _, entry := range rec.DimensionEvidence {
			if entry.Dimension == "device_type" {
				val := strings.ToLower(strings.TrimSpace(entry.Value))
				if entry.Layer == "fingerbank_dhcp" && val != "" && !isNetworkRole(val) {
					removed = true
					continue
				}
				if val != "" && !strings.EqualFold(val, rec.DeviceType) && entry.Confidence >= .85 {
					hasNonDHCPTypeConflict = true
				}
			}
			filtered = append(filtered, entry)
		}
		rec.DimensionEvidence = filtered
	}
	if len(rec.ProductCandidates) > 0 {
		filtered := make([]fingerprint.ProductCandidate, 0, len(rec.ProductCandidates))
		for _, cand := range rec.ProductCandidates {
			cdt := strings.ToLower(strings.TrimSpace(cand.DeviceType))
			if cand.Source == "fingerbank_dhcp" && cdt != "" && !isNetworkRole(cdt) {
				removed = true
				continue
			}
			filtered = append(filtered, cand)
		}
		rec.ProductCandidates = filtered
	}
	if len(rec.SourceMatches) > 0 {
		filtered := make([]fingerprint.SourceMatch, 0, len(rec.SourceMatches))
		for _, m := range rec.SourceMatches {
			if m.Strength == "auxiliary" && len(m.Fields) > 0 {
				allDHCP := true
				for _, f := range m.Fields {
					if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(f)), "dhcp_") {
						allDHCP = false
						break
					}
				}
				role := strings.ToLower(strings.TrimSpace(m.Role))
				name := strings.ToLower(strings.TrimSpace(m.Name))
				osFam := strings.ToLower(strings.TrimSpace(m.OS))
				if allDHCP && (role == "desktop" || role == "laptop" || strings.Contains(name, "windows") || strings.Contains(osFam, "windows")) {
					removed = true
					continue
				}
			}
			filtered = append(filtered, m)
		}
		rec.SourceMatches = filtered
	}
	if removed && !hasNonDHCPTypeConflict {
		filteredDims := make([]string, 0, len(rec.ConflictDimensions))
		for _, dim := range rec.ConflictDimensions {
			if dim == "device_type" {
				continue
			}
			filteredDims = append(filteredDims, dim)
		}
		rec.ConflictDimensions = filteredDims
		if len(rec.ConflictDimensions) == 0 {
			rec.RecognitionConflict = false
			if rec.RecognitionDiagnostics.Reason == "conflict" {
				rec.RecognitionDiagnostics.Reason = ""
			}
		}
	}
}
