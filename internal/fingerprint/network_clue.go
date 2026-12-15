package fingerprint

import "strings"

// A network role inferred only from a self-reported hostname is a clue, not a
// confirmed type. Keep it below the UI's confirmed-type threshold until an
// independent protocol (UPnP/IGD, HTTP server, LLDP/CDP, SNMP, mDNS model or a
// non-hostname rule) agrees.
const hostnameNetworkClueConfidence = .65

var networkDeviceRoles = map[string]bool{
	"router":       true,
	"access_point": true,
	"switch":       true,
	"firewall":     true,
}

// applyNetworkDeviceAmbiguityPolicy prevents two common misreadings:
//  1. a hostname such as a router model being presented as a confirmed router;
//  2. a DHCP/client user-agent OS fingerprint becoming the operating system of
//     a router, AP or switch, even though those devices do not run that OS.
func applyNetworkDeviceAmbiguityPolicy(result *Result, signals Signals) {
	if result == nil || !networkDeviceRoles[strings.ToLower(strings.TrimSpace(result.DeviceType))] {
		return
	}
	if !hasIndependentNetworkType(result, signals) {
		cap := hostnameNetworkClueConfidence
		if result.Confidence > cap {
			result.Confidence = cap
		}
		if result.DeviceTypeConfidence > cap {
			result.DeviceTypeConfidence = cap
		}
		if result.ModelConfidence > cap {
			result.ModelConfidence = cap
		}
		brandCorroborated := vendorMatchesBrand(result.Vendor, result.Brand)
		if !brandCorroborated && result.BrandConfidence > cap {
			result.BrandConfidence = cap
		}
		capHostnameDimensions(result, cap, brandCorroborated)
		if hasHostnameNetworkTypeEvidence(result) {
			result.Evidence = append(result.Evidence, "主机名线索: 网络设备类型缺少独立协议确认，按类型线索展示")
		} else {
			result.Evidence = append(result.Evidence, "网络设备类型缺少独立协议确认，按类型线索展示")
		}
	}
	suppressWeakNetworkOS(result)
	suppressMasqueradedNetworkDHCP(result)
}

// hasIndependentNetworkType looks for device-type evidence for the same role
// that did not come from a hostname. An OUI alone is deliberately excluded.
func hasIndependentNetworkType(result *Result, signals Signals) bool {
	for _, entry := range result.DimensionEvidence {
		if entry.Dimension != "device_type" || !strings.EqualFold(strings.TrimSpace(entry.Value), result.DeviceType) {
			continue
		}
		if entry.Field == "hostname" || entry.Layer == "hostname_hint" {
			continue
		}
		return true
	}
	return hasIndependentNetworkSignal(signals, result.Model)
}

func hasIndependentNetworkSignal(signals Signals, model string) bool {
	fields := []string{
		"ssdp_model", "ssdp_manufacturer", "http_server", "http_title",
		"snmp_sysdescr", "snmp_sysoid", "lldp_system_description",
		"lldp_capabilities", "cdp_platform", "cdp_device_id",
		"dns_sd_model", "mdns_model", "service_type",
	}
	markers := []string{
		"router", "gateway", "access point", "wireless ap", "switch",
		"tp-link", "cisco", "h3c", "ruijie", "huawei", "internetgatewaydevice",
	}
	model = strings.ToLower(strings.TrimSpace(model))
	vendorClass := strings.ToLower(strings.TrimSpace(signals.DHCPVendorClass))
	vendorMarkers := []string{"router", "gateway", "access point", "wireless ap", "switch", "tp-link", "cisco", "h3c", "ruijie", "huawei ap"}
	for _, marker := range vendorMarkers {
		if strings.Contains(vendorClass, marker) {
			return true
		}
	}
	for _, field := range fields {
		for _, value := range signals.ProtocolFields[field] {
			lower := strings.ToLower(strings.TrimSpace(value))
			if lower == "" {
				continue
			}
			if model != "" && strings.Contains(lower, model) {
				return true
			}
			for _, marker := range markers {
				if strings.Contains(lower, marker) {
					return true
				}
			}
		}
	}
	return false
}

func hasHostnameNetworkTypeEvidence(result *Result) bool {
	for _, entry := range result.DimensionEvidence {
		if entry.Dimension != "device_type" || !strings.EqualFold(strings.TrimSpace(entry.Value), result.DeviceType) {
			continue
		}
		if entry.Field == "hostname" || entry.Layer == "hostname_hint" {
			return true
		}
	}
	return false
}

func capHostnameDimensions(result *Result, cap float64, brandCorroborated bool) {
	for index := range result.DimensionEvidence {
		entry := &result.DimensionEvidence[index]
		if entry.Field != "hostname" {
			continue
		}
		if entry.Layer != "device_rule" && entry.Layer != "hostname_hint" && entry.Layer != "protocol_catalog" {
			continue
		}
		switch entry.Dimension {
		case "brand":
			if brandCorroborated {
				continue
			}
		case "device_type", "model", "product_family":
		default:
			continue
		}
		if entry.Confidence > cap {
			entry.Confidence = cap
		}
	}
}

func vendorMatchesBrand(vendor, brand string) bool {
	v := strings.ToLower(strings.TrimSpace(vendor))
	b := strings.ToLower(strings.TrimSpace(brand))
	if v == "" || b == "" {
		return false
	}
	return strings.Contains(v, b) || strings.Contains(b, v)
}

func suppressWeakNetworkOS(result *Result) {
	if strings.TrimSpace(result.OSFamily) == "" {
		return
	}
	if hasStrongNetworkOSEvidence(result) {
		return
	}
	ignored := result.OSFamily
	result.OSFamily = ""
	result.OSFamilyConfidence = 0
	filtered := result.DimensionEvidence[:0]
	for _, entry := range result.DimensionEvidence {
		if entry.Dimension == "os_family" {
			continue
		}
		filtered = append(filtered, entry)
	}
	result.DimensionEvidence = filtered
	result.Evidence = append(result.Evidence, "网络设备不采用 DHCP/UA/TTL 指纹确认操作系统；已忽略 "+ignored)
}

func hasStrongNetworkOSEvidence(result *Result) bool {
	for _, entry := range result.DimensionEvidence {
		if entry.Dimension != "os_family" {
			continue
		}
		switch entry.Layer {
		case "protocol_catalog", "model_catalog", "snmp":
			return true
		case "device_rule":
			if entry.Field != "hostname" {
				return true
			}
		}
	}
	return false
}

// suppressMasqueradedNetworkDHCP 压制家用路由器 WAN 口伪装 Windows DHCP（如 MSFT 5.0）导致的假冲突：
// 当硬件 IEEE OUI 厂商与型号均已指向网络设备（如 TP-Link TL-XDR3010）时，移除 Fingerbank DHCP 产生的
// 非网络设备类型候选（desktop/laptop/mobile）及仅由 DHCP 触发的 Windows 辅助线索，避免误报「识别冲突」。
func suppressMasqueradedNetworkDHCP(result *Result) {
	if result == nil || !networkDeviceRoles[strings.ToLower(strings.TrimSpace(result.DeviceType))] {
		return
	}
	if !vendorMatchesBrand(result.Vendor, result.Brand) || strings.TrimSpace(result.Model) == "" {
		return
	}

	removedDHCPType := false
	hasNonDHCPTypeConflict := false
	filteredEvidence := make([]DimensionEvidence, 0, len(result.DimensionEvidence))
	for _, entry := range result.DimensionEvidence {
		if entry.Dimension == "device_type" {
			val := strings.ToLower(strings.TrimSpace(entry.Value))
			if entry.Layer == "fingerbank_dhcp" && val != "" && !networkDeviceRoles[val] {
				removedDHCPType = true
				continue
			}
			if val != "" && !strings.EqualFold(val, result.DeviceType) && entry.Confidence >= .85 {
				hasNonDHCPTypeConflict = true
			}
		}
		filteredEvidence = append(filteredEvidence, entry)
	}
	result.DimensionEvidence = filteredEvidence

	filteredCandidates := make([]ProductCandidate, 0, len(result.ProductCandidates))
	for _, cand := range result.ProductCandidates {
		dt := strings.ToLower(strings.TrimSpace(cand.DeviceType))
		if cand.Source == "fingerbank_dhcp" && dt != "" && !networkDeviceRoles[dt] {
			removedDHCPType = true
			continue
		}
		filteredCandidates = append(filteredCandidates, cand)
	}
	result.ProductCandidates = filteredCandidates

	// 同步过滤仅由 DHCP 字段触发且指向桌面/Windows 的辅助线索，避免与网络设备主结论自相矛盾。
	filteredMatches := make([]SourceMatch, 0, len(result.SourceMatches))
	for _, m := range result.SourceMatches {
		if isMasqueradedDHCPAuxiliaryMatch(m) {
			removedDHCPType = true
			continue
		}
		filteredMatches = append(filteredMatches, m)
	}
	result.SourceMatches = filteredMatches

	if removedDHCPType && !hasNonDHCPTypeConflict {
		filteredConflicts := make([]string, 0, len(result.ConflictDimensions))
		for _, dim := range result.ConflictDimensions {
			if dim == "device_type" {
				continue
			}
			filteredConflicts = append(filteredConflicts, dim)
		}
		result.ConflictDimensions = filteredConflicts
		if len(result.ConflictDimensions) == 0 {
			result.Conflict = false
			if result.Diagnostics.Reason == "conflict" {
				result.Diagnostics.Reason = ""
			}
		}
		result.Evidence = append(result.Evidence, "硬件厂商与型号已指向网络设备，已忽略伪装的 DHCP 桌面特征")
	}
}

func isMasqueradedDHCPAuxiliaryMatch(m SourceMatch) bool {
	if m.Strength != "auxiliary" {
		return false
	}
	if len(m.Fields) == 0 {
		return false
	}
	for _, f := range m.Fields {
		lf := strings.ToLower(strings.TrimSpace(f))
		if !strings.HasPrefix(lf, "dhcp_") {
			return false
		}
	}
	role := strings.ToLower(strings.TrimSpace(m.Role))
	name := strings.ToLower(strings.TrimSpace(m.Name))
	osFam := strings.ToLower(strings.TrimSpace(m.OS))
	return role == "desktop" || role == "laptop" || strings.Contains(name, "windows") || strings.Contains(osFam, "windows")
}
