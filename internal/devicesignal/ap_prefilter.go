package devicesignal

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"proxy-sentinel/internal/fingerprint"
)

const (
	// maxPrefilteredAPs 限制动态识别 AP 缓存上限，避免异常或恶意洪泛导致内存无界增长。
	maxPrefilteredAPs = 16384
	// dynamicAPEntryTTL 控制采集层动态识别 AP 条目与锚点去重窗口的有效期。
	dynamicAPEntryTTL = 30 * time.Minute
)

// APFilterSnapshot 描述采集周期内外部已确认无线 AP 的 MAC/IP 集合及快照健康状态。
type APFilterSnapshot struct {
	MACs               map[[6]byte]struct{}
	IPs                map[netip.Addr]struct{}
	LookupFailed       bool
	ReusedPreviousList bool
}

// apPrefilterStats 记录每个采集桶内的无线 AP 前置过滤及唯一锚点证据保留计数。
type apPrefilterStats struct {
	Enabled            bool `json:"enabled"`
	ConfirmedAPs       int  `json:"confirmed_aps"`
	DynamicAPs         int  `json:"dynamic_aps"`
	LookupFailed       bool `json:"lookup_failed,omitempty"`
	ReusedPreviousList bool `json:"reused_previous_list,omitempty"`
	MarkedAnchors      int  `json:"marked_anchors"`
	FilteredFrames     int  `json:"filtered_frames"`
	FilteredPackets    int  `json:"filtered_packets"`
	FilteredControls   int  `json:"filtered_controls"`
	FilteredHandshakes int  `json:"filtered_handshakes"`
}

type apPrefilterEntry struct {
	reason     string
	observedAt time.Time
	anchored   map[string]bool
}

type apPrefilterCache struct {
	disabled         bool
	confirmed        APFilterSnapshot
	confirmedAnchors map[[6]byte]map[string]bool
	dynamic          map[[6]byte]*apPrefilterEntry
	dynamicIPs       map[netip.Addr]time.Time
	now              func() time.Time
}

func newAPPrefilterCache() *apPrefilterCache {
	return &apPrefilterCache{
		confirmedAnchors: map[[6]byte]map[string]bool{},
		dynamic:          map[[6]byte]*apPrefilterEntry{},
		dynamicIPs:       map[netip.Addr]time.Time{},
		now:              func() time.Time { return time.Now().UTC() },
	}
}

func (c *apPrefilterCache) refreshConfirmed(snapshot APFilterSnapshot) {
	if c == nil || c.disabled {
		return
	}
	if snapshot.LookupFailed {
		c.confirmed.LookupFailed = true
		c.confirmed.ReusedPreviousList = len(c.confirmed.MACs) > 0 || len(c.confirmed.IPs) > 0
		return
	}
	c.confirmed = snapshot
	c.confirmed.LookupFailed = false
	c.confirmed.ReusedPreviousList = false
	for mac := range c.confirmedAnchors {
		if _, ok := c.confirmed.MACs[mac]; !ok {
			delete(c.confirmedAnchors, mac)
		}
	}
}

func (c *apPrefilterCache) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now().UTC()
}

func (c *apPrefilterCache) pruneExpired(now time.Time) {
	if c == nil {
		return
	}
	for mac, entry := range c.dynamic {
		if now.Sub(entry.observedAt) > dynamicAPEntryTTL {
			delete(c.dynamic, mac)
		}
	}
	for ip, ts := range c.dynamicIPs {
		if now.Sub(ts) > dynamicAPEntryTTL {
			delete(c.dynamicIPs, ip)
		}
	}
}

func (c *apPrefilterCache) evictDynamicMAC(mac [6]byte) {
	if c == nil || mac == [6]byte{} {
		return
	}
	delete(c.dynamic, mac)
}

func (c *apPrefilterCache) isAPFrame(mac [6]byte, ip netip.Addr) bool {
	if c == nil || c.disabled {
		return false
	}
	if mac != [6]byte{} {
		if _, ok := c.confirmed.MACs[mac]; ok {
			return true
		}
		if entry, ok := c.dynamic[mac]; ok {
			if c.currentTime().Sub(entry.observedAt) <= dynamicAPEntryTTL {
				return true
			}
			delete(c.dynamic, mac)
		}
	}
	if ip.IsValid() && !ip.IsUnspecified() {
		if _, ok := c.confirmed.IPs[ip]; ok {
			return true
		}
	}
	return false
}

// evaluateControl 处理单条控制面信号：
// 1. 若发现路由器能力/首跳冗余宣告，立即撤销动态 AP 标记并放行；
// 2. 对已确认或明确识别的无线 AP，保留首次唯一锚点证据并附加前置排除标记，后续重复控制报文直接前置过滤。
func (c *apPrefilterCache) evaluateControl(signal controlSignal, stats *apPrefilterStats) (controlSignal, bool) {
	if c == nil || c.disabled {
		return signal, true
	}
	mac, hasMAC := parseUnicastMACBytes(signal.MAC)
	var ip netip.Addr
	if signal.IP != "" {
		if parsed, err := netip.ParseAddr(signal.IP); err == nil {
			ip = parsed
		}
	}

	if controlSignalsRouterRole(signal) {
		if hasMAC {
			c.evictDynamicMAC(mac)
		}
		return signal, true
	}

	// IEEE 1905 客户端关联/快照用于共享终端检测，除非外部已明确确认 AP 且无需入库，否则不直接吞掉客户端快照。
	if signal.Kind == "ieee1905_client_snapshot" || signal.Kind == "ieee1905_client_association" {
		return signal, true
	}

	now := c.currentTime()
	reason, identified := identifyExplicitAPControl(signal)
	confirmed := hasMAC && c.isConfirmedMAC(mac) || (ip.IsValid() && c.isConfirmedIP(ip))
	dynamicReason := ""
	if hasMAC {
		if entry, ok := c.dynamic[mac]; ok && now.Sub(entry.observedAt) <= dynamicAPEntryTTL {
			dynamicReason = entry.reason
		}
	}

	if !confirmed && !identified && dynamicReason == "" {
		return signal, true
	}

	if identified && hasMAC {
		entry := c.dynamic[mac]
		if entry == nil {
			if len(c.dynamic) >= maxPrefilteredAPs {
				c.pruneExpired(now)
			}
			if len(c.dynamic) < maxPrefilteredAPs {
				entry = &apPrefilterEntry{reason: reason, observedAt: now, anchored: map[string]bool{}}
				c.dynamic[mac] = entry
			}
		} else {
			entry.observedAt = now
			if entry.reason == "" {
				entry.reason = reason
			}
		}
	}

	if reason == "" {
		if dynamicReason != "" {
			reason = dynamicReason
		} else {
			reason = "confirmed_ap"
		}
	}

	// 对尚未记录唯一锚点的明确 AP 识别信号，保留唯一原文证据并打上 ap_prefiltered 前置排除标记。
	shouldMarkAnchor := false
	if confirmed && hasMAC {
		anchors := c.confirmedAnchors[mac]
		if anchors == nil {
			anchors = map[string]bool{}
			c.confirmedAnchors[mac] = anchors
		}
		if (identified || signal.Kind == "lldp" || signal.Kind == "cdp" || signal.Kind == "ssdp") && !anchors[signal.Kind] {
			anchors[signal.Kind] = true
			shouldMarkAnchor = true
		}
	} else if hasMAC {
		if entry := c.dynamic[mac]; entry != nil {
			if (identified || signal.Kind == "lldp" || signal.Kind == "cdp" || signal.Kind == "ssdp") && !entry.anchored[signal.Kind] {
				entry.anchored[signal.Kind] = true
				shouldMarkAnchor = true
			}
		}
	}

	if shouldMarkAnchor {
		if stats != nil {
			stats.MarkedAnchors++
		}
		return markAPPrefilteredSignal(signal, reason), true
	}

	if stats != nil {
		stats.FilteredControls++
		stats.FilteredFrames++
	}
	return controlSignal{}, false
}

func (c *apPrefilterCache) isConfirmedMAC(mac [6]byte) bool {
	_, ok := c.confirmed.MACs[mac]
	return ok
}

func (c *apPrefilterCache) isConfirmedIP(ip netip.Addr) bool {
	_, ok := c.confirmed.IPs[ip]
	return ok
}

func (c *apPrefilterCache) snapshotStats(stats *apPrefilterStats) {
	if c == nil || stats == nil {
		return
	}
	stats.Enabled = !c.disabled
	stats.ConfirmedAPs = len(c.confirmed.MACs) + len(c.confirmed.IPs)
	stats.DynamicAPs = len(c.dynamic)
	stats.LookupFailed = c.confirmed.LookupFailed
	stats.ReusedPreviousList = c.confirmed.ReusedPreviousList
}

func parseUnicastMACBytes(raw string) ([6]byte, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 {
		return [6]byte{}, false
	}
	var out [6]byte
	copy(out[:], hw)
	if out == [6]byte{} {
		return [6]byte{}, false
	}
	return out, true
}

func controlSignalRouterInputs(signal controlSignal) map[string][]string {
	inputs := map[string][]string{}
	add := func(key string, payloadKeys ...string) {
		for _, pk := range payloadKeys {
			if raw, ok := signal.Payload[pk]; ok && raw != nil {
				text := strings.TrimSpace(fmt.Sprint(raw))
				if text != "" && text != "<nil>" {
					inputs[key] = append(inputs[key], text)
				}
			}
		}
	}
	switch signal.Kind {
	case "lldp":
		add("lldp_system_name", "system_name")
		add("lldp_system_description", "system_description")
		add("lldp_capabilities", "system_capabilities")
	case "cdp":
		add("cdp_system_name", "system_name")
		add("cdp_platform", "platform")
		add("cdp_software", "software")
		add("cdp_capabilities", "capabilities")
	case "ssdp":
		add("ssdp_type", "st", "nt", "usn")
		add("http_server", "server")
	}
	return inputs
}

func controlInputsContain(inputs map[string][]string, key string, needles ...string) bool {
	for _, value := range inputs[key] {
		lower := strings.ToLower(value)
		for _, needle := range needles {
			if strings.Contains(lower, strings.ToLower(needle)) {
				return true
			}
		}
	}
	return false
}

func controlSignalsRouterRole(signal controlSignal) bool {
	if signal.Kind == "vrrp" || signal.Kind == "hsrp" {
		return true
	}
	inputs := controlSignalRouterInputs(signal)
	if controlInputsContain(inputs, "lldp_capabilities", "router", "routing") ||
		controlInputsContain(inputs, "cdp_capabilities", "router", "routing") {
		return true
	}
	if signal.Kind == "ssdp" && controlInputsContain(inputs, "ssdp_type", "InternetGatewayDevice", "WANDevice") {
		return true
	}
	for _, match := range fingerprint.DefaultRouterRuleSet().Match(inputs) {
		if !match.Rule.Exclude && match.Rule.Role == "router" {
			return true
		}
	}
	return false
}

// identifyExplicitAPControl 仅在协议字段明确证明设备为无线 AP 且无路由器特征冲突时返回 true。
func identifyExplicitAPControl(signal controlSignal) (string, bool) {
	if signal.Kind != "lldp" && signal.Kind != "cdp" && signal.Kind != "ssdp" {
		return "", false
	}
	if controlSignalsRouterRole(signal) {
		return "", false
	}
	inputs := controlSignalRouterInputs(signal)
	for _, match := range fingerprint.DefaultRouterRuleSet().Match(inputs) {
		if match.Rule.Role == "ap" {
			return "router_rule:" + match.Rule.ID, true
		}
	}
	if signal.Kind == "lldp" && controlInputsContain(inputs, "lldp_capabilities", "wlan") {
		return "lldp_wlan_capability", true
	}
	// 使用标准化设备指纹库对明确协议字段做辅助确认，仅接受高置信度 access_point。
	protocolFields := map[string][]string{}
	for _, field := range []string{"lldp_system_name", "lldp_system_description", "cdp_platform", "http_server"} {
		if values := inputs[field]; len(values) > 0 {
			protocolFields[field] = values
		}
	}
	if len(protocolFields) > 0 {
		res := fingerprint.Default().IdentifySignals(fingerprint.Signals{
			MAC:            signal.MAC,
			ProtocolFields: protocolFields,
		})
		if res.DeviceType == "access_point" && res.DeviceTypeConfidence >= 0.85 {
			return "device_rule:access_point", true
		}
	}
	return "", false
}

func markAPPrefilteredSignal(signal controlSignal, reason string) controlSignal {
	payload := make(map[string]any, len(signal.Payload)+4)
	for k, v := range signal.Payload {
		payload[k] = v
	}
	payload["ap_prefiltered"] = true
	payload["pre_excluded_role"] = "ap"
	payload["ap_prefilter_reason"] = reason
	payload["infrastructure"] = true
	signal.Payload = payload
	return signal
}
