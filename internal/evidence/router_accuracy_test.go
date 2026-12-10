package evidence

import (
	"testing"
	"time"

	"proxy-sentinel/internal/normalized"
)

// TestAnalyzeRoutersHonorsAPPrefilterMarkerAndPreservesAuditCount 验证采集层前置排除标记跳过路由器打分并保留审计计数，且不误拦路由能力报文。
func TestAnalyzeRoutersHonorsAPPrefilterMarkerAndPreservesAuditCount(t *testing.T) {
	asOf := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	apAnchor := routerTestEvent("lldp", "2026-12-10T02:59:00Z", "84:A9:C4:8D:D6:A0", map[string]any{
		"system_name":         "Huawei AP-AirEngine5762",
		"system_capabilities": "bridge,wlan",
		"ap_prefiltered":      true,
		"pre_excluded_role":   "ap",
		"ap_prefilter_reason": "lldp_ap",
		"infrastructure":      true,
	})
	apTTL := routerTestEvent("ttl", "2026-12-10T02:59:05Z", "84:A9:C4:8D:D6:A0", map[string]any{"ttl": 255})

	result, err := AnalyzeRouters([]normalized.Event{apAnchor, apTTL}, RouterOptions{AsOf: asOf})
	if err != nil {
		t.Fatal(err)
	}
	if result.APPrefilteredEvents != 2 {
		t.Fatalf("APPrefilteredEvents = %d, want 2", result.APPrefilteredEvents)
	}
	if len(result.Assessments) != 0 {
		t.Fatalf("前置过滤的 AP 事件不应再进入路由器打分生成评估: %+v", result.Assessments)
	}

	// 若设备主动宣告 VRRP 路由角色，即使误带前置标记也必须放行进入路由判定。
	vrrpOverride := routerTestControlEvent("vrrp", "2026-12-10T02:59:10Z", "AA:BB:CC:DD:EE:41", "224.0.0.18", map[string]any{
		"version":           2,
		"virtual_router_id": 12,
		"priority":          120,
		"ap_prefiltered":    true,
	})
	overrideRes, err := AnalyzeRouters([]normalized.Event{vrrpOverride}, RouterOptions{AsOf: asOf})
	if err != nil {
		t.Fatal(err)
	}
	if overrideRes.APPrefilteredEvents != 0 || len(overrideRes.Assessments) != 1 || overrideRes.Assessments[0].Role != "router" {
		t.Fatalf("VRRP 路由宣告不应被 AP 前置标记屏蔽: %+v", overrideRes)
	}
}

// TestAnalyzeRoutersRejectsRuijie1GMislabeledAsHuawei 验证锐捷 1G/EG/S/AP 设备结合 OUI 不会被误标为华为或华三。
func TestAnalyzeRoutersRejectsRuijie1GMislabeledAsHuawei(t *testing.T) {
	asOf := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		kind    string
		payload map[string]any
		wantNot string
	}{
		{
			name:    "锐捷 OUI + EG105G 主机名",
			kind:    "dhcp",
			payload: map[string]any{"oui_vendor": "Ruijie Networks Co., Ltd.", "hostname": "EG105G"},
			wantNot: "Huawei",
		},
		{
			name:    "锐捷 OUI + 1G 标识",
			kind:    "dhcp",
			payload: map[string]any{"oui_vendor": "Ruijie Networks Co., Ltd.", "hostname": "Ruijie-1G-Dorm"},
			wantNot: "Huawei",
		},
		{
			name:    "锐捷交换机 RG-S2910-24GT4SFP-L",
			kind:    "lldp",
			payload: map[string]any{"oui_vendor": "Ruijie Networks Co., Ltd.", "system_name": "RG-S2910-24GT4SFP-L"},
			wantNot: "H3C",
		},
		{
			name:    "锐捷 OUI + 矛盾无前缀 WS7100",
			kind:    "dhcp",
			payload: map[string]any{"oui_vendor": "Ruijie Networks Co., Ltd.", "hostname": "WS7100"},
			wantNot: "Huawei",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := routerTestEvent(tc.kind, "2026-12-10T02:59:00Z", "00:D0:F8:11:22:33", tc.payload)
			res, err := AnalyzeRouters([]normalized.Event{ev}, RouterOptions{AsOf: asOf})
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range res.Assessments {
				if a.Brand == tc.wantNot || a.Brand == "Huawei" || a.Brand == "H3C" {
					t.Fatalf("%s 误标为 %q: %+v", tc.name, a.Brand, a)
				}
			}
		})
	}
}

// TestAnalyzeRoutersProtectsWirelessNICAndNetworkInfraFromRouterFalsePositives 加固“拿不准不报”底线，核查无线网卡及华为/华三交换机、防火墙防误报路由器边界。
func TestAnalyzeRoutersProtectsWirelessNICAndNetworkInfraFromRouterFalsePositives(t *testing.T) {
	asOf := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)

	// 1. USB / PCIe 无线网卡即使伴随 TTL 或弱 SSDP 线索，也不得判为路由器。
	nicEvents := []struct {
		name    string
		payload map[string]any
	}{
		{"TP-Link Archer TX20U", map[string]any{"hostname": "TP-Link Archer TX20U", "oui_vendor": "TP-Link"}},
		{"TP-Link Archer TBE400E", map[string]any{"hostname": "TP-Link Archer TBE400E"}},
		{"Tenda W311MI USB", map[string]any{"hostname": "Tenda W311MI"}},
		{"ASUS PCE-AX58BT", map[string]any{"hostname": "ASUS PCE-AX58BT"}},
		{"Realtek USB Wireless Adapter", map[string]any{"hostname": "Realtek RTL8812AU USB Wireless Adapter"}},
		{"Intel PCIe Wi-Fi 6E", map[string]any{"software_name": "Intel Wi-Fi 6E AX210 PCIe Adapter"}},
		{"中文无线网卡描述", map[string]any{"hostname": "桌面PCIe无线网卡"}},
	}
	for i, tc := range nicEvents {
		mac := "AA:BB:CC:11:22:0" + string(rune('1'+i))
		res, err := AnalyzeRouters([]normalized.Event{
			routerTestEvent("dhcp", "2026-12-10T02:58:00Z", mac, tc.payload),
			routerTestEvent("ttl", "2026-12-10T02:59:00Z", mac, map[string]any{"ttl": 128}),
		}, RouterOptions{AsOf: asOf})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range res.Assessments {
			if a.ConfirmedRouter || a.Role == "router" {
				t.Fatalf("无线网卡 %s 误报为路由器: %+v", tc.name, a)
			}
		}
	}

	// 2. 华为/华三非路由器基础设施（即使带 TTL 或弱提示）不得升级为路由器或 confirmed。
	infraCases := []struct {
		name     string
		events   []normalized.Event
		wantRole string
	}{
		{
			name: "Huawei CloudEngine 交换机 + TTL",
			events: []normalized.Event{
				routerTestEvent("snmp", "2026-12-10T02:58:00Z", "AA:BB:CC:22:33:01", map[string]any{"system_description": "Huawei CloudEngine S5731"}),
				routerTestEvent("ttl", "2026-12-10T02:59:00Z", "AA:BB:CC:22:33:01", map[string]any{"ttl": 255}),
			},
			wantRole: "switch",
		},
		{
			name: "Huawei USG 防火墙 + VRRP",
			events: []normalized.Event{
				routerTestEvent("snmp", "2026-12-10T02:58:00Z", "AA:BB:CC:22:33:02", map[string]any{"system_description": "Huawei USG6300E"}),
				routerTestControlEvent("vrrp", "2026-12-10T02:59:00Z", "AA:BB:CC:22:33:02", "224.0.0.18", map[string]any{"version": 2, "virtual_router_id": 1, "priority": 100}),
			},
			wantRole: "firewall",
		},
		{
			name: "H3C WA6638 AP + TTL",
			events: []normalized.Event{
				routerTestEvent("lldp", "2026-12-10T02:58:00Z", "AA:BB:CC:22:33:03", map[string]any{"system_name": "H3C WA6638", "system_capabilities": "bridge,wlan"}),
				routerTestEvent("ttl", "2026-12-10T02:59:00Z", "AA:BB:CC:22:33:03", map[string]any{"ttl": 255}),
			},
			wantRole: "ap",
		},
	}
	for _, tc := range infraCases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := AnalyzeRouters(tc.events, RouterOptions{AsOf: asOf})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Assessments) != 1 {
				t.Fatalf("expected 1 assessment, got %+v", res.Assessments)
			}
			got := res.Assessments[0]
			if got.ConfirmedRouter || got.Role == "router" || got.Role != tc.wantRole {
				t.Fatalf("%s 基础设施角色判定异常: got role=%q confirmed=%t (want %q), full=%+v", tc.name, got.Role, got.ConfirmedRouter, tc.wantRole, got)
			}
		})
	}
}
