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

// TestAnalyzeRoutersExemptsNATDownstreamUAConflictAndConfirmsCorroboratedSSDPIGD 验证两项核心准确性修复：
// 1. 存在明确路由协议强证据（SSDP IGD / DHCP 强路由器型号）时，下挂终端普通 HTTP UA 不得倒扣 -35 分；
// 2. SSDP IGD 宣告与明确路由器型号或路由器厂商 OUI 交叉印证可晋升 confirmed，而单独无印证 SSDP IGD 仍维持 likely。
func TestAnalyzeRoutersExemptsNATDownstreamUAConflictAndConfirmsCorroboratedSSDPIGD(t *testing.T) {
	asOf := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	igdTarget := "urn:schemas-upnp-org:device:InternetGatewayDevice:1"

	// 1. 复现 184 实库 772096362：SSDP IGD + 强型号 TL-WDR5666 + 下挂 Windows UA，不应被倒扣至 35 分 candidate，应直接 confirmed。
	res1, err := AnalyzeRouters([]normalized.Event{
		routerTestEvent("ssdp", "2026-12-16T05:55:00Z", "F8:C9:03:8F:E5:CE", map[string]any{
			"ssdp_advertisement": "alive",
			"nt":                 igdTarget,
			"usn":                "uuid:tplink-5666::" + igdTarget,
			"server":             "TPOS/1.0.0 UPnP/1.0 TL-WDR5666/1.0",
			"oui_vendor":         "TP-LINK TECHNOLOGIES CO.,LTD.",
		}),
		routerTestEvent("handshake", "2026-12-16T05:56:00Z", "F8:C9:03:8F:E5:CE", map[string]any{
			"user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
		}),
	}, RouterOptions{AsOf: asOf})
	if err != nil {
		t.Fatal(err)
	}
	if len(res1.Assessments) != 1 {
		t.Fatalf("expected 1 assessment, got %+v", res1.Assessments)
	}
	got1 := res1.Assessments[0]
	if !got1.ConfirmedRouter || got1.Status != "confirmed" || got1.Confidence < 80 || got1.Role != "router" || got1.Model != "TL-WDR5666" {
		t.Fatalf("SSDP IGD + model + NAT downstream UA should confirm without -35 penalty, got %+v", got1)
	}

	// 2. 复现 184 实库 092890：SSDP IGD + 路由器厂商 OUI（无型号字符串）+ 下挂 Windows UA，应晋升 confirmed。
	res2, err := AnalyzeRouters([]normalized.Event{
		routerTestEvent("ssdp", "2026-12-16T05:55:00Z", "9C:47:82:1F:3B:DC", map[string]any{
			"ssdp_advertisement": "alive",
			"nt":                 igdTarget,
			"usn":                "uuid:tplink-igd::" + igdTarget,
			"oui_vendor":         "TP-LINK TECHNOLOGIES CO.,LTD.",
		}),
		routerTestEvent("handshake", "2026-12-16T05:56:00Z", "9C:47:82:1F:3B:DC", map[string]any{
			"user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
		}),
	}, RouterOptions{AsOf: asOf})
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Assessments) != 1 || !res2.Assessments[0].ConfirmedRouter || res2.Assessments[0].Status != "confirmed" || res2.Assessments[0].Confidence < 80 {
		t.Fatalf("SSDP IGD + router OUI should confirm, got %+v", res2.Assessments)
	}

	// 3. 复现 184 实库 093458 / 363009250010：DHCP 主机名强型号 TL-WDR5620 + 下挂 Windows UA，不得倒扣成 35 分 candidate，应保持 likely(60) 且不单源 confirmed。
	res3, err := AnalyzeRouters([]normalized.Event{
		routerTestEvent("dhcp", "2026-12-16T05:55:00Z", "74:39:89:AF:67:AD", map[string]any{
			"hostname":   "TL-WDR5620易展版",
			"oui_vendor": "TP-LINK TECHNOLOGIES CO.,LTD.",
		}),
		routerTestEvent("handshake", "2026-12-16T05:56:00Z", "74:39:89:AF:67:AD", map[string]any{
			"user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
		}),
	}, RouterOptions{AsOf: asOf})
	if err != nil {
		t.Fatal(err)
	}
	if len(res3.Assessments) != 1 {
		t.Fatalf("expected 1 assessment, got %+v", res3.Assessments)
	}
	got3 := res3.Assessments[0]
	if got3.Status != "likely" || got3.ConfirmedRouter || got3.Confidence < 60 || got3.Model != "TL-WDR5620" {
		t.Fatalf("DHCP router model + NAT downstream UA should remain likely (>=60) and not demote to 35, got %+v", got3)
	}

	// 4. 负例：无型号且无路由厂商 OUI 的孤立 SSDP IGD 不得单源晋升 confirmed（维持 likely 60）。
	res4, err := AnalyzeRouters([]normalized.Event{
		routerTestEvent("ssdp", "2026-12-16T05:55:00Z", "AA:BB:CC:00:11:22", map[string]any{
			"ssdp_advertisement": "alive",
			"nt":                 igdTarget,
			"usn":                "uuid:plain-igd::" + igdTarget,
		}),
	}, RouterOptions{AsOf: asOf})
	if err != nil {
		t.Fatal(err)
	}
	if len(res4.Assessments) != 1 || res4.Assessments[0].ConfirmedRouter || res4.Assessments[0].Status != "likely" || res4.Assessments[0].Confidence != 60 {
		t.Fatalf("uncorroborated SSDP IGD must stay likely(60), got %+v", res4.Assessments)
	}
}
