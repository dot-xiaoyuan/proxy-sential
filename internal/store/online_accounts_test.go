package store

import (
	"context"
	"testing"
	"time"

	"proxy-sentinel/internal/evidence"
)

func TestBuildOnlineAccountSnapshotMergesDualStackAndPrioritizesRisk(t *testing.T) {
	now := time.Now().UTC()
	sessions := []rawOnlineSession{
		// 账号 A：单台手机双栈登录（IPv4 + IPv6），确认共享
		{accountID: "stu-confirmed", ip: "10.1.1.10", endpointID: "ep-1", mac: "aa:bb:cc:dd:ee:01", vlan: "101", nasIP: "172.16.0.1", campusID: "ncu", startedAt: now.Add(-20 * time.Minute), confirmedAt: now.Add(-time.Minute)},
		{accountID: "stu-confirmed", ip: "2001:250:6c04::10", endpointID: "ep-1", mac: "aa:bb:cc:dd:ee:01", vlan: "101", nasIP: "172.16.0.1", campusID: "ncu", startedAt: now.Add(-19 * time.Minute), confirmedAt: now.Add(-time.Minute)},
		// 账号 B：挂接路由器
		{accountID: "stu-router", ip: "10.1.1.20", endpointID: "ep-2", mac: "aa:bb:cc:dd:ee:02", vlan: "102", nasIP: "172.16.0.1", campusID: "ncu", startedAt: now.Add(-10 * time.Minute), confirmedAt: now.Add(-time.Minute)},
		// 账号 C：多端正常认证登录（手机 + 笔记本，未触发共享）
		{accountID: "stu-multi", ip: "10.1.1.30", endpointID: "ep-3", mac: "aa:bb:cc:dd:ee:03", vlan: "103", startedAt: now.Add(-5 * time.Minute), confirmedAt: now.Add(-time.Minute)},
		{accountID: "stu-multi", ip: "10.1.1.31", endpointID: "ep-4", mac: "aa:bb:cc:dd:ee:04", vlan: "103", startedAt: now.Add(-3 * time.Minute), confirmedAt: now.Add(-time.Minute)},
		// 账号 D：正常单端，且无旁路识别记录（依然保留在线不丢数）
		{accountID: "stu-normal", ip: "10.1.1.40", endpointID: "ep-5", mac: "aa:bb:cc:dd:ee:05", vlan: "104", startedAt: now.Add(-2 * time.Minute), confirmedAt: now.Add(-time.Minute)},
	}
	epMeta := map[string]onlineEndpointMeta{
		"ep-1": {deviceRole: "mobile", filterBrand: "Apple", rawBrand: "Apple", filterOSFamily: "iOS", model: "iPhone 15", confidenceScore: 0.92, confidenceTier: 3},
		"ep-2": {deviceRole: "unknown", filterBrand: "", filterOSFamily: ""},
		"ep-3": {deviceRole: "mobile", filterBrand: "Huawei", rawBrand: "Huawei", filterOSFamily: "HarmonyOS", confidenceScore: 0.88, confidenceTier: 3},
		"ep-4": {deviceRole: "laptop", filterBrand: "Lenovo", rawBrand: "Lenovo", filterOSFamily: "Windows", confidenceScore: 0.90, confidenceTier: 3},
	}
	findings := map[string]*onlineAccountFindingSummary{
		"stu-confirmed": {
			confirmed:     true,
			lastFindingAt: now.Add(-3 * time.Minute),
			ipOutcome:     map[string]string{"10.1.1.10": "confirmed"},
		},
	}
	routers := map[string]onlineRouterMeta{
		"ep-2": {status: "confirmed", brand: "TP-Link", model: "TL-XDR5480"},
	}

	snap := buildOnlineAccountSnapshot(now, true, sessions, epMeta, findings, routers, map[string]onlineRouterMeta{})

	// 6 条会话（含 1 对双栈）合并为 5 台认证在线终端、4 个认证在线账号
	if snap.counts.TotalAccounts != 4 || snap.counts.TotalDevices != 5 {
		t.Fatalf("unexpected totals: %+v", snap.counts)
	}
	if snap.counts.Confirmed != 1 || snap.counts.Suspected != 1 || snap.counts.MultiDevice != 1 || snap.counts.Normal != 1 {
		t.Fatalf("unexpected bucket counts: %+v", snap.counts)
	}

	// 验证风险优先排序：确认共享 -> 挂接路由 -> 多端登录 -> 正常单端
	wantOrder := []string{"stu-confirmed", "stu-router", "stu-multi", "stu-normal"}
	for i, want := range wantOrder {
		if snap.accounts[i].AccountID != want {
			t.Fatalf("order[%d] = %s, want %s", i, snap.accounts[i].AccountID, want)
		}
	}

	// 验证双栈合并结果
	first := snap.accounts[0]
	if first.DeviceCount != 1 || first.SessionCount != 2 || len(first.Devices) != 1 {
		t.Fatalf("expected dual-stack merged to 1 device: %+v", first)
	}
	if first.Devices[0].IPv4 != "10.1.1.10" || first.Devices[0].IPv6 != "2001:250:6c04::10" || first.Devices[0].SharedOutcome != "confirmed" {
		t.Fatalf("unexpected merged device: %+v", first.Devices[0])
	}

	// 验证同源识别汇总与在线列表分母严格相等
	if snap.summary.TotalEndpoints != 5 || snap.summary.AuthOnlineEndpoints != 5 || snap.summary.AuthOnlineAccounts != 4 {
		t.Fatalf("summary mismatch with online counts: %+v", snap.summary)
	}
	// ep-1(mobile), ep-2(router), ep-3(mobile), ep-4(laptop) 共 4 台已知类型，ep-5 未识别
	if snap.summary.Coverage["device_type"].Known != 4 {
		t.Fatalf("expected 4 typed online devices, got %+v", snap.summary.Coverage["device_type"])
	}

	// 验证 ListOnlineAccounts 过滤与搜索
	pg := &PostgresStore{}
	pg.onlineAccounts.snapshot = snap
	resp, err := pg.ListOnlineAccounts(context.Background(), OnlineAccountQuery{RiskScope: "suspected", Page: 1, Limit: 20})
	if err != nil || resp.Page.Total != 1 || resp.Items[0].AccountID != "stu-router" || !resp.Items[0].HasRouter {
		t.Fatalf("unexpected suspected filter result: err=%v resp=%+v", err, resp)
	}
	respSearch, err := pg.ListOnlineAccounts(context.Background(), OnlineAccountQuery{Q: "2001:250:6c04::10", Page: 1, Limit: 20})
	if err != nil || respSearch.Page.Total != 1 || respSearch.Items[0].AccountID != "stu-confirmed" {
		t.Fatalf("unexpected IPv6 search result: err=%v resp=%+v", err, respSearch)
	}

	// 验证 ListOnlineIPs 严格一 IP 一行、不合并双栈（6 条会话 = 5 IPv4 + 1 IPv6 = 6 行），同时分布分母仍为去重 5 台设备
	if snap.summary.AuthOnlineIPs != 6 || snap.ipCounts.TotalIPs != 6 || snap.ipCounts.IPv4IPs != 5 || snap.ipCounts.IPv6IPs != 1 {
		t.Fatalf("unexpected online IP counts: summary=%+v counts=%+v", snap.summary, snap.ipCounts)
	}
	ipRespAll, err := pg.ListOnlineIPs(context.Background(), OnlineIPQuery{Page: 1, Limit: 20})
	if err != nil || ipRespAll.Page.Total != 6 || ipRespAll.Items[0].IP != "10.1.1.10" || ipRespAll.Items[0].RiskStatus != "confirmed" {
		t.Fatalf("unexpected ListOnlineIPs all result: err=%v resp=%+v", err, ipRespAll)
	}
	ipRespV6, err := pg.ListOnlineIPs(context.Background(), OnlineIPQuery{IPFamily: "ipv6", Page: 1, Limit: 20})
	if err != nil || ipRespV6.Page.Total != 1 || ipRespV6.Items[0].IP != "2001:250:6c04::10" || ipRespV6.Items[0].IPFamily != "ipv6" {
		t.Fatalf("unexpected ListOnlineIPs ipv6 result: err=%v resp=%+v", err, ipRespV6)
	}
}

func TestOnlineSnapshotCleansUnknownAndLiftsRouterConfidence(t *testing.T) {
	now := time.Now().UTC()
	sessions := []rawOnlineSession{
		{
			accountID:   "092703",
			ip:          "10.186.0.34",
			endpointID:  "mac:80:ae:54:88:c3:a6",
			mac:         "80:ae:54:88:c3:a6",
			startedAt:   now.Add(-15 * time.Minute),
			confirmedAt: now.Add(-time.Minute),
		},
	}
	// 复现 184 现场：endpoint_inventory_lookup 的 filter_brand/filter_os_family 落盘为 "unknown"，基础置信度 0.4。
	epMeta := map[string]onlineEndpointMeta{
		"mac:80:ae:54:88:c3:a6": {
			deviceRole:      "router",
			filterBrand:     "unknown",
			rawBrand:        "",
			filterOSFamily:  "unknown",
			model:           "unknown",
			deviceName:      "unknown",
			confidenceScore: 0.4,
			confidenceTier:  1,
		},
	}
	findings := map[string]*onlineAccountFindingSummary{
		"092703": {
			confirmed:     true,
			hasRouter:     true,
			lastFindingAt: now.Add(-2 * time.Minute),
			ipOutcome:     map[string]string{"10.186.0.34": "confirmed"},
			ipFindingAt:   map[string]time.Time{"10.186.0.34": now.Add(-2 * time.Minute)},
		},
	}
	routersByMAC := map[string]onlineRouterMeta{
		"80ae5488c3a6": {
			role:              "router",
			status:            "likely",
			brand:             "TP-LINK",
			confidence:        70,
			protocolConfirmed: true,
		},
	}

	snap := buildOnlineAccountSnapshot(now, true, sessions, epMeta, findings, map[string]onlineRouterMeta{}, routersByMAC)
	if len(snap.ips) != 1 {
		t.Fatalf("expected 1 online IP, got %d", len(snap.ips))
	}
	got := snap.ips[0]
	if got.Brand != "TP-LINK" {
		t.Fatalf("expected router brand TP-LINK instead of unknown, got %q", got.Brand)
	}
	if got.OSFamily != "" || got.Model != "" || got.DeviceName != "" {
		t.Fatalf("expected unknown placeholders stripped, got os=%q model=%q name=%q", got.OSFamily, got.Model, got.DeviceName)
	}
	if got.ConfidenceScore != 0.88 || got.ConfidenceTier != 3 {
		t.Fatalf("expected likely router protocol confidence lifted to 0.88 (tier 3), got score=%v tier=%d", got.ConfidenceScore, got.ConfidenceTier)
	}
	if got.RiskStatus != "confirmed" || got.RiskReason != "确认路由器共享" {
		t.Fatalf("unexpected risk status: %+v", got)
	}

	// 验证共享行为观测回退构建 IP 风险摘要（与 10.186.0.34 列表状态一致）。
	doc := sharedBehaviorObservationDoc{
		Reasons:  []string{"认证出口的镜像活动与明确路由器角色证据一致"},
		EventIDs: []string{"evt-1"},
	}
	doc.Router = &struct {
		Role             string `json:"role"`
		Brand            string `json:"brand"`
		Model            string `json:"model"`
		Status           string `json:"status"`
		RoleSource       string `json:"role_source"`
		RoleRule         string `json:"role_rule"`
		RoleEvidenceID   string `json:"role_evidence_id"`
		RoleValueExcerpt string `json:"role_value_excerpt"`
		AssessmentID     string `json:"assessment_id"`
	}{
		Role:             "router",
		Brand:            "TP-LINK",
		Status:           "likely",
		RoleSource:       "ssdp",
		RoleRule:         "ssdp-advertised-internet-gateway",
		RoleEvidenceID:   "ev-router-1",
		RoleValueExcerpt: "uuid:abc::urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		AssessmentID:     "assess-1",
	}
	fb := buildSharedBehaviorRiskSnapshot("10.186.0.34", "obs-1", "confirmed", 95, "authenticated_router", []string{"router_identity"}, 0, now, true, doc)
	if fb.Level != "high" || fb.Score != 95 || fb.Confidence != 0.95 || fb.Window != "current" {
		t.Fatalf("unexpected shared behavior risk fallback: %+v", fb)
	}
	if fb.DetectionBasis != "shared_device_divergence" || len(fb.EvidenceIDs) == 0 {
		t.Fatalf("expected strong basis and evidence ids: %+v", fb)
	}

	// 验证 IP 维度终端识别回退与认证在线 IP 列表完全同源。
	inv := buildOnlineIPDeviceInventory("10.186.0.34", "24h", snap.ips)
	if inv.Status != "single_candidate" || len(inv.Devices) != 1 || inv.Devices[0].Brand != "TP-LINK" || inv.Devices[0].Confidence != 0.88 {
		t.Fatalf("unexpected IP device inventory fallback: %+v", inv)
	}
	if len(inv.Signals) < 3 {
		t.Fatalf("expected strong auth & router signals, got %+v", inv.Signals)
	}

	// 验证共享观测证据与路由器协议证据转换。
	sharedEv := buildSharedBehaviorEvidence("10.186.0.34", "obs-1", "confirmed", 95, "authenticated_router", []string{"router_identity"}, now, true, doc)
	if sharedEv.Type != "router_shared_access" || sharedEv.Severity != "high" || len(sharedEv.Samples) == 0 {
		t.Fatalf("unexpected shared behavior evidence: %+v", sharedEv)
	}
	routerEv := buildRouterFactEvidence("10.186.0.34", evidence.RouterEvidence{
		EvidenceID:  "ev-router-1",
		Source:      "ssdp",
		RuleID:      "ssdp-advertised-internet-gateway",
		Brand:       "TP-LINK",
		Strength:    "strong",
		Score:       70,
		Explanation: "SSDP 宣告为 InternetGatewayDevice",
		RawValue:    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	}, now)
	if routerEv.Type != "router_protocol_fact" || routerEv.Severity != "high" || len(routerEv.Samples) < 2 {
		t.Fatalf("unexpected router fact evidence: %+v", routerEv)
	}
}

// TestOnlineSnapshotPropagatesSharedBasisAndRouterFlag 验证 OnlineIPItem/OnlineAccountDevice 透传 SharedBasis，
// 区分路由确认（authenticated_router / persistent_router_oui_nat）与纯共享代理确认（persistent_cross_ttl_nat）。
func TestOnlineSnapshotPropagatesSharedBasisAndRouterFlag(t *testing.T) {
	now := time.Now().UTC()
	sessions := []rawOnlineSession{
		{accountID: "061064", ip: "10.186.4.6", endpointID: "mac:68:db:54:2f:15:31", mac: "68:db:54:2f:15:31", startedAt: now.Add(-48 * time.Hour), confirmedAt: now.Add(-time.Minute)},
		{accountID: "419100260098", ip: "222.204.16.46", endpointID: "mac:24:cf:24:65:d7:34", mac: "24:cf:24:65:d7:34", startedAt: now.Add(-48 * time.Hour), confirmedAt: now.Add(-time.Minute)},
	}
	findings := map[string]*onlineAccountFindingSummary{
		"061064": {
			confirmed:     true,
			hasRouter:     true,
			lastFindingAt: now.Add(-2 * time.Minute),
			ipOutcome:     map[string]string{"10.186.4.6": "confirmed"},
			ipBasis:       map[string]string{"10.186.4.6": "persistent_router_oui_nat"},
			ipFindingAt:   map[string]time.Time{"10.186.4.6": now.Add(-2 * time.Minute)},
		},
		"419100260098": {
			confirmed:     true,
			hasRouter:     false,
			lastFindingAt: now.Add(-2 * time.Minute),
			ipOutcome:     map[string]string{"222.204.16.46": "confirmed"},
			ipBasis:       map[string]string{"222.204.16.46": "persistent_cross_ttl_nat"},
			ipFindingAt:   map[string]time.Time{"222.204.16.46": now.Add(-2 * time.Minute)},
		},
	}

	snap := buildOnlineAccountSnapshot(now, true, sessions, map[string]onlineEndpointMeta{}, findings, map[string]onlineRouterMeta{}, map[string]onlineRouterMeta{})
	byIP := map[string]OnlineIPItem{}
	for _, item := range snap.ips {
		byIP[item.IP] = item
	}
	phi := byIP["10.186.4.6"]
	if phi.SharedBasis != "persistent_router_oui_nat" || !phi.IsRouter || phi.RiskStatus != "confirmed" || phi.RiskReason != "确认路由器共享" {
		t.Fatalf("unexpected persistent_router_oui_nat OnlineIPItem: %+v", phi)
	}
	mi := byIP["222.204.16.46"]
	if mi.SharedBasis != "persistent_cross_ttl_nat" || mi.IsRouter || mi.RiskStatus != "confirmed" || mi.RiskReason != "确认共享上网" {
		t.Fatalf("unexpected persistent_cross_ttl_nat OnlineIPItem: %+v", mi)
	}

	// 验证在线账号展开明细 OnlineAccountDevice.IsRouter 与在线 IP 列表口径完全一致。
	byAcct := map[string]OnlineAccountItem{}
	for _, a := range snap.accounts {
		byAcct[a.AccountID] = a
	}
	if acct := byAcct["061064"]; !acct.HasRouter || len(acct.Devices) != 1 || !acct.Devices[0].IsRouter || acct.Devices[0].SharedBasis != "persistent_router_oui_nat" {
		t.Fatalf("expected persistent_router_oui_nat account & device marked IsRouter=true, got %+v", acct)
	}
	if acct := byAcct["419100260098"]; acct.HasRouter || len(acct.Devices) != 1 || acct.Devices[0].IsRouter || acct.Devices[0].SharedBasis != "persistent_cross_ttl_nat" {
		t.Fatalf("expected persistent_cross_ttl_nat account & device marked IsRouter=false, got %+v", acct)
	}

	// 验证 OnlineIPExactReader 精确索引查询与风险全集导出不受前缀冲突截断。
	pg := &PostgresStore{}
	pg.onlineAccounts.snapshot = snap
	gotIP, found, _, err := pg.GetOnlineIPExact(context.Background(), "10.186.4.6")
	if err != nil || !found || gotIP.AccountID != "061064" || !gotIP.IsRouter {
		t.Fatalf("GetOnlineIPExact mismatch: err=%v found=%v item=%+v", err, found, gotIP)
	}
	acctIPs, _, err := pg.ListOnlineIPsByAccountExact(context.Background(), "061064")
	if err != nil || len(acctIPs) != 1 || acctIPs[0].IP != "10.186.4.6" {
		t.Fatalf("ListOnlineIPsByAccountExact mismatch: err=%v items=%+v", err, acctIPs)
	}
	riskIPs, _, err := pg.ListRiskOnlineIPs(context.Background(), "")
	if err != nil || len(riskIPs) != 2 {
		t.Fatalf("ListRiskOnlineIPs mismatch: err=%v len=%d", err, len(riskIPs))
	}
}

func TestOnlineAccountSnapshotMergesSameMACDualStackVariants(t *testing.T) {
	now := time.Now().UTC()
	sessions := []rawOnlineSession{
		// 场景 1：一条带 mac: 前缀 endpoint_id，另一条无 endpoint_id 且 MAC 大写
		{
			accountID:   "stu-mac-only",
			ip:          "10.10.0.10",
			endpointID:  "mac:62:c4:76:00:00:d6",
			mac:         "",
			vlan:        "201",
			nasIP:       "172.16.0.1",
			startedAt:   now.Add(-15 * time.Minute),
			confirmedAt: now.Add(-time.Minute),
		},
		{
			accountID:   "stu-mac-only",
			ip:          "2001:250:6c04::d6",
			endpointID:  "",
			mac:         "62:C4:76:00:00:D6",
			vlan:        "201",
			nasIP:       "172.16.0.1",
			startedAt:   now.Add(-14 * time.Minute),
			confirmedAt: now.Add(-30 * time.Second),
		},
		// 场景 2：先出现退化为 ip: 前缀的 endpoint_id + mac，后出现 mac: 前缀的 endpoint_id
		{
			accountID:   "stu-ip-fallback",
			ip:          "10.0.0.1",
			endpointID:  "ip:10.0.0.1",
			mac:         "aa-bb-cc-dd-ee-ff",
			vlan:        "202",
			nasIP:       "172.16.0.2",
			startedAt:   now.Add(-12 * time.Minute),
			confirmedAt: now.Add(-time.Minute),
		},
		{
			accountID:   "stu-ip-fallback",
			ip:          "2001:250:6c04::ff",
			endpointID:  "mac:aa:bb:cc:dd:ee:ff",
			mac:         "AA:BB:CC:DD:EE:FF",
			vlan:        "202",
			nasIP:       "172.16.0.2",
			startedAt:   now.Add(-10 * time.Minute),
			confirmedAt: now.Add(-20 * time.Second),
		},
	}

	epMeta := map[string]onlineEndpointMeta{
		"mac:62:c4:76:00:00:d6": {
			deviceRole:      "mobile",
			filterBrand:     "Apple",
			filterOSFamily:  "iOS",
			confidenceScore: 0.9,
			confidenceTier:  3,
		},
		"mac:aa:bb:cc:dd:ee:ff": {
			deviceRole:      "router",
			filterBrand:     "TP-Link",
			confidenceScore: 0.85,
			confidenceTier:  3,
		},
	}
	routerByEP := map[string]onlineRouterMeta{
		"mac:aa:bb:cc:dd:ee:ff": {
			role:       "router",
			status:     "confirmed",
			brand:      "TP-Link",
			model:      "TL-XDR5480",
			confidence: 90,
		},
	}

	snap := buildOnlineAccountSnapshot(now, true, sessions, epMeta, map[string]*onlineAccountFindingSummary{}, routerByEP, map[string]onlineRouterMeta{})
	if snap.counts.TotalAccounts != 2 || snap.counts.TotalDevices != 2 {
		t.Fatalf("expected 2 accounts and 2 merged devices, got %+v", snap.counts)
	}

	byAcct := map[string]OnlineAccountItem{}
	for _, item := range snap.accounts {
		byAcct[item.AccountID] = item
	}

	acct1 := byAcct["stu-mac-only"]
	if acct1.DeviceCount != 1 || acct1.SessionCount != 2 || len(acct1.Devices) != 1 {
		t.Fatalf("expected stu-mac-only merged to 1 device, got %+v", acct1)
	}
	dev1 := acct1.Devices[0]
	if dev1.IPv4 != "10.10.0.10" || dev1.IPv6 != "2001:250:6c04::d6" || dev1.EndpointID != "mac:62:c4:76:00:00:d6" {
		t.Fatalf("unexpected merged device for stu-mac-only: %+v", dev1)
	}
	if dev1.Brand != "Apple" || dev1.DeviceType != "mobile" {
		t.Fatalf("expected epMeta matched via mac: endpoint_id for stu-mac-only, got %+v", dev1)
	}

	acct2 := byAcct["stu-ip-fallback"]
	if acct2.DeviceCount != 1 || acct2.SessionCount != 2 || len(acct2.Devices) != 1 {
		t.Fatalf("expected stu-ip-fallback merged to 1 device, got %+v", acct2)
	}
	dev2 := acct2.Devices[0]
	if dev2.IPv4 != "10.0.0.1" || dev2.IPv6 != "2001:250:6c04::ff" || dev2.EndpointID != "mac:aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected mac: endpoint_id preferred over ip: for stu-ip-fallback, got %+v", dev2)
	}
	if !acct2.HasRouter || !dev2.IsRouter || dev2.RouterModel != "TL-XDR5480" {
		t.Fatalf("expected routerByEP matched via preferred mac: endpoint_id, got acct=%+v dev=%+v", acct2, dev2)
	}
}
