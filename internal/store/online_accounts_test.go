package store

import (
	"context"
	"testing"
	"time"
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
