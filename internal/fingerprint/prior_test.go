package fingerprint

import "testing"

// TestVendorPriorPureRouterVendorsAndFalsePositiveGuard 验证纯路由厂商先验覆盖国产家用路由 OUI 且不误伤普通厂商。
func TestVendorPriorPureRouterVendorsAndFalsePositiveGuard(t *testing.T) {
	positive := []string{
		"TP-LINK TECHNOLOGIES CO.,LTD.",
		"Phicomm (Shanghai) Co., Ltd.",
		"SHENZHEN MERCURY COMMUNICATION TECHNOLOGIES CO.,LTD.",
		"Tenda Technology Co.,Ltd.Dongguan branch",
		"Shenzhen Tenda Technology Co., Ltd.",
		"SHENZHEN FAST TECHNOLOGIES CO.,LTD",
		"D-Link International",
		"NETGEAR",
		"Linksys LLC",
		"GL Technologies (Hong Kong) Limited",
		"Mercusys Technologies Co., Ltd.",
	}
	for _, vendor := range positive {
		gotType, gotConf, ok := LookupVendorPrior(vendor)
		if !ok || gotType != "router" || gotConf != 0.4 {
			t.Fatalf("vendor %q: got (%q, %v, %t), want (router, 0.4, true)", vendor, gotType, gotConf, ok)
		}
	}

	// 常见普通终端/双栖厂商或无关英文词（如 Mercury Marine / Fastly）不得误命中纯路由器先验。
	negative := []string{
		"Intel Corporate",
		"Apple, Inc.",
		"Beijing Xiaomi Mobile Software Co., Ltd",
		"Huawei Device Co., Ltd.",
		"Mercury Marine",
		"Fastly, Inc.",
		"Realtek Semiconductor Corp.",
	}
	for _, vendor := range negative {
		gotType, _, ok := LookupVendorPrior(vendor)
		if ok && gotType == "router" {
			t.Fatalf("non-pure-router vendor %q unexpectedly matched router prior", vendor)
		}
	}
}
