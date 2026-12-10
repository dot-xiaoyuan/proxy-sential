package fingerprint

import "testing"

// TestRuijie1GAndPrefixRulesDoNotMislabelHuawei 回归验证锐捷（含 1G/EG/S/AP/WS）设备不会被华为或华三规则误标。
func TestRuijie1GAndPrefixRulesDoNotMislabelHuawei(t *testing.T) {
	rules, err := LoadRouterRuleSet(EmbeddedRouterRules())
	if err != nil {
		t.Fatal(err)
	}

	// 锐捷/Reyee 型号与 1G 标识在无显式 Huawei 标记时，不得命中任何 Huawei 或 H3C 规则。
	ruijieSamples := []string{
		"Ruijie 1G",
		"Ruijie 1G Switch",
		"RG-1G",
		"EG105G",
		"EG210G-P",
		"EG3230",
		"Ruijie RG-EG105G",
		"Ruijie RG-EG210G-P",
		"RG-S2910-24GT4SFP-L",
		"RG-S5750",
		"RG-NBS3100-8GT2SFP",
		"RG-ES205GC",
		"RG-AP840-I",
		"RG-RAP2260(G)",
		"RG-WS6008",
		"WS6008",
	}
	for _, sample := range ruijieSamples {
		matches := rules.Match(map[string][]string{
			"hostname":                {sample},
			"vendor_class":            {sample},
			"software":                {sample},
			"lldp_system_name":        {sample},
			"lldp_system_description": {sample},
			"http_server":             {sample},
			"http_title":              {sample},
		})
		for _, m := range matches {
			if m.Brand == "Huawei" || m.Brand == "H3C" {
				t.Errorf("锐捷样本 %q 误命中了 %s 规则 %s", sample, m.Brand, m.Rule.ID)
			}
		}
	}

	// 验证锐捷新规则准确归类路由器、AP、AC 与交换机。
	expected := []struct {
		sample string
		role   string
		brand  string
	}{
		{"RG-EG105G", "router", "Ruijie"},
		{"RG-NBR6215-E", "router", "Ruijie"},
		{"RG-AP840-I", "ap", "Ruijie"},
		{"RG-RAP2260(G)", "ap", "Ruijie"},
		{"RG-WS6008", "ap", "Ruijie"},
		{"RG-S2910-24GT4SFP-L", "switch", "Ruijie"},
		{"RG-NBS3100-8GT2SFP", "switch", "Ruijie"},
	}
	for _, tc := range expected {
		matches := rules.Match(map[string][]string{"hostname": {tc.sample}})
		found := false
		for _, m := range matches {
			if m.Brand == tc.brand && m.Rule.Role == tc.role {
				found = true
			}
		}
		if !found {
			t.Errorf("锐捷样本 %q 未命中预期角色 %s/%s: %+v", tc.sample, tc.brand, tc.role, matches)
		}
	}

	// 验证设备规则库中锐捷 OUI + 1G 不会误标为华为。
	ouiCSV := []byte("Assignment,Organization Name\n00D0F8,Ruijie Networks Co., Ltd.\n58696E,Ruijie Networks Co., Ltd.\n")
	lib, err := LoadWithData("ruijie-oui-test", ouiCSV, embeddedRules, []byte("[]"), embeddedBrandAliases)
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range []string{"Ruijie 1G", "RG-S2910-24GT4SFP-L", "RG-AP840-I", "EG105G"} {
		res := lib.IdentifySignals(Signals{
			MAC:       "00:d0:f8:11:22:33",
			Hostnames: []string{sample},
		})
		if res.Brand == "Huawei" || res.Brand == "H3C" {
			t.Errorf("锐捷 OUI + %q 误标为 %q: %+v", sample, res.Brand, res)
		}
	}
	if ref := MACVendorBrandReference("00:d0:f8:11:22:33", "Ruijie Networks Co., Ltd.", .9); ref == nil || ref.Brand != "Ruijie" {
		t.Fatalf("锐捷 OUI 品牌参考异常: %+v", ref)
	}
}

// TestRouterRulesPreventCrossBrandAndWirelessNICFalsePositives 核查华为/华三跨厂商前缀边界与 USB/PCIe 无线网卡防误报。
func TestRouterRulesPreventCrossBrandAndWirelessNICFalsePositives(t *testing.T) {
	rules, err := LoadRouterRuleSet(EmbeddedRouterRules())
	if err != nil {
		t.Fatal(err)
	}

	// 跨厂商前缀边界：不得将他牌路由器/AP 误标为华为或华三。
	crossBrandCases := []struct {
		input         string
		forbiddenBrands []string
	}{
		{"Tenda AC1200", []string{"Huawei", "H3C"}},
		{"Linksys EA6900", []string{"Huawei", "H3C"}},
		{"Ubiquiti USG-3P", []string{"Huawei", "H3C"}},
		{"TP-Link Omada ER605", []string{"Huawei", "H3C"}},
		{"TP-Link TL-ER7206", []string{"Huawei", "H3C"}},
		{"TP-Link TL-WA850RE", []string{"Huawei", "H3C"}},
		{"Huawei S5731", []string{"H3C"}},
		{"Huawei Switch S12700E-8", []string{"H3C"}},
	}
	for _, tc := range crossBrandCases {
		matches := rules.Match(map[string][]string{"hostname": {tc.input}, "http_title": {tc.input}})
		for _, m := range matches {
			for _, bad := range tc.forbiddenBrands {
				if m.Brand == bad {
					t.Errorf("样本 %q 误命中禁止品牌 %s (规则 %s)", tc.input, bad, m.Rule.ID)
				}
			}
		}
	}

	// USB/PCIe 无线网卡边界：不得命中任何非排除路由器规则。
	wirelessNICs := []string{
		"TP-Link Archer T3U",
		"TP-Link Archer TX20U",
		"TP-Link Archer TBE400E",
		"TP-Link Archer TXE75E",
		"TP-Link TL-WN823N",
		"TP-Link TL-WDN5200",
		"Tenda W311MI",
		"Tenda W322U",
		"ASUS PCE-AX58BT",
		"ASUS USB-AC68",
		"Realtek RTL8812AU USB Wireless Adapter",
		"Intel Wi-Fi 6E AX210",
		"USB Wireless LAN Card",
		"PCIe Wi-Fi 6 Adapter",
	}
	for _, nic := range wirelessNICs {
		matches := rules.Match(map[string][]string{
			"hostname":     {nic},
			"vendor_class": {nic},
			"software":     {nic},
			"http_title":   {nic},
		})
		for _, m := range matches {
			if m.Rule.Role == "router" && !m.Rule.Exclude {
				t.Errorf("无线网卡 %q 误命中路由器规则 %s (%s)", nic, m.Rule.ID, m.Brand)
			}
		}
	}
}
