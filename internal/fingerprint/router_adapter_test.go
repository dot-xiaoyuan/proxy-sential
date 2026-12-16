package fingerprint

import "testing"

func TestRouterRulesRejectTPLinkAdapters(t *testing.T) {
	rules, err := LoadRouterRuleSet(EmbeddedRouterRules())
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"TP-Link", "TP-Link TL-WN823N", "TP-Link Archer T3U", "TP-Link Archer TX20U", "TP-Link Archer TBE400E", "TP-Link UE300", "TP-Link TG-3468"} {
		for _, match := range rules.Match(map[string][]string{"hostname": {input}, "http_title": {input}}) {
			if match.Rule.Role == "router" && !match.Rule.Exclude {
				t.Errorf("adapter %q matched router rule %s", input, match.Rule.ID)
			}
		}
	}
	for _, input := range []string{"TP-Link Archer C7", "TP-Link Archer AX55", "TP-Link Archer BE800", "TP-Link Omada ER605", "TL-WDR5620"} {
		found := false
		for _, match := range rules.Match(map[string][]string{"hostname": {input}}) {
			found = found || match.Rule.Role == "router" && !match.Rule.Exclude
		}
		if !found {
			t.Errorf("router %q no longer matches", input)
		}
	}
}

// TestRouterVendorReferenceMatchesPhicommAndFeixun 验证斐讯（Phicomm/Feixun）OUI 厂商可命中品牌参考规则且不越权判为确认路由器。
func TestRouterVendorReferenceMatchesPhicommAndFeixun(t *testing.T) {
	rules, err := LoadRouterRuleSet(EmbeddedRouterRules())
	if err != nil {
		t.Fatal(err)
	}
	for _, vendor := range []string{"Phicomm (Shanghai) Co., Ltd.", "Shanghai Feixun Communication Co.,Ltd."} {
		matches := rules.Match(map[string][]string{"oui_vendor": {vendor}})
		matchedVendorRef := false
		for _, m := range matches {
			if m.Rule.ID == "router-vendor-reference" && m.Rule.Role == "unknown" && m.Rule.Strength == "weak" {
				matchedVendorRef = true
			}
			if m.Rule.Role == "router" && !m.Rule.Exclude {
				t.Fatalf("仅 OUI 厂商 %q 不得直接判定为 router 角色: rule=%s", vendor, m.Rule.ID)
			}
		}
		if !matchedVendorRef {
			t.Fatalf("斐讯 OUI 厂商 %q 未命中 router-vendor-reference", vendor)
		}
	}
	// 防止忽略大小写后把常见网络/域名词（Fast Ethernet、fast.com、fast-cdn）误判为路由器厂商参考。
	for _, benign := range []string{"Fast Ethernet", "fast.com", "fast-cdn"} {
		for _, m := range rules.Match(map[string][]string{
			"lldp_system_description": {benign},
			"tls_san":                 {benign},
			"hostname":                {benign},
		}) {
			if m.Rule.ID == "router-vendor-reference" {
				t.Fatalf("常见非厂商词 %q 误命中 router-vendor-reference", benign)
			}
		}
	}
}
