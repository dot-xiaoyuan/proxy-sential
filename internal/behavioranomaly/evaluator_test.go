package behavioranomaly

import (
	"testing"
	"time"
)

func TestEffectiveRootDomainAndEntropy(t *testing.T) {
	cases := map[string]string{
		"ort-stsdk.vivo.com.cn":                "vivo.com.cn",
		"cho-areas-detailed.trycloudflare.com": "trycloudflare.com",
		"sub.a.b.c.edu.cn":                     "c.edu.cn",
		"example.com":                          "example.com",
		"182.254.116.117":                      "182.254.116.117",
		"240e:ff:e020:98c::1":                  "240e:ff:e020:98c::1",
	}
	for in, want := range cases {
		if got := EffectiveRootDomain(in); got != want {
			t.Fatalf("EffectiveRootDomain(%q) = %q, want %q", in, got, want)
		}
	}
	if ent := ShannonEntropy("aaaaaaaaaaaa"); ent != 0 {
		t.Fatalf("expected 0 entropy for repeated char, got %f", ent)
	}
	if ent := ShannonEntropy("788fac9c8c13f0b9b106c4189aa7ba42"); ent < 3.5 {
		t.Fatalf("expected high entropy for hex token, got %f", ent)
	}
}

func TestBuiltinOpenSourcePacksAndFalsePositiveHygiene(t *testing.T) {
	if len(BuiltinDomainIndicators) < 9000 {
		t.Fatalf("expected embedded open-source packs (>9000 domains), got %d", len(BuiltinDomainIndicators))
	}
	eval := NewEvaluator(DefaultConfig(), nil)

	if len(BuiltinPopularSafeDomains) < 40000 {
		t.Fatalf("expected Tranco Top 50K + MISP safe list (>40000 domains), got %d", len(BuiltinPopularSafeDomains))
	}
	for _, safe := range []string{
		"sentry-lb.lenovo.com.cn",
		"rp.hpplay.cn",
		"account.kdocs.cn",
		"api1.origin.com",
		"autopatch.juno.ea.com",
		"static.workbuddy.cn",
		"notilo.kimi.com",
		"aweme.snssdk.com",
	} {
		if !IsPopularSafeDomain(safe) {
			t.Fatalf("expected %q suppressed by Tranco/MISP safe list", safe)
		}
	}

	// 典型开源词库应精准命中对应分类与规则
	expectHit := map[string]string{
		"pool.f2pool.com":              "crypto_mining_domain",
		"xmr.supportxmr.com":           "crypto_mining_domain",
		"www.pornhub.com":              "adult_porn_domain",
		"e-hentai.org":                 "adult_porn_domain",
		"www.expressvpn.com":           "circumvention_vpn_domain",
		"sub.justmysocks.net":          "circumvention_vpn_domain",
		"api.x.com":                    "restricted_overseas_media",
		"web.telegram.org":             "restricted_overseas_media",
		"www.bet365.com":               "gambling_domain",
		"report-miner.onethingpcs.com": "pcdn_bandwidth_abuse",
		"agent.eipedge.com":            "pcdn_bandwidth_abuse",
		"node.ttnode.com":              "pcdn_bandwidth_abuse",
		"c2.phantomstealer.st":         "malware_c2_domain",
	}
	for dom, wantRule := range expectHit {
		ind, ok := eval.matchDomainIndicator(dom)
		if !ok || ind.RuleKey != wantRule {
			t.Fatalf("domain %q expected rule %q, got ok=%v rule=%q", dom, wantRule, ok, ind.RuleKey)
		}
	}

	// 科研、开发、大厂、公共二级后缀及第三方网页埋点严禁误报
	mustNotHit := []string{
		"github.com",
		"raw.githubusercontent.com",
		"arxiv.org",
		"scholar.google.com",
		"ieeexplore.ieee.org",
		"www.adminer.com",
		"t.appsflyersdk.com",
		"www.tsinghua.edu.cn",
		"www.bilibili.com",
		"chat.openai.com",
		"autosec-timeline.delikely.eu.org",
		"foreveresports.republika.co.id",
		"demo.netlify.app",
		"demo.now.sh",
		"example.com.ru",
		"connect.facebook.net",
		"analytics.twitter.com",
		"workbuddy-extensions-1328944842.cos.ap-guangzhou.myqcloud.com",
		"dfs.glodon.com",
		"jtt-win.55kantu.com",
		"conf-darwin.xycdn.com",
		"alicoccdncmnet-hd.inter.71edge.com",
		"audiopay.pcdn.xmcdn.com",
		"dat.ruanmei.com",
		"myapi.ruanmei.com",
		"dl.haozip.com",
		"api.huduntech.com",
		"img.zbjimg.com",
		"demo.edgeone.dev",
		"image.3001.net",
		"tr.snapchat.com",
		"tr6.snapchat.com",
		"natdetection.onethingpcs.com",
	}
	for _, dom := range mustNotHit {
		if ind, ok := eval.matchDomainIndicator(dom); ok {
			t.Fatalf("domain %q must NOT match builtin indicator, but matched %+v", dom, ind)
		}
	}

	// 关闭境外受限社媒开关后不应命中 x.com / telegram.org，但仍命中 VPN 工具与色情站点
	cfgOff := DefaultConfig()
	cfgOff.EnableOverseasMedia = false
	evalOff := NewEvaluator(cfgOff, nil)
	if ind, ok := evalOff.matchDomainIndicator("api.x.com"); ok {
		t.Fatalf("expected x.com disabled when EnableOverseasMedia=false, got %+v", ind)
	}
	if ind, ok := evalOff.matchDomainIndicator("www.expressvpn.com"); !ok || ind.RuleKey != "circumvention_vpn_domain" {
		t.Fatalf("expected expressvpn.com still active when EnableOverseasMedia=false, got ok=%v ind=%+v", ok, ind)
	}
}

func TestMiningPortTighteningAndDowngrade(t *testing.T) {
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	eval := NewEvaluator(DefaultConfig(), nil)

	findings := eval.Evaluate(ObservationBatch{
		Now: now,
		DomainHits: []DomainObservation{
			// 仅 10.202.0.50 同时命中矿池域名
			{SubjectIP: "10.202.0.50", Domain: "pool.supportxmr.com", Hits: 12, FirstSeen: now.Add(-2 * time.Hour), LastSeen: now},
		},
		RiskPorts: []PortObservation{
			// 1) 仅 1~3 个时段偶发连 14444 -> 必须忽略
			{SubjectIP: "10.202.0.10", Proto: "tcp_synack", DstPort: 14444, Buckets10m: 3, DstIPChecked: true, UniqueDstIPs: 1, SampleDstIPs: []string{"45.33.32.156"}},
			// 2) 非双向建连(tcp syn) -> 必须忽略
			{SubjectIP: "10.202.0.11", Proto: "tcp", DstPort: 14444, Buckets10m: 12, DstIPChecked: true, UniqueDstIPs: 1, SampleDstIPs: []string{"45.33.32.156"}},
			// 3) BT/P2P 高扇出主机顺带撞上 14444 -> 必须忽略
			{SubjectIP: "10.202.0.12", Proto: "tcp_synack", DstPort: 14444, Buckets10m: 10, HostUniquePorts24h: 1200, DstIPChecked: true, UniqueDstIPs: 1, SampleDstIPs: []string{"45.33.32.156"}},
			// 4) 目标公网 IP 发散 (>3 个不同 IP) -> 必须忽略
			{SubjectIP: "10.202.0.13", Proto: "tcp_synack", DstPort: 14444, Buckets10m: 10, HostUniquePorts24h: 30, DstIPChecked: true, UniqueDstIPs: 8, SampleDstIPs: []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}},
			// 5) 仅内网目标 IP (公网 IP 数=0) -> 必须忽略
			{SubjectIP: "10.202.0.14", Proto: "tcp_synack", DstPort: 14444, Buckets10m: 10, HostUniquePorts24h: 10, DstIPChecked: true, UniqueDstIPs: 0},
			// 6) 纯端口持续 >=6 时段且收敛在 1 个固定公网 IP（无矿池域名）-> 应降级为 medium 建议留意并附带目标 IP
			{SubjectIP: "10.202.0.40", Proto: "tcp_synack", DstPort: 14444, Buckets10m: 8, HostUniquePorts24h: 15, DstIPChecked: true, UniqueDstIPs: 1, SampleDstIPs: []string{"45.33.32.156"}},
			// 7) 既持续连 14444 又交叉命中矿池域名 -> 应升级为 high 重点关注
			{SubjectIP: "10.202.0.50", Proto: "tcp_synack", DstPort: 14444, Buckets10m: 8, HostUniquePorts24h: 12, DstIPChecked: true, UniqueDstIPs: 1, SampleDstIPs: []string{"104.244.42.1"}},
		},
	})

	byIPPort := map[string]Finding{}
	for _, f := range findings {
		if f.RuleKey == "mining_port_activity" {
			byIPPort[f.SubjectIP] = f
		}
	}
	if len(byIPPort) != 2 {
		t.Fatalf("expected exactly 2 mining_port_activity findings (10.202.0.40 and 10.202.0.50), got %+v", byIPPort)
	}
	if byIPPort["10.202.0.40"].Severity != SeverityMedium {
		t.Fatalf("pure port mining without domain must be downgraded to medium, got %s", byIPPort["10.202.0.40"].Severity)
	}
	if byIPPort["10.202.0.50"].Severity != SeverityHigh {
		t.Fatalf("port mining corroborated with mining domain should be high, got %s", byIPPort["10.202.0.50"].Severity)
	}
}

func TestBeaconFourLayerNoiseReductionAndMADM(t *testing.T) {
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	eval := NewEvaluator(DefaultConfig(), nil)

	findings := eval.Evaluate(ObservationBatch{
		Now: now,
		Baselines: []BaselineObservation{
			// 10.202.88.2 同时存在基线暴涨，用于验证多特征交叉升级
			{SubjectIP: "10.202.88.2", ActiveHours: 60, MedianHits: 10, P90Hits: 50, Last24PeakHits: 800, LateNightHits: 200, Last24TotalHits: 1200},
		},
		Beacons: []BeaconObservation{
			// 1) 联想遥测 -> Tranco Top 50K 自动屏蔽
			{SubjectIP: "10.133.2.80", Domain: "sentry-lb.lenovo.com.cn", Count: 70, SpanHours: 11, AvgIntervalS: 600, MedianIntervalS: 600, MADMIntervalS: 1, CV: 0.01, CampusPrevalenceIPs7d: 1621, HostUniqueRoots24h: 130},
			// 2) 腾讯公共裸 IP -> 7 天全校流行度(8016)自动屏蔽
			{SubjectIP: "10.159.0.17", Domain: "182.254.116.117", Count: 70, SpanHours: 11, AvgIntervalS: 600, MedianIntervalS: 600, MADMIntervalS: 1, CV: 0.01, CampusPrevalenceIPs7d: 8016, HostUniqueRoots24h: 285},
			// 3) 校园人脸门禁（24h 仅访问 1 个根域）-> 单用途 IoT 过滤器自动屏蔽
			{SubjectIP: "210.35.249.1", Domain: "000158.face.ispt.com.cn", Count: 700, SpanHours: 12, AvgIntervalS: 30, MedianIntervalS: 30, MADMIntervalS: 0, CV: 0.0, CampusPrevalenceIPs7d: 2, HostUniqueRoots24h: 1},
			// 4) 校内私网 IP -> 自动屏蔽
			{SubjectIP: "10.133.5.5", Domain: "10.10.1.100", Count: 200, SpanHours: 8, AvgIntervalS: 60, MedianIntervalS: 60, MADMIntervalS: 0, CV: 0.0, CampusPrevalenceIPs7d: 1, HostUniqueRoots24h: 50},
			// 5) PCDN 域名（已由 pcdn_bandwidth_abuse 专门规则覆盖）-> 不重复产生心跳误报
			{SubjectIP: "210.35.148.131", Domain: "agent.eipedge.com", Count: 120, SpanHours: 10, AvgIntervalS: 300, MedianIntervalS: 300, MADMIntervalS: 1, CV: 0.01, CampusPrevalenceIPs7d: 1, HostUniqueRoots24h: 382},
			// 6) MADM 离散度过大（> 30s）-> 过滤
			{SubjectIP: "10.202.88.9", Domain: "jittery.rare-c2-test.xyz", Count: 60, SpanHours: 8, AvgIntervalS: 400, MedianIntervalS: 400, MADMIntervalS: 45, CV: 0.12, CampusPrevalenceIPs7d: 1, HostUniqueRoots24h: 80},
			// 7) 办公网真实样本：cn.eagle.cool 30分钟检查更新 + CV 0.2088 + 白名单 -> 过滤
			{SubjectIP: "192.168.0.50", Domain: "cn.eagle.cool", Count: 25, SpanHours: 11, AvgIntervalS: 1800, MedianIntervalS: 1800, MADMIntervalS: 0, CV: 0.2088, ContinuityRatio: 1.0, CampusPrevalenceIPs7d: 1, HostUniqueRoots24h: 167},
			// 8) 办公网真实样本：60.191.14.74 中间断档 7 小时（continuity_ratio=0.409）-> 过滤
			{SubjectIP: "192.168.0.74", Domain: "60.191.14.74", Count: 58, SpanHours: 11.9, AvgIntervalS: 302.6, MedianIntervalS: 300, MADMIntervalS: 0, CV: 0.0635, ContinuityRatio: 0.409, CampusPrevalenceIPs7d: 1, HostUniqueRoots24h: 111},
			// 9) 冷门软件 30 分钟稳定自动检查更新（>= 15 分钟且无交叉印证）-> 过滤
			{SubjectIP: "192.168.0.51", Domain: "update.rare-app.example", Count: 30, SpanHours: 11, AvgIntervalS: 1800, MedianIntervalS: 1800, MADMIntervalS: 0, CV: 0.01, ContinuityRatio: 0.98, CampusPrevalenceIPs7d: 1, HostUniqueRoots24h: 80},
			// 10) 孤立罕见域名高频稳定心跳 -> 保留但仅给 SeverityMedium（建议留意，不乱打 90 分）
			{SubjectIP: "10.202.88.1", Domain: "c2.rare-solo-test.xyz", Count: 120, SpanHours: 10, AvgIntervalS: 60, MedianIntervalS: 60, MADMIntervalS: 1.0, CV: 0.02, ContinuityRatio: 0.99, CampusPrevalenceIPs7d: 1, HostUniqueRoots24h: 120},
			// 11) 罕见域名稳定心跳 + 基线暴涨交叉印证 -> 升级为 SeverityHigh（重点关注）
			{SubjectIP: "10.202.88.2", Domain: "c2.rare-combo-test.xyz", Count: 120, SpanHours: 10, AvgIntervalS: 60, MedianIntervalS: 60, MADMIntervalS: 1.0, CV: 0.02, ContinuityRatio: 0.99, CampusPrevalenceIPs7d: 1, HostUniqueRoots24h: 120},
		},
	})

	// 验证 PCDN 持续性门槛：1 次偶发访问不触发，>=10 次持续调度正常检出
	pcdnFindings := eval.Evaluate(ObservationBatch{
		Now: now,
		DomainHits: []DomainObservation{
			{SubjectIP: "192.168.0.43", Domain: "report.onethingpcs.com", Hits: 1, FirstSeen: now.Add(-time.Hour), LastSeen: now},
			{SubjectIP: "10.202.1.88", Domain: "report.onethingpcs.com", Hits: 15, FirstSeen: now.Add(-2 * time.Hour), LastSeen: now},
		},
	})
	if len(pcdnFindings) != 1 || pcdnFindings[0].SubjectIP != "10.202.1.88" || pcdnFindings[0].RuleKey != "pcdn_bandwidth_abuse" {
		t.Fatalf("expected only sustained >=10 hits PCDN finding (10.202.1.88), got %+v", pcdnFindings)
	}

	beacons := map[string]Finding{}
	for _, f := range findings {
		if f.RuleKey == "rita_beaconing" {
			beacons[f.SubjectIP] = f
		}
	}
	if len(beacons) != 2 {
		t.Fatalf("expected exactly 2 rare beacons (10.202.88.1 and 10.202.88.2), got %+v", beacons)
	}
	if beacons["10.202.88.1"].Severity != SeverityMedium || beacons["10.202.88.1"].Score >= 80 {
		t.Fatalf("standalone rare beacon must be medium (<80), got sev=%s score=%d", beacons["10.202.88.1"].Severity, beacons["10.202.88.1"].Score)
	}
	if beacons["10.202.88.2"].Severity != SeverityHigh {
		t.Fatalf("corroborated rare beacon should upgrade to high, got sev=%s", beacons["10.202.88.2"].Severity)
	}
}

func TestEvaluatorFourCategoriesAndNoiseFiltering(t *testing.T) {
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	eval := NewEvaluator(DefaultConfig(), []CustomRule{
		{RuleID: "r1", RuleType: RuleTypeWhitelistDomain, Value: "ignored-tunnel.example", Enabled: true},
		{RuleID: "r2", RuleType: RuleTypeIntelDomain, Category: CategoryMalwareMining, Severity: SeverityCritical, Value: "evil-c2.example", Label: "自定义恶意C2", Enabled: true},
	})

	findings := eval.Evaluate(ObservationBatch{
		Now: now,
		DomainHits: []DomainObservation{
			{SubjectIP: "10.151.135.29", Domain: "cho-areas-detailed-basics.trycloudflare.com", Hits: 5, FirstSeen: now.Add(-time.Hour), LastSeen: now},
			{SubjectIP: "10.202.43.254", Domain: "missav01.com", Hits: 2, FirstSeen: now.Add(-time.Hour), LastSeen: now},
			{SubjectIP: "10.202.44.10", Domain: "www.expressvpn.com", Hits: 4, FirstSeen: now.Add(-time.Hour), LastSeen: now},
			{SubjectIP: "10.10.0.5", Domain: "a.evil-c2.example", Hits: 10, FirstSeen: now.Add(-time.Hour), LastSeen: now},
		},
		SubdomainBursts: []SubdomainBurstObservation{
			// 校园白名单噪声：应被过滤
			{SubjectIP: "10.133.1.172", SampleDomains: []string{"788fac9c8c13f0b9b106c4189aa7ba42.safeframe.googlesyndication.com"}, TotalReqs: 120, UniqueSubdomains: 80, MaxLabelLen: 32},
			// 真实高熵未知根域：应检出
			{SubjectIP: "10.202.99.9", SampleDomains: []string{"a9f8c7b6e5d412349876fedcba112233.c2tunnel.xyz"}, TotalReqs: 90, UniqueSubdomains: 55, MaxLabelLen: 32},
		},
		Beacons: []BeaconObservation{
			// 校园白名单心跳：应过滤
			{SubjectIP: "10.133.3.17", Domain: "doh.ptqy.gitv.tv", Count: 1400, SpanHours: 11.9, AvgIntervalS: 30, CV: 0.0},
			// 未知域规律心跳：应检出
			{SubjectIP: "222.204.15.241", Domain: "beacon.unknown-c2.net", Count: 120, SpanHours: 8.5, AvgIntervalS: 60, CV: 0.02},
		},
		Baselines: []BaselineObservation{
			{SubjectIP: "10.139.17.246", ActiveHours: 87, MedianHits: 9, P90Hits: 138, Last24PeakHits: 621, LateNightHits: 1600, Last24TotalHits: 1800},
		},
		RiskPorts: []PortObservation{
			{SubjectIP: "10.202.148.13", Proto: "tcp_synack", DstPort: 14444, Buckets10m: 8, HostUniquePorts24h: 25, DstIPChecked: true, UniqueDstIPs: 1, SampleDstIPs: []string{"45.33.32.156"}},
		},
		PortFanouts: []PortObservation{
			{SubjectIP: "10.202.192.165", UniquePorts24h: 14278, Buckets10m: 15349, SamplePorts: []int{35873, 38750, 11002}},
		},
	})

	seenRules := map[string]Category{}
	for _, f := range findings {
		seenRules[f.RuleKey] = f.Category
	}
	wantRules := map[string]Category{
		"tunnel_ddns_c2":           CategoryC2Tunnel,
		"adult_porn_domain":        CategoryCompliance,
		"circumvention_vpn_domain": CategoryCompliance,
		"custom_intel_domain":      CategoryMalwareMining,
		"dns_tunnel_dga":           CategoryC2Tunnel,
		"rita_beaconing":           CategoryC2Tunnel,
		"baseline_deviation":       CategoryBaselineAbuse,
		"mining_port_activity":     CategoryMalwareMining,
		"extreme_port_fanout":      CategoryBaselineAbuse,
	}
	for rule, wantCat := range wantRules {
		gotCat, ok := seenRules[rule]
		if !ok || gotCat != wantCat {
			t.Fatalf("expected rule %q in category %q, got ok=%v cat=%q (all: %+v)", rule, wantCat, ok, gotCat, seenRules)
		}
	}
	if len(findings) != len(wantRules) {
		t.Fatalf("expected exactly %d findings (noise filtered), got %d", len(wantRules), len(findings))
	}
}
