package behavioranomaly

import (
	"testing"
	"time"
)

func TestEffectiveRootDomainAndEntropy(t *testing.T) {
	cases := map[string]string{
		"ort-stsdk.vivo.com.cn":                    "vivo.com.cn",
		"cho-areas-detailed.trycloudflare.com":     "trycloudflare.com",
		"sub.a.b.c.edu.cn":                         "c.edu.cn",
		"example.com":                              "example.com",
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
			{SubjectIP: "10.202.148.13", Proto: "tcp_synack", DstPort: 14444, Buckets10m: 3},
		},
		PortFanouts: []PortObservation{
			{SubjectIP: "10.202.192.165", UniquePorts24h: 14278, Buckets10m: 15349, SamplePorts: []int{35873, 38750, 11002}},
		},
	})

	seenRules := map[string]bool{}
	for _, f := range findings {
		seenRules[f.RuleKey] = true
	}
	for _, want := range []string{
		"tunnel_ddns_c2",
		"high_risk_compliance_domain",
		"custom_intel_domain",
		"dns_tunnel_dga",
		"rita_beaconing",
		"baseline_deviation",
		"mining_port_activity",
		"extreme_port_fanout",
	} {
		if !seenRules[want] {
			t.Fatalf("expected rule %q in findings, got %+v", want, seenRules)
		}
	}
	if len(findings) != 8 {
		t.Fatalf("expected exactly 8 findings (noise filtered), got %d", len(findings))
	}
}
