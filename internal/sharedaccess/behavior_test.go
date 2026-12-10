package sharedaccess

import (
	"slices"
	"testing"
	"time"
)

func repeatedBehaviorWindow(now time.Time, families map[string][]string) Window {
	w := Window{
		ID: "window", RuleVersion: RuleVersion, SensorID: "sensor", CampusID: "campus", AccessDomain: "nas",
		IP: "192.0.2.10", From: now.Add(-10 * time.Minute), To: now, LastObservedAt: now,
		Complete: true, CoverageVerified: true, Samples: map[string]map[string]FeatureSample{}, EventIDs: []string{"event"},
	}
	for family, values := range families {
		w.Samples[family] = map[string]FeatureSample{}
		for _, value := range values {
			w.Samples[family][value] = FeatureSample{Count: 3, Buckets: []int64{now.Add(-time.Minute).Unix() / 5, now.Add(-30*time.Second).Unix() / 5}}
		}
	}
	w.UAOS = families["ua_os"]
	w.TTLPaths = families["ttl_path"]
	w.TCPStacks = families["tcp_stack"]
	w.TLSStacks = families["tls_stack"]
	w.DHCPProfiles = families["dhcp_stack"]
	return w
}

func TestAssessBehaviorRequiresIndependentRepeatedSignals(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{"ua_os": {"Android", "Windows"}})
	if _, present := AssessBehavior("one", "", w, BehaviorRouterContext{}); present {
		t.Fatal("single signal family became a shared behavior observation")
	}
	w.TTLPaths = []string{"initial=64,hops=1", "initial=128,hops=1"}
	w.Samples["ttl_path"] = map[string]FeatureSample{}
	for _, value := range w.TTLPaths {
		w.Samples["ttl_path"][value] = FeatureSample{Count: 3, Buckets: []int64{now.Add(-time.Minute).Unix() / 5, now.Add(-30*time.Second).Unix() / 5}}
	}
	item, present := AssessBehavior("two", "endpoint", w, BehaviorRouterContext{})
	if !present || item.Status != "candidate" || item.Confidence != 59 {
		t.Fatalf("two repeated independent signals were not retained as likely: %+v present=%t", item, present)
	}
}

func TestAssessBehaviorRejectsTLSAndTCPDiversityFromOneEndpoint(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"tcp_stack": {"mss=1460,ws=8", "mss=1460,ws=9"},
		"tls_stack": {"ja3:browser", "ja3:application"},
	})
	if _, present := AssessBehavior("phone", "endpoint", w, BehaviorRouterContext{}); present {
		t.Fatal("ordinary per-application TLS/TCP diversity became shared gateway behavior")
	}
	w.UAOS = []string{"Android", "Windows"}
	w.Samples["ua_os"] = map[string]FeatureSample{
		"Android": {Count: 3, Buckets: []int64{now.Add(-time.Minute).Unix() / 5, now.Add(-30*time.Second).Unix() / 5}},
		"Windows": {Count: 3, Buckets: []int64{now.Add(-time.Minute).Unix() / 5, now.Add(-30*time.Second).Unix() / 5}},
	}
	if item, present := AssessBehavior("gateway", "endpoint", w, BehaviorRouterContext{}); !present || item.Status != "candidate" {
		t.Fatalf("cross-OS evidence must remain a weak candidate: %+v present=%t", item, present)
	}
}

func TestDedicatedSYNCollectorEmitsOnlyWeakTCPCandidate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"tcp_stack": {"mss=1200,ws=0,sack=true,ts=true", "mss=1400,ws=7,sack=true,ts=true", "mss=1460,ws=8,sack=true,ts=true"},
	})
	w.Sources = []string{"shared-syn-sidecar"}
	item, present := AssessBehavior("shared-syn", "", w, BehaviorRouterContext{Status: "confirmed", Role: "router"})
	if !present || item.Status != "candidate" || item.Confidence != 30 || item.DeviceLowerBound != 0 || item.StrongAnchor != "" {
		t.Fatalf("dedicated SYN diversity must remain a weak review candidate: %+v present=%t", item, present)
	}
	w.Sources = []string{"packet-sidecar"}
	if item, present = AssessBehavior("ordinary", "", w, BehaviorRouterContext{}); present {
		t.Fatalf("ordinary single-family TCP diversity bypassed the multi-family gate: %+v", item)
	}
}

func TestDedicatedSYNCollectorRequiresThreeRepeatedStacks(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{"tcp_stack": {"one", "two"}})
	w.Sources = []string{"shared-syn-sidecar"}
	if item, present := AssessBehavior("two-stacks", "", w, BehaviorRouterContext{}); present {
		t.Fatalf("two-stack variation is too weak for the dedicated pilot queue: %+v", item)
	}
}

func TestAssessBehaviorAllowsSpecificVendorGatewayAnchor(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"tcp_stack": {"mss=1460,ws=8", "mss=1460,ws=9"},
		"tls_stack": {"ja3:browser", "ja3:application"},
	})
	item, present := AssessBehavior("tplink", "endpoint", w, BehaviorRouterContext{Brand: "TP-Link", BrandAttribution: true})
	if present {
		t.Fatalf("vendor control identity alone must not anchor client stacks: %+v present=%t", item, present)
	}
	if _, present = AssessBehavior("generic", "endpoint", w, BehaviorRouterContext{Brand: "Huawei"}); present {
		t.Fatal("generic vendor reference anchored diverse client stacks")
	}
}

func TestAssessBehaviorConfirmationAndCoverageGate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"ua_os": {"Android", "Windows"}, "ttl_path": {"initial=64,hops=1", "initial=128,hops=1"}, "tls_stack": {"ja4:a", "ja4:b"},
	})
	item, present := AssessBehavior("three", "endpoint", w, BehaviorRouterContext{})
	if !present || item.Status != "candidate" || item.Confidence != 59 {
		t.Fatalf("protocol diversity must remain a weak candidate: %+v", item)
	}
	two := repeatedBehaviorWindow(now, map[string][]string{
		"ua_os": {"Android", "Windows"}, "ttl_path": {"initial=64,hops=1", "initial=128,hops=1"},
	})
	item, present = AssessBehavior("router", "endpoint", two, BehaviorRouterContext{AssessmentID: "router-1", Role: "router", Status: "likely", Confidence: 70})
	if !present || item.Status != "candidate" || item.Confidence != 59 {
		t.Fatalf("router identity must not confirm downstream sharing: %+v", item)
	}
	two.CoverageVerified = false
	two.Complete = false
	item, present = AssessBehavior("partial", "endpoint", two, BehaviorRouterContext{AssessmentID: "router-1", Role: "router", Status: "confirmed", Confidence: 90})
	if !present || item.Status != "candidate" || item.Confidence != 59 || item.CoverageState != "partial" {
		t.Fatalf("partial capture bypassed the confirmation gate: %+v", item)
	}
}

func TestAssessBehaviorConfirmsWithRepeatedTCPStackEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"ua_os":    {"Android", "Windows"},
		"ttl_path": {"initial=64,hops=1", "initial=128,hops=1"},
		"tcp_stack": {
			"mss=1460,ws=7,sack=true,ts=true,df=true,opt=2-4-8-1-3",
			"mss=1460,ws=8,sack=true,ts=true,df=true,opt=2-4-8-1-3",
		},
	})
	item, present := AssessBehavior("tcp", "endpoint", w, BehaviorRouterContext{})
	if !present || item.Status != "candidate" || item.Confidence != 59 {
		t.Fatalf("TCP diversity must not confirm downstream sharing: %+v", item)
	}
}

func TestAssessBehaviorRejectsNonCoexistingDiversity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"ua_os": {"Android", "Windows"}, "ttl_path": {"initial=64,hops=1", "initial=128,hops=1"},
	})
	w.Samples["ua_os"]["Windows"] = FeatureSample{Count: 3, Buckets: []int64{now.Add(-9*time.Minute).Unix() / 5, now.Add(-8*time.Minute).Unix() / 5}}
	if _, present := AssessBehavior("separate", "", w, BehaviorRouterContext{}); present {
		t.Fatal("diversity without repeated temporal coexistence became shared behavior")
	}
}

func TestAssessBehaviorAcceptsRepeatedSignalsWithinThirtySeconds(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"ua_os":     {"Android", "Windows"},
		"tcp_stack": {"stack-a", "stack-b"},
	})
	base := now.Add(-time.Minute).Unix() / 5
	w.Samples["ua_os"]["Android"] = FeatureSample{Count: 3, Buckets: []int64{base, base + 10}}
	w.Samples["ua_os"]["Windows"] = FeatureSample{Count: 3, Buckets: []int64{base + 2, base + 12}}
	item, present := AssessBehavior("nearby", "endpoint", w, BehaviorRouterContext{})
	if !present || item.Status != "candidate" {
		t.Fatalf("nearby repeated client signals were not correlated: %+v present=%t", item, present)
	}
}

func TestAssessBehaviorIgnoresNoisyThirdValueWhenARepeatedPairCoexists(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"ua_os":    {"Android", "Windows"},
		"ttl_path": {"initial=64,hops=1", "initial=128,hops=1"},
	})
	w.TTLPaths = append(w.TTLPaths, "initial=255,hops=1")
	w.Samples["ttl_path"]["initial=255,hops=1"] = FeatureSample{Count: 1, Buckets: []int64{now.Add(-10*time.Second).Unix() / 5}}
	item, present := AssessBehavior("noisy", "", w, BehaviorRouterContext{})
	if !present || item.Status != "candidate" || item.Confidence != 59 {
		t.Fatalf("a noisy third value suppressed the valid repeated pair: %+v present=%t", item, present)
	}
}

func TestAssessBehaviorUsesPassiveIEEE1905Associations(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, nil)
	w.AssociatedClients = []string{"10:20:30:40:50:60", "10:20:30:40:50:61"}
	w.Samples["ieee1905_association"] = map[string]FeatureSample{
		"10:20:30:40:50:60": {Count: 1, Buckets: []int64{now.Unix() / 5}},
		"10:20:30:40:50:61": {Count: 1, Buckets: []int64{now.Unix() / 5}},
	}
	item, present := AssessBehavior("easy-mesh", "endpoint", w, BehaviorRouterContext{Role: "router", Status: "confirmed"})
	if !present || item.Status != "candidate" || item.Confidence != 90 || item.CoverageState != "verified" {
		t.Fatalf("passive association state did not confirm shared behavior: %+v present=%t", item, present)
	}
	if len(item.SignalGroups) != 2 || item.SignalGroups[0] != "ieee1905_association" || item.SignalGroups[1] != "router_identity" {
		t.Fatalf("unexpected passive association signal groups: %+v", item.SignalGroups)
	}

	w.Complete = false
	w.CoverageVerified = false
	item, present = AssessBehavior("easy-mesh-partial", "endpoint", w, BehaviorRouterContext{})
	if !present || item.Status != "candidate" || item.Confidence != 59 || item.CoverageState != "partial" {
		t.Fatalf("incomplete capture bypassed the passive association gate: %+v present=%t", item, present)
	}
}

func TestAssessBehaviorWithConfigDisablesSignalsAndKeepsOtherCombinations(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"ttl_path":  {"initial=64,hops=1", "initial=128,hops=1"},
		"tls_stack": {"ja4:a", "ja4:b"},
		"ua_os":     {"Android", "Windows"},
		"tcp_stack": {"stack-a", "stack-b"},
	})
	disabled := false
	cfg, err := DefaultBehaviorScoringConfig().ApplyUpdates([]BehaviorScoringSignalUpdate{
		{Key: SharedScoringSignalTTLPath, Enabled: &disabled},
		{Key: SharedScoringSignalTLSStack, Enabled: &disabled},
	}, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	item, present := AssessBehaviorWithConfig("no-ttl-tls", "endpoint", w, BehaviorRouterContext{}, cfg)
	if !present || item.Status != "candidate" || item.Confidence != 59 {
		t.Fatalf("expected ua_os+tcp_stack to remain valid candidate: %+v present=%t", item, present)
	}
	if slices.Contains(item.SignalGroups, "ttl_path") || slices.Contains(item.SignalGroups, "tls_stack") {
		t.Fatalf("disabled signals leaked into SignalGroups: %+v", item.SignalGroups)
	}
	if !slices.Contains(item.SignalGroups, "ua_os") || !slices.Contains(item.SignalGroups, "tcp_stack") {
		t.Fatalf("enabled signals missing from SignalGroups: %+v", item.SignalGroups)
	}
}

func TestAssessBehaviorWithConfigDisabledAnchorProtocolBlocksTLSAndTCPAlone(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"ttl_path":  {"initial=64,hops=1", "initial=128,hops=1"},
		"tls_stack": {"ja4:a", "ja4:b"},
		"tcp_stack": {"stack-a", "stack-b"},
	})
	disabled := false
	cfg, err := DefaultBehaviorScoringConfig().ApplyUpdates([]BehaviorScoringSignalUpdate{
		{Key: SharedScoringSignalTTLPath, Enabled: &disabled},
	}, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	if item, present := AssessBehaviorWithConfig("blocked", "endpoint", w, BehaviorRouterContext{}, cfg); present {
		t.Fatalf("disabled ttl_path allowed tls_stack+tcp_stack alone to pass: %+v", item)
	}
}

func TestAssessBehaviorWithConfigCustomWeightsAndRouterScalingKeepSafetyCap(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, map[string][]string{
		"ua_os":     {"Android", "Windows"},
		"tcp_stack": {"stack-a", "stack-b"},
	})
	w10 := 10
	w15 := 15
	w100 := 100
	lowCfg, err := DefaultBehaviorScoringConfig().ApplyUpdates([]BehaviorScoringSignalUpdate{
		{Key: SharedScoringSignalUAOS, Weight: &w10},
		{Key: SharedScoringSignalTCPStack, Weight: &w10},
		{Key: SharedScoringSignalRouterIdentity, Weight: &w15},
	}, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	item, present := AssessBehaviorWithConfig("scaled", "endpoint", w, BehaviorRouterContext{Role: "router", Status: "likely"}, lowCfg)
	if !present || item.Status != "candidate" || item.Confidence != 30 {
		t.Fatalf("expected 10+10+10=30, got %+v present=%t", item, present)
	}
	itemConfirmed, present := AssessBehaviorWithConfig("scaled-confirmed", "endpoint", w, BehaviorRouterContext{Role: "router", Status: "confirmed"}, lowCfg)
	if !present || itemConfirmed.Status != "candidate" || itemConfirmed.Confidence != 35 {
		t.Fatalf("expected 10+10+15=35, got %+v present=%t", itemConfirmed, present)
	}

	highCfg, err := DefaultBehaviorScoringConfig().ApplyUpdates([]BehaviorScoringSignalUpdate{
		{Key: SharedScoringSignalUAOS, Weight: &w100},
		{Key: SharedScoringSignalTCPStack, Weight: &w100},
		{Key: SharedScoringSignalRouterIdentity, Weight: &w100},
	}, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	capped, present := AssessBehaviorWithConfig("capped", "endpoint", w, BehaviorRouterContext{Role: "router", Status: "confirmed"}, highCfg)
	if !present || capped.Status != "candidate" || capped.Confidence != 59 {
		t.Fatalf("unanchored observation exceeded 59 cap: %+v present=%t", capped, present)
	}

	disabled := false
	noRouterCfg, err := lowCfg.ApplyUpdates([]BehaviorScoringSignalUpdate{
		{Key: SharedScoringSignalRouterIdentity, Enabled: &disabled},
	}, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	noRouter, present := AssessBehaviorWithConfig("no-router", "endpoint", w, BehaviorRouterContext{Role: "router", Status: "confirmed"}, noRouterCfg)
	if !present || noRouter.Confidence != 20 || slices.Contains(noRouter.SignalGroups, "router_identity") {
		t.Fatalf("disabled router_identity still contributed: %+v present=%t", noRouter, present)
	}
}

func TestAssessBehaviorWithConfigSupportsDisabledOrCustomIEEE1905(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	w := repeatedBehaviorWindow(now, nil)
	w.AssociatedClients = []string{"10:20:30:40:50:60", "10:20:30:40:50:61"}
	w.Samples["ieee1905_association"] = map[string]FeatureSample{
		"10:20:30:40:50:60": {Count: 1, Buckets: []int64{now.Unix() / 5}},
		"10:20:30:40:50:61": {Count: 1, Buckets: []int64{now.Unix() / 5}},
	}
	w75 := 75
	cfg, err := DefaultBehaviorScoringConfig().ApplyUpdates([]BehaviorScoringSignalUpdate{
		{Key: SharedScoringSignalIEEE1905Association, Weight: &w75},
	}, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	item, present := AssessBehaviorWithConfig("mesh-custom", "endpoint", w, BehaviorRouterContext{Role: "router", Status: "confirmed"}, cfg)
	if !present || item.Confidence != 75 || item.StrongAnchor != SharedScoringSignalIEEE1905Association {
		t.Fatalf("custom ieee1905 weight mismatch: %+v present=%t", item, present)
	}

	disabled := false
	disabledCfg, err := cfg.ApplyUpdates([]BehaviorScoringSignalUpdate{
		{Key: SharedScoringSignalIEEE1905Association, Enabled: &disabled},
	}, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	if item, present := AssessBehaviorWithConfig("mesh-off", "endpoint", w, BehaviorRouterContext{}, disabledCfg); present {
		t.Fatalf("disabled ieee1905_association still matched: %+v", item)
	}
}
