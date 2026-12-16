package sharedaccess

import (
	"testing"
	"time"

	"proxy-sentinel/internal/policy"
)

func persistentNATBaseWindow(now time.Time, mac string, ttls []string) Window {
	w := Window{
		ID:             "win-pnat",
		RuleVersion:    RuleVersion,
		IP:             "10.186.4.6",
		SensorID:       "ncu-184-router-pilot",
		CampusID:       "ncu",
		AccessDomain:   "mirror",
		Sources:        []string{"handshake-sidecar"},
		From:           now.Add(-5 * time.Minute),
		To:             now,
		LastObservedAt: now,
		EventIDs:       []string{"evt-hs-1"},
		Records:        []RecordRef{{EventID: "evt-hs-1", Source: "handshake-sidecar", InstanceID: "collector-1"}},
		Activity:       &OutletActivity{MAC: mac, At: now.Add(-time.Minute), EventID: "evt-hs-1", OuterVLAN: 3892, VLAN: 40},
		TTLPaths:       ttls,
		TLSStacks:      []string{"ja3:11111111111111111111111111111111", "ja3:22222222222222222222222222222222"},
		Samples:        map[string]map[string]FeatureSample{},
		Conflicts:      []string{"capture_interval_incomplete:handshake-sidecar", "capture_unlocated_loss:handshake-sidecar"},
	}
	b1 := now.Add(-2 * time.Minute).Unix() / 5
	b2 := now.Add(-time.Minute).Unix() / 5
	w.Samples["ttl_path"] = map[string]FeatureSample{}
	for _, p := range ttls {
		w.Samples["ttl_path"][p] = FeatureSample{Count: 4, Buckets: []int64{b1, b2}}
	}
	w.Samples["tls_stack"] = map[string]FeatureSample{}
	for _, s := range w.TLSStacks {
		w.Samples["tls_stack"][s] = FeatureSample{Count: 4, Buckets: []int64{b1, b2}}
	}
	return w
}

func persistentNATConfig(now time.Time) Config {
	return Config{
		Version:          "v-pnat",
		FreshnessSeconds: 900,
		Sources:          []Source{{SensorID: "ncu-184-router-pilot", Source: "handshake-sidecar", CampusID: "ncu", AccessDomain: "mirror"}},
		IdentityMappings: []IdentityMapping{{
			SensorID: "ncu-184-router-pilot", CampusID: "ncu", AccessDomain: "mirror",
			Source: "ncu-srun4k", IdentitySensorID: "ncu-auth-redis", IdentityCampusID: "ncu", IdentityAccessDomain: "campus-auth",
			ValidFrom: now.Add(-24 * time.Hour), ValidUntil: now.Add(24 * time.Hour),
		}},
	}
}

func persistentNATSession(now time.Time, ip, mac, acct, sid string) policy.Session {
	return policy.Session{
		ID: sid, AccountID: acct, IP: ip, MAC: mac,
		Source: "ncu-srun4k", SensorID: "ncu-auth-redis", CampusID: "ncu", AccessDomain: "campus-auth",
		StartedAt: now.Add(-72 * time.Hour), ConfirmedAt: now,
		Confirmations: []time.Time{now.Add(-5 * time.Minute), now}, HeartbeatSeconds: 1800,
	}
}

// TestPersistentRouterOUINATConfirmsAndGuardsBoundaries 验证通道 4A（纯路由 OUI 持久 NAT）正向晋升与防误报边界。
func TestPersistentRouterOUINATConfirmsAndGuardsBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	mac := "68:db:54:2f:15:31"
	cfg := persistentNATConfig(now)
	ss := []policy.Session{persistentNATSession(now, "10.186.4.6", mac, "061064", "sess-1")}

	w := persistentNATBaseWindow(now, mac, []string{"direction=outbound,initial=64", "direction=outbound,initial=255"})
	w.PersistentProof = &PersistentNATProof{
		Basis: PersistentRouterOUINAT, Account: "061064", Session: "sess-1", MAC: mac,
		OUIVendor: "Phicomm (Shanghai) Co., Ltd.", MatchedBrand: "Phicomm",
		ObservedCount: 18, ObservedDays: 3, ObservedHours: 8,
	}
	if !w.HasPersistentNATProof() {
		t.Fatal("expected valid persistent_router_oui_nat proof")
	}
	res := EvaluateObservation(w, cfg, ss, now)
	if res.State != "basis_present" || res.ConfirmationBasis != PersistentRouterOUINAT || res.Confidence != 0.90 || res.AccountID != "061064" {
		t.Fatalf("unexpected evaluate result: %+v", res)
	}
	dec := NewObservationDecision(w, res, cfg, now)
	if dec.Result != "matched" || !dec.Violated {
		t.Fatalf("expected matched decision, got %+v", dec)
	}

	// 反例 1：频次不足（单日仅 4 次）不得晋升。
	low := w
	lowProof := *w.PersistentProof
	lowProof.ObservedCount = 4
	lowProof.ObservedDays = 1
	lowProof.ObservedHours = 1
	low.PersistentProof = &lowProof
	if low.HasPersistentNATProof() {
		t.Fatal("below-threshold count must not pass HasPersistentNATProof")
	}

	// 反例 2：出现非丢包冲突（duplicate_event_changed）不得晋升。
	conflicted := w
	conflicted.Conflicts = append(append([]string{}, w.Conflicts...), "duplicate_event_changed")
	if conflicted.HasPersistentNATProof() {
		t.Fatal("non-loss conflict must block persistent NAT proof")
	}

	// 反例 3：认证会话已切换（session_id 不一致）不得晋升。
	changedSession := []policy.Session{persistentNATSession(now, "10.186.4.6", mac, "061064", "sess-other")}
	resChanged := EvaluateObservation(w, cfg, changedSession, now)
	if resChanged.State == "basis_present" {
		t.Fatalf("changed session must not confirm: %+v", resChanged)
	}
}

// TestPersistentCrossTTLNATRequires64And128AndMultiDayPersistence 验证通道 4B 严格要求 64+128 双初始 TTL 簇且跨多日持续。
func TestPersistentCrossTTLNATRequires64And128AndMultiDayPersistence(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	mac := "04:67:61:63:e8:ae"
	cfg := persistentNATConfig(now)
	ss := []policy.Session{persistentNATSession(now, "10.186.4.6", mac, "416100240153", "sess-mi")}

	// 1. 正向：64+128 双初始 TTL 簇 + 3 天 5 次命中（复现 416100240153 小米路由器）-> 确认。
	w := persistentNATBaseWindow(now, mac, []string{"direction=outbound,initial=64", "direction=outbound,initial=128"})
	w.PersistentProof = &PersistentNATProof{
		Basis: PersistentCrossTTLNAT, Account: "416100240153", Session: "sess-mi", MAC: mac,
		OUIVendor: "Beijing Xiaomi Mobile Software Co., Ltd", MatchedBrand: "Xiaomi",
		ObservedCount: 5, ObservedDays: 3, ObservedHours: 5, CrossTTL64_128: true,
	}
	if !w.HasCrossTTL64And128() || !w.HasPersistentNATProof() {
		t.Fatal("expected valid 64+128 cross-day persistent_cross_ttl_nat proof")
	}
	res := EvaluateObservation(w, cfg, ss, now)
	if res.State != "basis_present" || res.ConfirmationBasis != PersistentCrossTTLNAT || res.Confidence != 0.85 {
		t.Fatalf("unexpected cross-ttl evaluate result: %+v", res)
	}
	dec := NewObservationDecision(w, res, cfg, now)
	if dec.Result != "matched" {
		t.Fatalf("expected matched decision, got %+v", dec)
	}

	// 2. 反例：仅有 64+255（不含 128）不得通过通道 4B。
	no128 := persistentNATBaseWindow(now, mac, []string{"direction=outbound,initial=64", "direction=outbound,initial=255"})
	no128.PersistentProof = w.PersistentProof
	if no128.HasCrossTTL64And128() || no128.HasPersistentNATProof() {
		t.Fatal("64+255 without 128 must not pass persistent_cross_ttl_nat")
	}

	// 3. 反例：单日偶发（1天 8次 2小时）不得通过通道 4B。
	oneDay := w
	p := *w.PersistentProof
	p.ObservedDays = 1
	p.ObservedHours = 2
	p.ObservedCount = 8
	oneDay.PersistentProof = &p
	if oneDay.HasPersistentNATProof() {
		t.Fatal("single-day brief burst must not pass persistent_cross_ttl_nat")
	}
}
