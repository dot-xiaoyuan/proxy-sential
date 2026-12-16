package store

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/policy"
	"proxy-sentinel/internal/sharedaccess"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOutletUsesOneAuthenticatedMACAcrossWindow(t *testing.T) {
	now := time.Now().UTC()
	m := sharedMapping()
	m.SensorID, m.CampusID, m.AccessDomain = "mirror", "ncu", "bond0"
	cfg := sharedaccess.Config{IdentityMappings: []sharedaccess.IdentityMapping{m}}
	w := sharedaccess.Window{IP: "192.0.2.4", SensorID: m.SensorID, CampusID: m.CampusID, AccessDomain: m.AccessDomain, From: now.Add(-time.Minute), To: now, LastObservedAt: now}
	cfg.IdentityMappings[0].ValidFrom = now.Add(-time.Hour)
	cfg.IdentityMappings[0].ValidUntil = now.Add(time.Hour)
	s := policy.Session{ID: "login1", AccountID: "account", IP: w.IP, Source: m.Source, SensorID: m.IdentitySensorID, CampusID: m.IdentityCampusID, AccessDomain: m.IdentityAccessDomain, MAC: "02:00:00:00:00:01", VLAN: "4", StartedAt: now.Add(-time.Hour), ConfirmedAt: now.Add(-2 * time.Minute), HeartbeatSeconds: 1800}
	if b := uniqueOutletSession(w, cfg, []policy.Session{s}); b == nil || b.MAC != s.MAC {
		t.Fatalf("missing binding: %+v", b)
	}
	other := s
	other.MAC = "02:00:00:00:00:02"
	if b := uniqueOutletSession(w, cfg, []policy.Session{s, other}); b != nil {
		t.Fatalf("conflicting MAC: %+v", b)
	}
	s.EndedAt = now.Add(-time.Second)
	if b := uniqueOutletSession(w, cfg, []policy.Session{s}); b != nil {
		t.Fatal("ended session")
	}
}

func TestMirrorClientTTLAndTLSWithoutUA(t *testing.T) {
	scope, cfg, rows, now := handshakeReplayFixture()
	for scenario, expect := range map[string]bool{"two_initial_families": true, "single_initial_family": false, "ua_only": false} {
		t.Run(scenario, func(t *testing.T) {
			samples := []sharedaccess.HandshakeSample{}
			for i := 0; i < 3; i++ {
				for j, ttl := range []uint8{62, 126} {
					at := now.Add(-time.Duration(20-i*5) * time.Second)
					value := strings.Repeat(string(rune('a'+j)), 32)
					family := "ja3"
					if scenario == "single_initial_family" {
						ttl = 63 - uint8(j)
					}
					if scenario == "ua_only" {
						family = "user_agent"
						value = []string{"Android", "Windows"}[j]
					}
					samples = append(samples, sharedaccess.HandshakeSample{EventID: fmt.Sprint(i, j), ObservedAt: at, DestinationPort: 443, Family: family, Value: value, ClientTTL: ttl})
				}
			}
			var payload map[string]any
			local := append([]sharedObservationEvent(nil), rows...)
			for i := range local {
				if local[i].IP != scope.IP {
					continue
				}
				if err := json.Unmarshal([]byte(local[i].Payload), &payload); err != nil {
					t.Fatal(err)
				}
				payload["feature_samples"] = samples
				raw, _ := json.Marshal(payload)
				local[i].Payload = string(raw)
			}
			w, item, err := buildHandshakeObservation(scope, cfg, local, now)
			if err != nil || slices.Contains(item.SignalGroups, "ttl_path") != expect || w.StrongAnchor != "" || item.Status == "confirmed" {
				t.Fatalf("signals=%v strong=%v err=%v", item.SignalGroups, w.StrongAnchor, err)
			}
		})
	}
}

func TestGatewayResolvesFromMappedAuthenticationWithoutDHCP(t *testing.T) {
	db, mock := newReconcileMock(t)
	to := reconcileObserved
	from := to.Add(-time.Minute)
	m := sharedMapping()
	m.SensorID, m.CampusID, m.AccessDomain = "mirror", "campus", "edge"
	m.ValidFrom, m.ValidUntil = from.Add(-time.Hour), to.Add(time.Hour)
	cfg := sharedaccess.Config{IdentityMappings: []sharedaccess.IdentityMapping{m}}
	w := sharedaccess.Window{SensorID: m.SensorID, CampusID: m.CampusID, AccessDomain: m.AccessDomain, From: from, To: to, LastObservedAt: from}
	const mac = "02:00:00:00:00:01"
	const ip = "10.157.2.191"
	first := from.Add(-time.Hour)
	mock.ExpectQuery("SELECT p.ip,coalesce").WithArgs(m.Source, m.IdentitySensorID, m.IdentityCampusID, m.IdentityAccessDomain, "020000000001").WillReturnRows(sqlmock.NewRows([]string{"ip", "mac", "vlan", "period", "account"}).AddRow(ip, mac, "4", 1800, "acct"))
	log := sqlmock.NewRows([]string{"id", "at", "applied"}).AddRow("snapshot1", first, true).AddRow("snapshot2", from.Add(-time.Minute), true)
	raw, _ := json.Marshal(map[string]any{"session_id": "active", "account_id": "acct", "ip": ip, "mac": mac, "vlan": "4", "first_confirmed_at": first})
	members := sqlmock.NewRows([]string{"confirmed", "document"}).AddRow(first, raw)
	expectSharedIdentityReads(mock, from, to, log, members)
	b, found, err := (&DBStore{pg: &PostgresStore{db: db}}).lookupGatewayBinding(context.Background(), cfg, w, mac)
	if err != nil || !found || b == nil || b.IP != ip || b.Account != "acct" || b.VLAN != "4" {
		t.Fatalf("binding=%+v found=%v err=%v", b, found, err)
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestOutletVLANUsesBothNCUTags(t *testing.T) {
	for _, tt := range []struct {
		auth         string
		outer, inner uint16
		ok           bool
	}{
		{"28090004", 2809, 4, true}, {"28090004", 2810, 4, false}, {"28090004", 2809, 5, false}, {"28090004", 0, 4, false}, {"4", 0, 4, true}, {"4", 0, 5, false},
		// 认证源上报 "0" 或空串均表示未配置 VLAN，不应误拦确认共享。
		{"0", 0, 0, true}, {"0", 0, 100, true}, {"", 0, 100, true},
	} {
		if got := outletVLANMatches("ncu-srun4k", tt.auth, tt.outer, tt.inner); got != tt.ok {
			t.Fatalf("auth=%s tags=%d/%d got=%v", tt.auth, tt.outer, tt.inner, got)
		}
	}
	if authHasVLAN("") || authHasVLAN("0") || authHasVLAN(" 0 ") {
		t.Fatal("empty or zero auth VLAN must be treated as absent")
	}
	if !authHasVLAN("4") || !authHasVLAN("28090004") {
		t.Fatal("positive auth VLAN must be treated as present")
	}
}

func TestRouterRoleReviewDistinguishesDHCPInput(t *testing.T) {
	for _, test := range []struct{ source, input, model, want string }{
		{"dhcp", "hostname", "RD03", "型号仅来自 DHCP 主机名，缺少独立路由器角色证据"},
		{"dhcp", "", "RD03", "DHCP 型号记录缺少匹配字段，无法确认路由器角色"},
		{"dhcp", "vendor_class", "RD03", "路由器角色证据不足"},
		{"ssdp", "", "RD03", "路由器角色证据不足"},
	} {
		role := sharedaccess.BehaviorRouterContext{RoleSource: test.source, RoleInput: test.input, Model: test.model}
		if got := routerRoleReviewReason(role); got != test.want {
			t.Errorf("%s/%s: got %q want %q", test.source, test.input, got, test.want)
		}
	}
}

func TestOutletRequiresExplicitRouterRolePostgres(t *testing.T) {
	s := routerProjectionPrivatePostgres(t)
	ctx := context.Background()
	now := time.Now().UTC()
	w := sharedaccess.Window{SensorID: "mirror", To: now}
	for i, test := range []struct {
		family, input, reason string
		explicit              bool
	}{
		{"dhcp", "hostname", "型号仅来自 DHCP 主机名，缺少独立路由器角色证据", false},
		{"dhcp", "", "DHCP 型号记录缺少匹配字段，无法确认路由器角色", false},
		{"http_management", "user_agent", "路由器角色证据不足", false},
		{"http_management", "http_server", "", true},
		{"http_management", "http_title", "", true},
		{"dhcp", "vendor_class", "", true},
		{"ssdp", "http_server", "", true},
		{"cdp", "software", "", true},
		{"lldp", "lldp_system_description", "", true},
		{"cdp", "cdp_platform", "", true},
	} {
		t.Run(test.family+"/"+test.input, func(t *testing.T) {
			fact := routerProjectionFact(now)
			fact.AssessmentID = fmt.Sprintf("profile-%d", i)
			fact.MAC = fmt.Sprintf("02:00:00:00:00:%02x", i+1)
			fact.EndpointID = "mac:" + fact.MAC
			fact.EvidenceID = fact.AssessmentID + "-model"
			fact.SensorID, fact.SourceFamily, fact.Input = w.SensorID, test.family, test.input
			fact.EventIDs = []string{fact.EvidenceID + "-raw"}
			// A second non-role clue can raise profile confidence. It cannot turn
			// the first (higher-scoring) clue into explicit role evidence.
			clue := fact
			clue.EvidenceID, clue.SourceFamily, clue.Input, clue.Score = fact.AssessmentID+"-vendor", "oui", "oui_vendor", 20
			clue.EventIDs = []string{clue.EvidenceID + "-raw"}
			if err := s.WriteRouterObservations(ctx, evidence.RouterResult{RuleVersion: fact.RuleVersion, Evidence: []evidence.RouterEvidence{fact, clue}}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.pg.db.Exec("UPDATE router_assessments SET status='confirmed' WHERE assessment_id=$1", fact.AssessmentID); err != nil {
				t.Fatal(err)
			}
			role, err := s.outletRouter(ctx, w, outletLocator{mac: fact.MAC})
			if err != nil || role.RoleEventID != fact.EventIDs[0] || (role.RoleEvidenceID != "") != test.explicit {
				t.Fatalf("role %+v, want explicit=%v: %v", role, test.explicit, err)
			}
			if !test.explicit && routerRoleReviewReason(role) != test.reason {
				t.Fatalf("review reason %q, want %q", routerRoleReviewReason(role), test.reason)
			}
		})
	}
}

func TestAuthenticatedRouterSamplingKeysUsesMaterializedCTE(t *testing.T) {
	db, mock := newReconcileMock(t)
	mock.ExpectQuery(`(?s)WITH active_routers AS MATERIALIZED.*verified_routers AS MATERIALIZED.*JOIN account_identity_session_projection p`).
		WithArgs("anti-proxy-219", "ncu", "mirror").
		WillReturnRows(sqlmock.NewRows([]string{"ip", "mac"}).
			AddRow("10.10.1.5", "02:00:00:00:00:01").
			AddRow("224.0.0.1", "02:00:00:00:00:02").
			AddRow("10.10.1.6", "01:00:5e:00:00:01"))
	pg := &PostgresStore{db: db}
	keys, err := pg.AuthenticatedRouterSamplingKeys(context.Background(), "anti-proxy-219", "ncu", "mirror")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("want 1 valid unicast key, got %d (%+v)", len(keys), keys)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAssessOutletPreservesDisplayAccountOnBridgeInterruption(t *testing.T) {
	db, mock := newReconcileMock(t)
	to := reconcileObserved
	from := to.Add(-time.Minute)
	m := sharedMapping()
	m.SensorID, m.CampusID, m.AccessDomain = "mirror", "ncu", "bond0"
	m.HealthBridgeID = "ncu-legacy-4k"
	m.ValidFrom, m.ValidUntil = from.Add(-time.Hour), to.Add(time.Hour)
	cfg := sharedaccess.Config{FreshnessSeconds: 900, IdentityMappings: []sharedaccess.IdentityMapping{m}}
	const mac = "02:00:00:00:00:01"
	const ip = "10.157.2.191"
	w := sharedaccess.Window{
		ID:             "obs-interrupted",
		IP:             ip,
		SensorID:       m.SensorID,
		CampusID:       m.CampusID,
		AccessDomain:   m.AccessDomain,
		From:           from,
		To:             to,
		LastObservedAt: to,
		EventIDs:       []string{"evt-1"},
		TLSStacks:      []string{"ja3-1", "ja3-2"},
		StrongAnchor:   "ieee1905_association",
	}
	item := sharedaccess.BehaviorAssessment{
		ObservationID: w.ID,
		Current:       true,
		Status:        "candidate",
		Confidence:    59,
		SignalGroups:  []string{"tls_stack", "ttl_path"},
	}

	// locateOutlet 返回唯一 4K 在线账号与 MAC
	mock.ExpectQuery("SELECT p.ip,coalesce").
		WithArgs(m.Source, m.IdentitySensorID, m.IdentityCampusID, m.IdentityAccessDomain, ip).
		WillReturnRows(sqlmock.NewRows([]string{"ip", "mac", "vlan", "period", "account"}).AddRow(ip, mac, "4", 1800, "2024001001"))
	// outletRouter 无路由器记录
	mock.ExpectQuery("FROM router_assessments r").WillReturnRows(sqlmock.NewRows([]string{"assessment_id", "role", "status", "confidence", "brand", "model", "eid", "rule_id", "source_family", "input", "event_id", "excerpt", "rule_version"}))
	// SharedIdentitySessions 完整查询，最后因 health interval 缺失触发 identity_source_interrupted
	first := from.Add(-time.Hour)
	log := sqlmock.NewRows([]string{"id", "at", "applied"}).AddRow("snapshot1", first, true)
	raw, _ := json.Marshal(map[string]any{"session_id": "active", "account_id": "2024001001", "ip": ip, "mac": mac, "vlan": "4", "first_confirmed_at": first})
	members := sqlmock.NewRows([]string{"confirmed", "document"}).AddRow(first, raw)
	expectSharedIdentityReads(mock, from, to, log, members)
	mock.ExpectQuery("FROM shared_identity_health_intervals").
		WithArgs(m.HealthBridgeID, from, to).
		WillReturnRows(sqlmock.NewRows([]string{"valid_from", "valid_to"}))

	assessed, err := (&DBStore{pg: &PostgresStore{db: db}}).assessOutlet(context.Background(), cfg, &w, item)
	if err != nil {
		t.Fatalf("assessOutlet err=%v", err)
	}
	if assessed.AccountID != "2024001001" || assessed.EndpointID != "mac:"+mac {
		t.Fatalf("expected preserved display account & endpoint, got account=%q endpoint=%q", assessed.AccountID, assessed.EndpointID)
	}
	if !strings.Contains(assessed.ReviewReason, "暂不自动处置") {
		t.Fatalf("expected deferral reason, got %q", assessed.ReviewReason)
	}
	if len(assessed.OutletEvidence) != 0 || assessed.Status == "confirmed" || w.RouterProof != nil {
		t.Fatalf("must not relax confirmation or enforcement gate: status=%s outlet=%s proof=%+v", assessed.Status, string(assessed.OutletEvidence), w.RouterProof)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// TestEvaluatePersistentNATProofAndFalsePositiveGuards 验证通道 4A/4B 跨日查询走索引且严格阻断普通单终端误报。
func TestEvaluatePersistentNATProofAndFalsePositiveGuards(t *testing.T) {
	origLookup := lookupOUIVendor
	t.Cleanup(func() { lookupOUIVendor = origLookup })
	lookupOUIVendor = func(mac string) string {
		switch strings.ToLower(mac) {
		case "68:db:54:2f:15:31":
			return "Phicomm (Shanghai) Co., Ltd."
		case "68:dd:b7:49:f8:4d":
			return "TP-LINK TECHNOLOGIES CO.,LTD."
		case "04:67:61:63:e8:ae":
			return "Beijing Xiaomi Mobile Software Co., Ltd"
		case "aa:bb:cc:dd:ee:99":
			return "Intel Corporate"
		default:
			return ""
		}
	}

	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	makeWin := func(ip, mac string, ttls []string) sharedaccess.Window {
		w := sharedaccess.Window{
			ID:             "w-pnat",
			RuleVersion:    sharedaccess.RuleVersion,
			IP:             ip,
			SensorID:       "ncu-184-router-pilot",
			CampusID:       "ncu",
			AccessDomain:   "mirror",
			Sources:        []string{"handshake-sidecar"},
			From:           now.Add(-5 * time.Minute),
			To:             now,
			LastObservedAt: now,
			EventIDs:       []string{"evt-1"},
			Records:        []sharedaccess.RecordRef{{EventID: "evt-1", Source: "handshake-sidecar", InstanceID: "c1"}},
			Activity:       &sharedaccess.OutletActivity{MAC: mac, At: now.Add(-time.Minute), EventID: "evt-1", VLAN: 40},
			TTLPaths:       ttls,
			TLSStacks:      []string{"ja3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ja3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			Samples:        map[string]map[string]sharedaccess.FeatureSample{},
		}
		b1, b2 := now.Add(-2*time.Minute).Unix()/5, now.Add(-time.Minute).Unix()/5
		w.Samples["ttl_path"] = map[string]sharedaccess.FeatureSample{}
		for _, p := range ttls {
			w.Samples["ttl_path"][p] = sharedaccess.FeatureSample{Count: 4, Buckets: []int64{b1, b2}}
		}
		w.Samples["tls_stack"] = map[string]sharedaccess.FeatureSample{
			"ja3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {Count: 4, Buckets: []int64{b1, b2}},
			"ja3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {Count: 4, Buckets: []int64{b1, b2}},
		}
		return w
	}

	t.Run("通道4A_纯路由OUI_Phicomm跨日持久共享晋升", func(t *testing.T) {
		db, mock := newReconcileMock(t)
		s := &DBStore{pg: &PostgresStore{db: db}}
		w := makeWin("10.186.4.6", "68:db:54:2f:15:31", []string{"direction=outbound,initial=64", "direction=outbound,initial=255"})
		b := &outletBinding{IP: "10.186.4.6", MAC: "68:db:54:2f:15:31", Account: "061064", Session: "s-phi", Started: now.Add(-30 * 24 * time.Hour)}

		mock.ExpectQuery(`FROM endpoint_recognition_summary WHERE endpoint_id=\$1`).
			WithArgs("mac:68:db:54:2f:15:31").
			WillReturnRows(sqlmock.NewRows([]string{"role", "summary"}).AddRow("", `{"vendor":"Phicomm"}`))
		// 强制验证查询带 account_id<>'' AND account_id=$1 命中部分索引，严禁回表查 shared_behavior_observations。
		mock.ExpectQuery(`(?s)FROM shared_access_findings\s+WHERE account_id<>'' AND account_id=\$1 AND ip=\$2::inet`).
			WithArgs("061064", "10.186.4.6", sqlmock.AnyArg(), w.Activity.At).
			WillReturnRows(sqlmock.NewRows([]string{"cnt", "days", "hours", "has_day", "has_hour"}).AddRow(25, 4, 12, true, true))

		proof, err := s.evaluatePersistentNATProof(context.Background(), w, b)
		if err != nil || proof == nil || proof.Basis != sharedaccess.PersistentRouterOUINAT || proof.MatchedBrand != "Phicomm" {
			t.Fatalf("expected persistent_router_oui_nat proof, got proof=%+v err=%v", proof, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("通道4B_双栖OUI_Xiaomi跨3日双TTL64加128晋升", func(t *testing.T) {
		db, mock := newReconcileMock(t)
		s := &DBStore{pg: &PostgresStore{db: db}}
		w := makeWin("222.204.18.246", "04:67:61:63:e8:ae", []string{"direction=outbound,initial=64", "direction=outbound,initial=128"})
		b := &outletBinding{IP: "222.204.18.246", MAC: "04:67:61:63:e8:ae", Account: "416100240153", Session: "s-mi", Started: now.Add(-60 * 24 * time.Hour)}

		mock.ExpectQuery(`FROM endpoint_recognition_summary WHERE endpoint_id=\$1`).
			WithArgs("mac:04:67:61:63:e8:ae").
			WillReturnRows(sqlmock.NewRows([]string{"role", "summary"}).AddRow("", `{"vendor":"Xiaomi"}`))
		mock.ExpectQuery(`(?s)FROM shared_access_findings\s+WHERE account_id<>'' AND account_id=\$1 AND ip=\$2::inet`).
			WithArgs("416100240153", "222.204.18.246", sqlmock.AnyArg(), w.Activity.At).
			WillReturnRows(sqlmock.NewRows([]string{"cnt", "days", "hours", "has_day", "has_hour"}).AddRow(4, 2, 4, false, false))

		proof, err := s.evaluatePersistentNATProof(context.Background(), w, b)
		if err != nil || proof == nil || proof.Basis != sharedaccess.PersistentCrossTTLNAT || proof.ObservedDays != 3 || proof.ObservedCount != 5 {
			t.Fatalf("expected persistent_cross_ttl_nat proof (3d/5cnt), got proof=%+v err=%v", proof, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("零误报护栏_已知普通手机或桌面终端严禁晋升", func(t *testing.T) {
		db, mock := newReconcileMock(t)
		s := &DBStore{pg: &PostgresStore{db: db}}
		w := makeWin("222.204.18.246", "04:67:61:63:e8:ae", []string{"direction=outbound,initial=64", "direction=outbound,initial=128"})
		b := &outletBinding{IP: "222.204.18.246", MAC: "04:67:61:63:e8:ae", Account: "stu-phone", Session: "s-p", Started: now.Add(-7 * 24 * time.Hour)}

		mock.ExpectQuery(`FROM endpoint_recognition_summary WHERE endpoint_id=\$1`).
			WithArgs("mac:04:67:61:63:e8:ae").
			WillReturnRows(sqlmock.NewRows([]string{"role", "summary"}).AddRow("mobile", `{"vendor":"Xiaomi"}`))

		proof, err := s.evaluatePersistentNATProof(context.Background(), w, b)
		if err != nil || proof != nil {
			t.Fatalf("known mobile endpoint must never confirm via persistent NAT, got proof=%+v err=%v", proof, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("零误报护栏_普通Intel网卡零数据库查询直接跳过", func(t *testing.T) {
		db, mock := newReconcileMock(t)
		s := &DBStore{pg: &PostgresStore{db: db}}
		w := makeWin("10.202.1.10", "aa:bb:cc:dd:ee:99", []string{"direction=outbound,initial=64", "direction=outbound,initial=128"})
		b := &outletBinding{IP: "10.202.1.10", MAC: "aa:bb:cc:dd:ee:99", Account: "stu-pc", Session: "s-pc", Started: now.Add(-7 * 24 * time.Hour)}

		proof, err := s.evaluatePersistentNATProof(context.Background(), w, b)
		if err != nil || proof != nil {
			t.Fatalf("ordinary Intel NIC must return nil without DB queries, got proof=%+v err=%v", proof, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("B3_DHCP主机名路由器品牌与OUI一致性核验", func(t *testing.T) {
		if !dhcpRouterBrandMatchesOUI("TP-Link", "68:dd:b7:49:f8:4d") {
			t.Fatal("expected TP-Link DHCP brand to match TP-Link OUI")
		}
		if dhcpRouterBrandMatchesOUI("TP-Link", "aa:bb:cc:dd:ee:99") {
			t.Fatal("Intel NIC renamed to TP-Link hostname must be rejected")
		}
		if dhcpRouterBrandMatchesOUI("TP-Link", "04:67:61:63:e8:ae") {
			t.Fatal("mismatched Xiaomi OUI must not corroborate TP-Link DHCP hostname")
		}
	})

	t.Run("Srun4k快照重置bStarted时恢复投影原始started_at正常晋升", func(t *testing.T) {
		db, mock := newReconcileMock(t)
		s := &DBStore{pg: &PostgresStore{db: db}}
		w := makeWin("222.204.32.199", "68:dd:b7:49:f8:4d", []string{"direction=outbound,initial=64", "direction=outbound,initial=128"})
		// 模拟 30 分钟全量快照回放将 b.Started 截断为 10 分钟前，而投影表记录真实上线时间为 60 天前。
		snapshotObserved := now.Add(-10 * time.Minute)
		realStarted := now.Add(-60 * 24 * time.Hour)
		expectedSince := w.Activity.At.Add(-7 * 24 * time.Hour)
		b := &outletBinding{
			IP: "222.204.32.199", MAC: "68:dd:b7:49:f8:4d", Account: "531385340", Session: "sess-long",
			Source: "ncu-srun4k", Sensor: "ncu-auth-redis", Campus: "ncu", Domain: "campus-auth",
			Started: snapshotObserved,
		}

		mock.ExpectQuery(`FROM endpoint_recognition_summary WHERE endpoint_id=\$1`).
			WithArgs("mac:68:dd:b7:49:f8:4d").
			WillReturnRows(sqlmock.NewRows([]string{"role", "summary"}).AddRow("router", `{"vendor":"TP-LINK TECHNOLOGIES CO.,LTD."}`))
		mock.ExpectQuery(`(?s)FROM account_identity_session_projection\s+WHERE source=\$1 AND sensor_id=\$2 AND campus_id=\$3 AND access_domain=\$4\s+AND session_id=\$5 AND ip=\$6 AND account_id=\$7`).
			WithArgs("ncu-srun4k", "ncu-auth-redis", "ncu", "campus-auth", "sess-long", "222.204.32.199", "531385340").
			WillReturnRows(sqlmock.NewRows([]string{"started_at"}).AddRow(realStarted.Format(time.RFC3339)))
		// 验证查询下界 $3 恢复为 7 天窗口 expectedSince，而非被截断的 snapshotObserved。
		mock.ExpectQuery(`(?s)FROM shared_access_findings\s+WHERE account_id<>'' AND account_id=\$1 AND ip=\$2::inet`).
			WithArgs("531385340", "222.204.32.199", expectedSince, w.Activity.At).
			WillReturnRows(sqlmock.NewRows([]string{"cnt", "days", "hours", "has_day", "has_hour"}).AddRow(722, 5, 37, true, true))

		proof, err := s.evaluatePersistentNATProof(context.Background(), w, b)
		if err != nil || proof == nil || proof.Basis != sharedaccess.PersistentRouterOUINAT || proof.ObservedDays != 5 || proof.ObservedCount != 723 {
			t.Fatalf("expected persistent_router_oui_nat after restoring real started_at, got proof=%+v err=%v", proof, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("真实新上线或切换账号会话仍按真实上线时间截断防误伤", func(t *testing.T) {
		db, mock := newReconcileMock(t)
		s := &DBStore{pg: &PostgresStore{db: db}}
		w := makeWin("222.204.32.199", "68:dd:b7:49:f8:4d", []string{"direction=outbound,initial=64", "direction=outbound,initial=128"})
		// 账号刚于 20 分钟前新上线（新 session_id），快照在 10 分钟前触发。
		snapshotObserved := now.Add(-10 * time.Minute)
		newLoginStarted := now.Add(-20 * time.Minute)
		b := &outletBinding{
			IP: "222.204.32.199", MAC: "68:dd:b7:49:f8:4d", Account: "new-user", Session: "sess-new",
			Source: "ncu-srun4k", Sensor: "ncu-auth-redis", Campus: "ncu", Domain: "campus-auth",
			Started: snapshotObserved,
		}

		mock.ExpectQuery(`FROM endpoint_recognition_summary WHERE endpoint_id=\$1`).
			WithArgs("mac:68:dd:b7:49:f8:4d").
			WillReturnRows(sqlmock.NewRows([]string{"role", "summary"}).AddRow("", `{"vendor":"TP-LINK TECHNOLOGIES CO.,LTD."}`))
		mock.ExpectQuery(`(?s)FROM account_identity_session_projection\s+WHERE source=\$1 AND sensor_id=\$2 AND campus_id=\$3 AND access_domain=\$4\s+AND session_id=\$5 AND ip=\$6 AND account_id=\$7`).
			WithArgs("ncu-srun4k", "ncu-auth-redis", "ncu", "campus-auth", "sess-new", "222.204.32.199", "new-user").
			WillReturnRows(sqlmock.NewRows([]string{"started_at"}).AddRow(newLoginStarted.Format(time.RFC3339)))
		// 验证查询下界 $3 严格限定在新会话上线时间 newLoginStarted，不会拼入旧会话历史。
		mock.ExpectQuery(`(?s)FROM shared_access_findings\s+WHERE account_id<>'' AND account_id=\$1 AND ip=\$2::inet`).
			WithArgs("new-user", "222.204.32.199", newLoginStarted, w.Activity.At).
			WillReturnRows(sqlmock.NewRows([]string{"cnt", "days", "hours", "has_day", "has_hour"}).AddRow(2, 1, 1, true, true))

		proof, err := s.evaluatePersistentNATProof(context.Background(), w, b)
		if err != nil || proof != nil {
			t.Fatalf("brand new session must remain clamped and not confirm, got proof=%+v err=%v", proof, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}
