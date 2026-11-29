package sharedaccess

import (
	"proxy-sentinel/internal/policy"
	"testing"
	"time"
)

func TestRecordedSharingRequiresAnchorAndMappedEventIdentity(t *testing.T) {
	now := time.Date(2026, 10, 16, 0, 10, 0, 0, time.UTC)
	w := Window{ID: "w", RuleVersion: RuleVersion, SensorID: "mirror", CampusID: "ncu", AccessDomain: "mirror-domain", IP: "192.0.2.1", Sources: []string{"handshake-sidecar"}, From: now.Add(-time.Minute), To: now, LastObservedAt: now, Complete: true, CoverageVerified: true, EventIDs: []string{"a", "b", "c"}, Records: []RecordRef{{EventID: "a", Source: "handshake-sidecar", InstanceID: "one"}}, StrongAnchor: "ieee1905_association", DeviceLowerBound: 2, AssociatedClients: []string{"one", "two"}}
	cfg := Config{Version: "v1", FreshnessSeconds: 180, Sources: []Source{{SensorID: "mirror", Source: "handshake-sidecar", CampusID: "ncu", AccessDomain: "mirror-domain"}}, IdentityMappings: []IdentityMapping{{SensorID: "mirror", CampusID: "ncu", AccessDomain: "mirror-domain", Source: "auth", IdentitySensorID: "auth-sensor", IdentityCampusID: "ncu", IdentityAccessDomain: "campus-auth", ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}}}
	ss := []policy.Session{{ID: "s", AccountID: "account", IP: w.IP, Source: "auth", SensorID: "auth-sensor", CampusID: "ncu", AccessDomain: "campus-auth", StartedAt: now.Add(-time.Hour), ConfirmedAt: now, Confirmations: []time.Time{now.Add(-2 * time.Minute), now}, HeartbeatSeconds: 60}}
	r := EvaluateObservation(w, cfg, ss, now)
	if r.State != "basis_present" || r.AccountID != "account" || r.DeviceLowerBound != 2 {
		t.Fatalf("%+v", r)
	}
	for _, mode := range []string{"owner_changed", "generation_changed", "multiple_accounts", "source_interrupted", "source_gap", "source_recovered"} {
		t.Run(mode, func(t *testing.T) {
			input := append([]policy.Session{}, ss...)
			window := w
			switch mode {
			case "owner_changed", "generation_changed":
				input[0].EndedAt = w.From.Add(30 * time.Second)
				next := ss[0]
				next.ID, next.StartedAt = "new-generation", input[0].EndedAt
				if mode == "owner_changed" {
					next.AccountID = "next-account"
				}
				input = append(input, next)
			case "multiple_accounts":
				next := ss[0]
				next.AccountID, next.ID = "other-account", "other-session"
				input = append(input, next)
			case "source_interrupted":
				input[0].IdentityIssue = "identity_source_interrupted"
			case "source_gap", "source_recovered":
				input[0].SourceCoverage = []policy.IdentityCoverage{{From: w.From.Add(-time.Minute), To: w.From.Add(20 * time.Second)}, {From: w.From.Add(40 * time.Second), To: now.Add(time.Minute)}}
				if mode == "source_recovered" {
					window.From = now.Add(-10 * time.Second)
				}
			}
			got := EvaluateObservation(window, cfg, input, now)
			if mode == "source_recovered" {
				if got.State != "basis_present" || got.AccountID != "account" {
					t.Fatalf("%+v", got)
				}
			} else if got.State != "insufficient" {
				t.Fatalf("%+v", got)
			}
		})
	}
	w.StrongAnchor = ""
	w.AssociatedClients = nil
	if r = EvaluateObservation(w, cfg, ss, now); r.State == "basis_present" {
		t.Fatal("candidate triggered")
	}
	w.Complete, w.CoverageVerified = false, false
	if account := ObservationAccount(w, cfg, ss); account != "account" {
		t.Fatalf("traffic observation lost its mapped account: %q", account)
	}
	changed := append([]policy.Session{}, ss...)
	changed[0].EndedAt = w.From.Add(30 * time.Second)
	newSession := ss[0]
	newSession.ID, newSession.StartedAt = "new-generation", changed[0].EndedAt
	changed = append(changed, newSession)
	if account := ObservationAccount(w, cfg, changed); account != "" {
		t.Fatalf("changed session generation attributed: %q", account)
	}
	w.Complete, w.CoverageVerified = true, true
	w.StrongAnchor = "ieee1905_association"
	w.AssociatedClients = []string{"one", "two"}
	ss[0].AccessDomain = "other"
	if r = EvaluateObservation(w, cfg, ss, now); r.State == "basis_present" {
		t.Fatal("borrowed other authority")
	}
	ss[0].AccessDomain = "campus-auth"
	cfg.IdentityMappings[0].ValidFrom = now.Add(-30 * time.Second)
	if r = EvaluateObservation(w, cfg, ss, now); r.State == "basis_present" {
		t.Fatal("retroactive mapping")
	}
}

func TestCoverageDoesNotBorrowOtherIPOrInstance(t *testing.T) {
	now := time.Date(2026, 10, 16, 1, 0, 0, 0, time.UTC)
	w := Window{SensorID: "s", CampusID: "c", AccessDomain: "d", IP: "192.0.2.1", From: now.Add(-time.Minute), To: now, Records: []RecordRef{{Source: "handshake-sidecar", InstanceID: "one"}}}
	cfg := Config{Sources: []Source{{SensorID: "s", CampusID: "c", AccessDomain: "d", Source: "handshake-sidecar"}}}
	c := CoverageV2{SchemaVersion: "capture-coverage/v2", From: w.From, To: w.To, KernelStatsKnown: true}
	global := c
	global.Omitted = 10
	local := CoverageFact{Source: "handshake-sidecar", Instance: "one", IP: w.IP, Coverage: c}
	facts := []CoverageFact{{Source: "handshake-sidecar", Instance: "one", Coverage: global}, local}
	if reasons := VerifyCoverage(w, cfg, facts); len(reasons) != 0 {
		t.Fatalf("another IP's trimming rejected complete local capture: %v", reasons)
	}
	facts[1].IP = "192.0.2.2"
	if len(VerifyCoverage(w, cfg, facts)) == 0 {
		t.Fatal("borrowed other IP coverage")
	}
	facts[1] = local
	facts[0].Coverage.Dropped = 1
	if len(VerifyCoverage(w, cfg, facts)) == 0 {
		t.Fatal("ignored unlocated kernel drops")
	}
	facts = []CoverageFact{local}
	facts[0].Instance = "two"
	if len(VerifyCoverage(w, cfg, facts)) == 0 {
		t.Fatal("borrowed other instance")
	}
	facts[0] = local
	facts[0].Coverage.SchemaVersion = "v1"
	if len(VerifyCoverage(w, cfg, facts)) == 0 {
		t.Fatal("legacy coverage auto-upgraded")
	}
}

func TestHardwareFeaturesDoNotCountBrowserFormattingAsDevices(t *testing.T) {
	for _, pair := range [][2]string{
		{"Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S9280 Build/TEST)", "Mozilla/5.0 (Linux; Android 14; sm-s9280 Build/TEST)"},
		{"Mozilla/5.0 (Linux; Android 13; HUAWEI VOG-L29 Build/TEST)", "Mozilla/5.0 (Linux; Android 13; VOG-L29 Build/TEST)"},
	} {
		a, b := HandshakeFeatures("user_agent", pair[0]), HandshakeFeatures("user_agent", pair[1])
		if a["device_model"] == "" || a["device_model"] != b["device_model"] {
			t.Fatalf("same model differs by browser formatting: %v %v", a, b)
		}
	}
	for _, ua := range []string{"Mozilla/5.0 (Linux; Android 10; K Build/TEST)", "Mozilla/5.0 (Linux; Android 14; generic_x86 Build/TEST)", "Mozilla/5.0 (Linux; Android 14 Build/TEST)"} {
		if HandshakeFeatures("user_agent", ua)["device_model"] != "" {
			t.Fatalf("generic UA became hardware: %s", ua)
		}
	}
	if HandshakeFeatures("user_agent", "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro Build/TEST)")["device_model"] == "" {
		t.Fatal("explicit Pixel model lost")
	}
}

func TestJA4WeakClueDoesNotDoubleCountOneTLSStack(t *testing.T) {
	value := "t13d1516h2_8daaf6152771_e5627efa2ab1"
	if !ValidJA4TLS(value) || ValidJA4TLS("not-a-ja4") {
		t.Fatal("JA4 clue validation failed")
	}
	if features := HandshakeFeatures("ja4", value); len(features) != 0 {
		t.Fatalf("JA4 counted as another TLS client stack: %v", features)
	}
}

func TestRouterSharingDecisionRecordOnly(t *testing.T) {
	now := time.Now().UTC()
	cfg := Config{FreshnessSeconds: 180}
	w := Window{ID: "proof", LastObservedAt: now, Complete: true, CoverageVerified: true, StrongAnchor: "ieee1905_association", DeviceLowerBound: 2}
	r := Result{State: "basis_present", AccountID: "account", SessionGeneration: "session"}
	got := NewObservationDecision(w, r, cfg, now)
	if got.Result != "matched" || got.ExecutionID == "" || !got.Violated || !got.Known || got.DeliveryStatus != "record_only" || got.Mode != "manual" {
		t.Fatalf("record_only decision incorrect: %+v", got)
	}
	r.State = "insufficient"
	got = NewObservationDecision(w, r, cfg, now)
	if got.Result != "insufficient" || got.ExecutionID != "" || got.Violated || got.Known {
		t.Fatalf("insufficient should not become matched: %+v", got)
	}
	r.State = "basis_present"
	w.StrongAnchor = ""
	w.DeviceLowerBound = 1
	w.CoverageVerified = false
	got = NewObservationDecision(w, r, Config{FreshnessSeconds: 180, SkipCaptureVerification: true, MinDeviceBound: 1}, now)
	if got.Result == "matched" || got.ExecutionID != "" || got.Violated {
		t.Fatalf("legacy capture bypass turned weak evidence into a violation: %+v", got)
	}
}

func TestRecordOnlyDecisionRejectsEachWeakProof(t *testing.T) {
	now := time.Now().UTC()
	base := Window{ID: "proof", LastObservedAt: now, Complete: true, CoverageVerified: true, StrongAnchor: "ieee1905_association", DeviceLowerBound: 2}
	cfg := Config{FreshnessSeconds: 180, SkipCaptureVerification: true, MinDeviceBound: 1}
	for name, weaken := range map[string]func(*Window){
		"no_anchor":   func(w *Window) { w.StrongAnchor = "" },
		"one_device":  func(w *Window) { w.DeviceLowerBound = 1 },
		"no_coverage": func(w *Window) { w.CoverageVerified = false },
		"incomplete":  func(w *Window) { w.Complete = false },
		"conflict":    func(w *Window) { w.Conflicts = []string{"identity_conflict"} },
	} {
		t.Run(name, func(t *testing.T) {
			w := base
			weaken(&w)
			got := NewObservationDecision(w, Result{State: "basis_present", AccountID: "account"}, cfg, now)
			if got.Result != "insufficient" || got.Violated || got.ExecutionID != "" || got.Attribution.State != "insufficient" {
				t.Fatalf("weak proof created a record-only violation: %+v", got)
			}
		})
	}
}

func TestAuthenticatedRouterWithoutDownstreamClients(t *testing.T) {
	now := time.Now().UTC()
	const mac = "02:00:00:00:00:04"
	w := Window{ID: "obs", RuleVersion: RuleVersion, SensorID: "mirror", CampusID: "ncu", AccessDomain: "capture", IP: "192.0.2.4", From: now.Add(-time.Minute), To: now, LastObservedAt: now,
		Sources: []string{"handshake-sidecar"}, Records: []RecordRef{{EventID: "syn", Source: "handshake-sidecar", InstanceID: "one"}}, EventIDs: []string{"syn"}, Conflicts: []string{"capture_interval_incomplete:handshake-sidecar"},
		Activity: &OutletActivity{MAC: mac, EventID: "syn", At: now}, RouterProof: &RouterProof{AssessmentID: "router", RoleEvidenceID: "role", RuleID: "ssdp-advertised-internet-gateway", Account: "student", Session: "login", MAC: mac}}
	cfg := Config{Version: "test", Sources: []Source{{"mirror", "handshake-sidecar", "ncu", "capture"}}, IdentityMappings: []IdentityMapping{{SensorID: "mirror", CampusID: "ncu", AccessDomain: "capture", Source: "auth", IdentitySensorID: "auth", IdentityCampusID: "ncu", IdentityAccessDomain: "access", ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}}}
	sessions := []policy.Session{{ID: "login", AccountID: "student", Source: "auth", SensorID: "auth", CampusID: "ncu", AccessDomain: "access", IP: w.IP, MAC: mac, StartedAt: now.Add(-time.Hour), ConfirmedAt: now, HeartbeatSeconds: 60}}
	t.Run("later window evidence cannot renew expired outlet activity", func(t *testing.T) {
		later := w
		later.To = now.Add(cfg.Freshness())
		later.LastObservedAt = later.To
		evaluated := EvaluateObservation(later, cfg, sessions, later.To)
		decision := NewObservationDecision(later, evaluated, cfg, later.To)
		if decision.Result != "expired" || decision.ExecutionID != "" || !decision.EvidenceExpiresAt.Equal(later.Activity.At.Add(cfg.Freshness())) {
			t.Fatalf("stale outlet activity: result=%s expires=%v", decision.Result, decision.EvidenceExpiresAt)
		}
	})

	for _, test := range []struct {
		name   string
		change func(*Window)
		match  bool
	}{
		{"single", func(*Window) {}, true}, {"identity_changed", func(w *Window) { w.RouterProof.Session = "another" }, false}, {"wrong_mac", func(w *Window) { w.Activity.MAC = "02:00:00:00:00:05" }, false},
		{"conflict", func(w *Window) { w.Conflicts = []string{"duplicate_event_changed"} }, false}, {"no_role", func(w *Window) { w.RouterProof.RoleEvidenceID = "" }, false}, {"no_activity", func(w *Window) { w.Activity = nil }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			v := w
			p, a := *w.RouterProof, *w.Activity
			v.RouterProof = &p
			v.Activity = &a
			test.change(&v)
			r := EvaluateObservation(v, cfg, sessions, now)
			d := NewObservationDecision(v, r, cfg, now)
			if (d.Result == "matched") != test.match || r.QuantityKnown || r.DeviceLowerBound != 0 {
				t.Fatalf("result=%+v decision=%s", r, d.Result)
			}
		})
	}

	t.Run("other IP session of same account does not cancel router match", func(t *testing.T) {
		multiSessions := append(append([]policy.Session(nil), sessions...), policy.Session{
			ID: "phone-login", AccountID: "student", Source: "auth", SensorID: "auth", CampusID: "ncu", AccessDomain: "access",
			IP: "192.0.2.99", MAC: "02:00:00:00:00:99", StartedAt: now.Add(-time.Hour), ConfirmedAt: now, HeartbeatSeconds: 60,
		})
		r := EvaluateObservation(w, cfg, multiSessions, now)
		if r.State != "basis_present" || r.ConfirmationBasis != AuthenticatedRouter {
			t.Fatalf("multi-device same-account session on another IP broke router proof: %+v", r)
		}
		in := InputWithRecordOnly("student", []Result{r}, "automatic", true)
		if !in.Known || !in.Violated {
			t.Fatalf("automatic+RecordOnly should be accepted for shared_access: %+v", in)
		}
		blocked := InputWithRecordOnly("student", []Result{r}, "automatic", false)
		if blocked.Known || blocked.Violated {
			t.Fatalf("automatic without RecordOnly must stay blocked: %+v", blocked)
		}
	})
}
