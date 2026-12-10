package sharedaccess

import (
	"testing"
	"time"
)

func TestDefaultBehaviorScoringConfigHasExpectedSignals(t *testing.T) {
	cfg := DefaultBehaviorScoringConfig()
	if cfg.Version != 1 {
		t.Fatalf("expected version 1, got %d", cfg.Version)
	}
	want := []struct {
		key      string
		category string
		weight   int
	}{
		{SharedScoringSignalTTLPath, "protocol", 35},
		{SharedScoringSignalTLSStack, "protocol", 30},
		{SharedScoringSignalTCPStack, "protocol", 30},
		{SharedScoringSignalUAOS, "protocol", 30},
		{SharedScoringSignalDHCPStack, "protocol", 25},
		{SharedScoringSignalRouterIdentity, "device", 30},
		{SharedScoringSignalIEEE1905Association, "device", 90},
	}
	if len(cfg.Signals) != len(want) {
		t.Fatalf("signals count=%d want=%d", len(cfg.Signals), len(want))
	}
	for i, item := range want {
		got := cfg.Signals[i]
		if got.Key != item.key || got.Category != item.category || !got.Enabled || got.Weight != item.weight || got.DefaultWeight != item.weight || got.MinWeight != 0 || got.MaxWeight != 100 || got.Label == "" || got.Description == "" {
			t.Fatalf("unexpected signal[%d]: %+v", i, got)
		}
	}
}

func TestNormalizeBehaviorScoringConfigClampsAndPreservesMetadata(t *testing.T) {
	cfg := NormalizeBehaviorScoringConfig(BehaviorScoringConfig{
		Version:   0,
		UpdatedAt: " 2026-12-10T00:00:00Z ",
		UpdatedBy: " admin ",
		Signals: []BehaviorScoringSignal{
			{Key: SharedScoringSignalTTLPath, Enabled: false, Weight: -10, Label: "hacked"},
			{Key: SharedScoringSignalRouterIdentity, Enabled: true, Weight: 250, Category: "other"},
		},
	})
	if cfg.Version != 1 || cfg.UpdatedBy != "admin" || cfg.UpdatedAt != "2026-12-10T00:00:00Z" {
		t.Fatalf("unexpected normalized header: %+v", cfg)
	}
	ttl, _ := cfg.Signal(SharedScoringSignalTTLPath)
	if ttl.Enabled || ttl.Weight != 0 || ttl.Label != "TTL 跳数特征" || ttl.DefaultWeight != 35 {
		t.Fatalf("unexpected ttl normalized signal: %+v", ttl)
	}
	router, _ := cfg.Signal(SharedScoringSignalRouterIdentity)
	if !router.Enabled || router.Weight != 100 || router.Category != "device" {
		t.Fatalf("unexpected router normalized signal: %+v", router)
	}
	ua, _ := cfg.Signal(SharedScoringSignalUAOS)
	if !ua.Enabled || ua.Weight != 30 {
		t.Fatalf("missing signal did not fallback to default: %+v", ua)
	}
}

func TestBehaviorScoringConfigApplyUpdatesAndReset(t *testing.T) {
	now := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	base := DefaultBehaviorScoringConfig()
	disabled := false
	weight := 15
	updated, err := base.ApplyUpdates([]BehaviorScoringSignalUpdate{
		{Key: SharedScoringSignalTTLPath, Enabled: &disabled},
		{Key: SharedScoringSignalRouterIdentity, Weight: &weight},
	}, "admin", now)
	if err != nil {
		t.Fatalf("ApplyUpdates returned error: %v", err)
	}
	if updated.Version != 2 || updated.UpdatedBy != "admin" || updated.UpdatedAt != now.Format(time.RFC3339Nano) {
		t.Fatalf("unexpected updated metadata: %+v", updated)
	}
	if sig, _ := updated.Signal(SharedScoringSignalTTLPath); sig.Enabled || sig.Weight != 35 {
		t.Fatalf("ttl_path update mismatch: %+v", sig)
	}
	if sig, _ := updated.Signal(SharedScoringSignalRouterIdentity); !sig.Enabled || sig.Weight != 15 {
		t.Fatalf("router_identity update mismatch: %+v", sig)
	}

	reset := ResetBehaviorScoringConfig(updated, "operator", now.Add(time.Minute))
	if reset.Version != 3 || reset.UpdatedBy != "operator" {
		t.Fatalf("unexpected reset metadata: %+v", reset)
	}
	for _, sig := range reset.Signals {
		if !sig.Enabled || sig.Weight != sig.DefaultWeight {
			t.Fatalf("signal not reset to default: %+v", sig)
		}
	}
}

func TestBehaviorScoringConfigApplyUpdatesValidation(t *testing.T) {
	base := DefaultBehaviorScoringConfig()
	if _, err := base.ApplyUpdates(nil, "admin", time.Now()); err == nil {
		t.Fatal("expected error for empty updates")
	}
	badWeight := 101
	if _, err := base.ApplyUpdates([]BehaviorScoringSignalUpdate{{Key: SharedScoringSignalTTLPath, Weight: &badWeight}}, "admin", time.Now()); err == nil {
		t.Fatal("expected error for weight > 100")
	}
	negWeight := -1
	if _, err := base.ApplyUpdates([]BehaviorScoringSignalUpdate{{Key: SharedScoringSignalTTLPath, Weight: &negWeight}}, "admin", time.Now()); err == nil {
		t.Fatal("expected error for weight < 0")
	}
	if _, err := base.ApplyUpdates([]BehaviorScoringSignalUpdate{{Key: "unknown_key", Weight: new(int)}}, "admin", time.Now()); err == nil {
		t.Fatal("expected error for unknown signal key")
	}
	if _, err := base.ApplyUpdates([]BehaviorScoringSignalUpdate{{Key: SharedScoringSignalTTLPath}}, "admin", time.Now()); err == nil {
		t.Fatal("expected error when neither enabled nor weight is provided")
	}
}

func TestRouterIdentityScoreProportionalScaling(t *testing.T) {
	for w := 0; w <= 100; w++ {
		confirmed, _, okC := routerIdentityScore(w, "confirmed", "router")
		likely, _, okL := routerIdentityScore(w, "likely", "router")
		if !okC || !okL || confirmed != w || likely > confirmed {
			t.Fatalf("invalid router scaling at weight=%d: confirmed=%d likely=%d", w, confirmed, likely)
		}
	}
	if confirmed, _, _ := routerIdentityScore(30, "confirmed", ""); confirmed != 30 {
		t.Fatalf("default confirmed router score=%d", confirmed)
	}
	if likely, _, _ := routerIdentityScore(30, "likely", "router"); likely != 20 {
		t.Fatalf("default likely router score=%d", likely)
	}
	if likely, _, _ := routerIdentityScore(15, "likely", "router"); likely != 10 {
		t.Fatalf("scaled likely router score=%d", likely)
	}
}
