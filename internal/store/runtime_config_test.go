package store

import (
	"testing"

	"proxy-sentinel/internal/normalized"
)

func TestLoadRuntimeFlagsParsesCentralizedEnvControls(t *testing.T) {
	t.Setenv("PROXY_SENTINEL_ACTIVITY_READ_MODEL_V3", "true")
	t.Setenv("PROXY_SENTINEL_IDENTITY_SCOPED_WRITE_LOCK", "TRUE")
	t.Setenv("PROXY_SENTINEL_IDENTITY_DERIVED_WORKERS", "99")
	t.Setenv("PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED", "1")
	t.Setenv("PROXY_SENTINEL_STREAM_SHARED_REQUIRED", "true")

	flags := LoadRuntimeFlags()
	if !flags.ActivityReadModelV3 || !flags.IdentityScopedLock || !flags.SharedObservationEnabled || !flags.SharedStreamRequired {
		t.Fatalf("unexpected boolean runtime flags: %+v", flags)
	}
	if flags.IdentityDerivedWorkers != 6 {
		t.Fatalf("expected worker count clamped to 6, got %d", flags.IdentityDerivedWorkers)
	}
}

func TestIdentityBatchLockScope(t *testing.T) {
	homogeneous := []normalized.Event{
		{Observer: map[string]any{"sensor_id": "sensor-a"}, Source: "srun4k"},
		{Observer: map[string]any{"sensor_id": "sensor-a"}, Source: "radius"},
	}
	if got := identityBatchLockScope(homogeneous); got != "sensor-a" {
		t.Fatalf("expected sensor-a scope, got %q", got)
	}

	mixed := []normalized.Event{
		{Observer: map[string]any{"sensor_id": "sensor-a"}},
		{Observer: map[string]any{"sensor_id": "sensor-b"}},
	}
	if got := identityBatchLockScope(mixed); got != "" {
		t.Fatalf("expected empty fallback scope for mixed sensors, got %q", got)
	}

	fallbackSource := []normalized.Event{
		{Source: "ncu-identity"},
		{Source: "ncu-identity"},
	}
	if got := identityBatchLockScope(fallbackSource); got != "ncu-identity" {
		t.Fatalf("expected source scope when sensor_id omitted, got %q", got)
	}
}
