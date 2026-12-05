package policy

import "testing"

// TestPolicySafetyGuardrails enforces observation-mode defaults and blocks
// unguarded automatic enforcement for shared_access and explicit_proxy.
func TestPolicySafetyGuardrails(t *testing.T) {
	t.Parallel()

	t.Run("default mode is observe", func(t *testing.T) {
		def := Definition{
			ID:      "p-default",
			Name:    "Default Observe",
			Trigger: "shared_access",
		}
		if err := def.Validate(); err != nil {
			t.Fatalf("Validate failed: %v", err)
		}
		if def.Mode != "observe" {
			t.Fatalf("expected default mode observe, got %q", def.Mode)
		}
	})

	t.Run("shared_access rejects live automatic without record_only", func(t *testing.T) {
		def := Definition{
			ID:         "p-shared-auto",
			Name:       "Unsafe Auto Shared",
			Mode:       "automatic",
			Trigger:    "shared_access",
			RecordOnly: false,
		}
		if err := def.Validate(); err == nil {
			t.Fatalf("expected error for automatic shared_access without record_only")
		}
	})

	t.Run("explicit_proxy rejects automatic mode", func(t *testing.T) {
		def := Definition{
			ID:      "p-proxy-auto",
			Name:    "Unsafe Auto Proxy",
			Mode:    "automatic",
			Trigger: "explicit_proxy",
		}
		if err := def.Validate(); err == nil {
			t.Fatalf("expected error for automatic explicit_proxy")
		}
	})

	t.Run("negative cooldown rejected", func(t *testing.T) {
		def := Definition{
			ID:              "p-neg-cooldown",
			Name:            "Negative Cooldown",
			Mode:            "observe",
			Trigger:         "shared_access",
			CooldownSeconds: -1,
		}
		if err := def.Validate(); err == nil {
			t.Fatalf("expected error for negative cooldown")
		}
	})
}
