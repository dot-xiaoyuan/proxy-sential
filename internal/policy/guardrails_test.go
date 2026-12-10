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

	t.Run("defer observation days range enforced", func(t *testing.T) {
		for _, days := range []int{-1, 4} {
			def := Definition{
				ID:                   "p-bad-defer",
				Name:                 "Bad Defer",
				Mode:                 "observe",
				Trigger:              "shared_access",
				DeferObservationDays: days,
			}
			if err := def.Validate(); err == nil {
				t.Fatalf("expected error for defer_observation_days=%d", days)
			}
		}
		def := Definition{
			ID:                   "p-good-defer",
			Name:                 "Good Defer",
			Mode:                 "observe",
			Trigger:              "shared_access",
			DeferObservationDays: 3,
			ExecutionWindow:      &ExecutionWindow{StartMinute: intp(23 * 60), EndMinute: intp(7 * 60)},
		}
		if err := def.Validate(); err != nil {
			t.Fatalf("unexpected error for valid defer and overnight window: %v", err)
		}
	})

	t.Run("execution window requires distinct valid bounds", func(t *testing.T) {
		cases := []*ExecutionWindow{
			{StartMinute: intp(23 * 60)},
			{StartMinute: intp(-1), EndMinute: intp(420)},
			{StartMinute: intp(1380), EndMinute: intp(1440)},
			{StartMinute: intp(600), EndMinute: intp(600)},
		}
		for _, win := range cases {
			def := Definition{
				ID:              "p-bad-win",
				Name:            "Bad Window",
				Mode:            "observe",
				Trigger:         "shared_access",
				ExecutionWindow: win,
			}
			if err := def.Validate(); err == nil {
				t.Fatalf("expected error for invalid execution_window %+v", win)
			}
		}
	})
}
