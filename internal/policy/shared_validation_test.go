package policy

import "testing"

func TestSharedPolicyRejectsUnverifiedModesAndActions(t *testing.T) {
	for _, tc := range []struct {
		mode, action string
		ok           bool
	}{{"observe", "disconnect", true}, {"manual", "disconnect", true}, {"automatic", "disconnect", false}, {"manual", "notify", false}, {"manual", "rate_limit", false}, {"manual", "disable_account", false}} {
		p := Definition{ID: "shared", Name: "shared", Trigger: "shared_access", Mode: tc.mode, Stages: []Stage{{ConnectorID: "native", Action: tc.action, Template: "message", RateKbps: 100, DurationSeconds: 60}}}
		if err := p.Validate(); (err == nil) != tc.ok {
			t.Fatalf("%s/%s error=%v want valid=%v", tc.mode, tc.action, err, tc.ok)
		}
	}
}

func TestSharedRecordOnlyPolicyAllowsMultiStageActions(t *testing.T) {
	p := Definition{
		ID:         "shared-4stage-record-only",
		Name:       "共享上网四级分级策略（仅记录）",
		Enabled:    true,
		Mode:       "observe",
		RecordOnly: true,
		Trigger:    "shared_access",
		Stages: []Stage{
			{Action: "notify", AfterSeconds: 60, Template: "检测到共享上网行为"},
			{Action: "rate_limit", AfterSeconds: 180, RateKbps: 2048, DurationSeconds: 1800},
			{Action: "disconnect", AfterSeconds: 300},
			{Action: "disable_account", AfterSeconds: 480, DurationSeconds: 86400},
		},
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("record_only multi-stage shared_access policy should be valid, got: %v", err)
	}
}
