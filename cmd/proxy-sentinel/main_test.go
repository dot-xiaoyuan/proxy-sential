package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"proxy-sentinel/internal/fingerprint"
	"proxy-sentinel/internal/realtime"
)

func TestDeviceDiscoveryMenuFollowsServiceIntent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service-expectations.json")
	if deviceDiscoveryMenuHidden(path) {
		t.Fatal("deployments without explicit service intent should retain the discovery menu")
	}
	for _, tt := range []struct {
		intent string
		hidden bool
	}{
		{intent: "stopped", hidden: true},
		{intent: "running", hidden: false},
	} {
		t.Run(tt.intent, func(t *testing.T) {
			raw := `{"proxy-sentinel-discovery.service":"` + tt.intent + `","proxy-sentinel-passive-discovery.service":"running"}`
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if got := deviceDiscoveryMenuHidden(path); got != tt.hidden {
				t.Fatalf("menu hidden = %v, want %v", got, tt.hidden)
			}
		})
	}
}

func TestRiskWorkerLoopsProcessIndependentBatches(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{}, 2)
	done := make(chan struct{})
	go func() {
		runRiskWorkerLoops(ctx, time.Hour, 2, func(bool) bool {
			started <- struct{}{}
			<-ctx.Done()
			return false
		})
		close(done)
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("risk worker waited for the other batch")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("risk workers did not stop after cancellation")
	}
}

func TestRiskWorkerScheduleAdaptsToFullBatchesAndDatabaseLatency(t *testing.T) {
	for _, tt := range []struct {
		name              string
		interval, elapsed time.Duration
		full, draining    bool
		wantDrain         bool
		want              time.Duration
	}{
		{"full", time.Second, 180 * time.Millisecond, true, false, true, 320 * time.Millisecond},
		{"larger batch stays within budget", time.Second, 550 * time.Millisecond, true, true, true, 0},
		{"partial or failed", time.Second, 180 * time.Millisecond, false, true, false, 820 * time.Millisecond},
		{"back to small batch", time.Second, 550 * time.Millisecond, true, false, false, 450 * time.Millisecond},
		{"minimum interval", 150 * time.Millisecond, 20 * time.Millisecond, true, false, true, 80 * time.Millisecond},
		{"batch outlasts the interval", time.Second, 2 * time.Second, true, true, false, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if drain, delay := riskWorkerSchedule(tt.interval, tt.elapsed, tt.full, tt.draining); drain != tt.wantDrain || delay != tt.want {
				t.Fatalf("drain=%t delay=%v, want drain=%t delay=%v", drain, delay, tt.wantDrain, tt.want)
			}
		})
	}
}

// The ingest service is not a capture framework, so the collector it registers
// must name the dominant producer of the configured input.
func TestDeriveCollectorKindPrefersTheCaptureProducer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sources []realtime.Source
		want    string
	}{
		{"device signal wins over zeek", []realtime.Source{{Kind: "zeek-dhcp"}, {Kind: "device-signals"}}, "device-signal"},
		{"shared signal sidecar", []realtime.Source{{Kind: "shared-device-signals"}}, "device-signal"},
		{"suricata input", []realtime.Source{{Kind: "suricata"}}, "suricata"},
		{"zeek input", []realtime.Source{{Kind: "zeek-dhcp"}, {Kind: "zeek-software"}}, "zeek"},
		{"declared order does not change the answer", []realtime.Source{{Kind: "suricata"}, {Kind: "zeek-dhcp"}}, "suricata"},
		{"nothing configured", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := deriveCollectorKind(tc.sources); got != tc.want {
				t.Fatalf("deriveCollectorKind(%v) = %q, want %q", tc.sources, got, tc.want)
			}
		})
	}
}

func TestOpenOutputWithParentsCreatesNestedDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shadow", "evaluation", "latest.json")
	output, closeOutput, err := openOutputWithParents(path)
	if err != nil {
		t.Fatalf("open nested output: %v", err)
	}
	if _, err := output.WriteString("{}\n"); err != nil {
		t.Fatalf("write nested output: %v", err)
	}
	if err := closeOutput(); err != nil {
		t.Fatalf("close nested output: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("nested output was not created: %v", err)
	}
}

// Skipping backlog discarded more than 110 million identity and device facts on the
// field. A leftover PROXY_SENTINEL_MAX_BACKLOG in runtime.env must stop every command
// instead of being silently ignored.
func TestRunRefusesRetiredBacklogSkip(t *testing.T) {
	t.Setenv("PROXY_SENTINEL_MAX_BACKLOG", "5m")
	if err := run([]string{"read-model", "run"}); err == nil || err.Error() != retiredBacklogSkipError {
		t.Fatalf("expected refusal, got %v", err)
	}
}

// TestLoadRouterRulesForCutoverUsesInstalledVersion 验证 router fresh-cutover 会加载外置指纹库中的
// router-rules.json 版本，与 read-model --lane recognition 保持一致；目录不存在时保留内嵌默认版本。
func TestLoadRouterRulesForCutoverUsesInstalledVersion(t *testing.T) {
	original := fingerprint.DefaultRouterRuleSet()
	t.Cleanup(func() {
		fingerprint.SetDefaultRouterRuleSet(original)
	})

	dir := t.TempDir()
	currentDir := filepath.Join(dir, "current")
	if err := os.MkdirAll(currentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	customRules := `{"version":"router-rules-test-2026-10-12.2","thresholds":{"likely_min":60,"confirmed_min":80,"confirmed_sources_min":2,"evidence_ttl":"24h","association_window":"10m"},"rules":[{"id":"test-router-vendor","version":"2026-10-12.2","inputs":["oui_vendor"],"match":"regex","pattern":"Phicomm","brand":"Phicomm","role":"unknown","strength":"weak","score":10,"exclude":false,"explanation":"测试厂商参考规则"}]}`
	if err := os.WriteFile(filepath.Join(currentDir, "router-rules.json"), []byte(customRules), 0o600); err != nil {
		t.Fatal(err)
	}

	loadRouterRulesForCutover(filepath.Join(dir, "missing"))
	if got := fingerprint.DefaultRouterRuleSet().Version; got != original.Version {
		t.Fatalf("不存在目录时不应覆盖默认版本: got=%s want=%s", got, original.Version)
	}

	loadRouterRulesForCutover(dir)
	if got := fingerprint.DefaultRouterRuleSet().Version; got != "router-rules-test-2026-10-12.2" {
		t.Fatalf("未加载外置 router-rules.json 版本: got=%s", got)
	}
}
