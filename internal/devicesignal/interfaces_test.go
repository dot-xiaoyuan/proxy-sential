package devicesignal

import (
	"reflect"
	"testing"
)

func TestResolveInterfaces(t *testing.T) {
	canonical, list, err := ResolveInterfaces("bond0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if canonical != "bond0" || !reflect.DeepEqual(list, []string{"bond0"}) {
		t.Fatalf("got canonical=%q list=%v", canonical, list)
	}

	canonical, list, err = ResolveInterfaces("enp8s0f2, enp8s0f0, enp8s0f1, enp8s0f0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if canonical != "enp8s0f0,enp8s0f1,enp8s0f2" || !reflect.DeepEqual(list, []string{"enp8s0f0", "enp8s0f1", "enp8s0f2"}) {
		t.Fatalf("got canonical=%q list=%v", canonical, list)
	}

	for _, bad := range []string{"", " ", "eth0,", ",eth1", "eth0,,eth1", "eth0 eth1"} {
		if _, _, err := ResolveInterfaces(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestMultiInterfaceMemoryBudgets(t *testing.T) {
	if got := flowRingBlocksPerInterface(1); got != 64 {
		t.Fatalf("single interface ring blocks=%d, want 64", got)
	}
	if got := flowRingBlocksPerInterface(2); got != 64 {
		t.Fatalf("2 interfaces ring blocks=%d, want 64", got)
	}
	if got := flowRingBlocksPerInterface(4); got != 32 {
		t.Fatalf("4 interfaces ring blocks=%d, want 32", got)
	}
	if got := flowRingBlocksPerInterface(16); got != 16 {
		t.Fatalf("16 interfaces ring blocks=%d, want 16 floor", got)
	}

	if got := captureReceiveBufferPerInterface(1, true); got != 128<<20 {
		t.Fatalf("single router rcvbuf=%d, want 128MiB", got)
	}
	if got := captureReceiveBufferPerInterface(4, true); got != 64<<20 {
		t.Fatalf("4-nic router rcvbuf=%d, want 64MiB", got)
	}
	if got := captureReceiveBufferPerInterface(4, false); got != 16<<20 {
		t.Fatalf("4-nic default rcvbuf=%d, want 16MiB", got)
	}
}

func TestBuildMultiSocketPlansNormalizesMultiInterface(t *testing.T) {
	plans, err := BuildMultiSocketPlans(MultiSocketOptions{
		Base: Options{
			Interface: "enp8s0f1, enp8s0f0",
			SensorID:  "sensor-1",
		},
		OutputDir: "/tmp/signals",
		Modes:     []CaptureMode{ModeRouterProtocols, ModeHandshake},
	})
	if err != nil {
		t.Fatalf("BuildMultiSocketPlans failed: %v", err)
	}
	if len(plans) != 2 {
		t.Fatalf("got %d plans, want 2", len(plans))
	}
	for _, plan := range plans {
		if plan.Interface != "enp8s0f0,enp8s0f1" {
			t.Fatalf("plan interface=%q, want canonical enp8s0f0,enp8s0f1", plan.Interface)
		}
	}
}
