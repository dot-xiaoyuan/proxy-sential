package devicesignal

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestParseCaptureModesAndBuckets(t *testing.T) {
	modes, err := ParseCaptureModes("")
	if err != nil || len(modes) != 4 {
		t.Fatalf("expected 4 default modes, got %v err=%v", modes, err)
	}

	modes, err = ParseCaptureModes("router_protocols, shared, handshake, shared")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(modes) != 3 || modes[0] != ModeRouterProtocols || modes[1] != ModeSharedSignals || modes[2] != ModeHandshake {
		t.Fatalf("unexpected deduplicated modes: %v", modes)
	}

	if _, err := ParseCaptureModes("invalid-mode"); err == nil {
		t.Fatalf("expected error for invalid capture mode")
	}

	buckets, err := ParseModeBuckets("router=5s,shared=60s,handshake=30s,flow-syn=30s")
	if err != nil {
		t.Fatalf("unexpected bucket parse error: %v", err)
	}
	if buckets[ModeRouterProtocols] != 5*time.Second || buckets[ModeSharedSignals] != 60*time.Second {
		t.Fatalf("unexpected parsed buckets: %v", buckets)
	}
	if _, err := ParseModeBuckets("shared=-5s"); err == nil {
		t.Fatalf("expected error for negative bucket duration")
	}
}

func TestBuildMultiSocketPlansIsolatesModesAndOutputs(t *testing.T) {
	plans, err := BuildMultiSocketPlans(MultiSocketOptions{
		Base: Options{
			Interface:           "bond0",
			SensorID:            "sensor-184",
			CollectorInstanceID: "cap-184",
			Bucket:              15 * time.Second,
			AuthenticatedRouters: func() RouterSamplingSnapshot {
				return RouterSamplingSnapshot{}
			},
		},
		OutputDir: "/opt/proxy-sentinel/data/device-signals",
		Modes:     []CaptureMode{ModeRouterProtocols, ModeSharedSignals, ModeHandshake, ModeFlowSYN},
		BucketOverrides: map[CaptureMode]time.Duration{
			ModeSharedSignals: 60 * time.Second,
			ModeHandshake:     30 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(plans) != 4 {
		t.Fatalf("expected 4 plans, got %d", len(plans))
	}
	if plans[0].Output != filepath.Join("/opt/proxy-sentinel/data/device-signals", "router.jsonl") || !plans[0].RouterProtocolsOnly || plans[0].SharedSignalsOnly || plans[0].AuthenticatedRouters != nil {
		t.Fatalf("unexpected router plan: %+v", plans[0])
	}
	if plans[1].Output != filepath.Join("/opt/proxy-sentinel/data/device-signals", "shared.jsonl") || !plans[1].SharedSignalsOnly || plans[1].Bucket != 60*time.Second {
		t.Fatalf("unexpected shared plan: %+v", plans[1])
	}
	if plans[2].Output != filepath.Join("/opt/proxy-sentinel/data/device-signals", "handshake.jsonl") || !plans[2].HandshakeOnly || plans[2].Bucket != 30*time.Second || plans[2].AuthenticatedRouters == nil {
		t.Fatalf("unexpected handshake plan: %+v", plans[2])
	}
	if plans[3].Output != filepath.Join("/opt/proxy-sentinel/data/device-signals", "flow-syn.jsonl") || !plans[3].FlowSYNOnly || plans[3].CollectorInstanceID != "cap-184-flow-syn" {
		t.Fatalf("unexpected flow-syn plan: %+v", plans[3])
	}
}

func TestRunMultiSocketCancelsPeersOnFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var (
		mu       sync.Mutex
		started  = map[string]bool{}
		canceled = map[string]bool{}
	)
	boom := errors.New("socket open failed")
	err := RunMultiSocket(ctx, MultiSocketOptions{
		Base:      Options{Interface: "bond0", SensorID: "s1", Bucket: 5 * time.Second},
		OutputDir: t.TempDir(),
		Modes:     []CaptureMode{ModeRouterProtocols, ModeSharedSignals},
	}, func(runCtx context.Context, opt Options) error {
		name := filepath.Base(opt.Output)
		mu.Lock()
		started[name] = true
		mu.Unlock()
		if opt.SharedSignalsOnly {
			return boom
		}
		<-runCtx.Done()
		mu.Lock()
		canceled[name] = true
		mu.Unlock()
		return runCtx.Err()
	})
	if !errors.Is(err, boom) {
		t.Fatalf("expected boom error, got %v", err)
	}
	if !started["router.jsonl"] || !started["shared.jsonl"] {
		t.Fatalf("expected both workers to start: %+v", started)
	}
	if !canceled["router.jsonl"] {
		t.Fatalf("expected peer worker to be canceled cleanly on failure")
	}
}
