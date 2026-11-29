package devicesignal

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"proxy-sentinel/internal/normalized"
)

func TestBoundedMemoryBusDropOnFullAndDrain(t *testing.T) {
	bus := NewBoundedMemoryBus(2, true)
	ctx := context.Background()
	now := time.Now().UTC()

	for i := 0; i < 4; i++ {
		if err := bus.Publish(ctx, SignalEnvelope{
			Mode:       ModeSharedSignals,
			SensorID:   "sensor-184",
			ObservedAt: now,
			Event:      normalized.Event{EventID: "ev"},
		}); err != nil {
			t.Fatalf("unexpected publish error: %v", err)
		}
	}
	stats := bus.Stats()
	if stats.Published != 2 || stats.Dropped != 2 || stats.Buffered != 2 {
		t.Fatalf("unexpected drop-on-full stats: %+v", stats)
	}
	_ = bus.Close()

	var drained int
	for {
		_, ok, err := bus.Receive(ctx)
		if err != nil {
			t.Fatalf("unexpected receive error: %v", err)
		}
		if !ok {
			break
		}
		drained++
	}
	if drained != 2 || bus.Stats().Consumed != 2 {
		t.Fatalf("expected 2 drained events, got drained=%d stats=%+v", drained, bus.Stats())
	}
	if err := bus.Publish(ctx, SignalEnvelope{}); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("expected ErrSinkClosed after Close, got %v", err)
	}
}

func TestRunMultiSocketSupportsDirectMemorySinkWithoutOutputDir(t *testing.T) {
	bus := NewBoundedMemoryBus(16, false)
	defer bus.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	received := map[CaptureMode]int{}
	go func() {
		defer wg.Done()
		for {
			env, ok, err := bus.Receive(context.Background())
			if err != nil || !ok {
				return
			}
			received[env.Mode]++
		}
	}()

	err := RunMultiSocket(context.Background(), MultiSocketOptions{
		Base:  Options{Interface: "bond0", SensorID: "sensor-184", Bucket: 5 * time.Second},
		Modes: []CaptureMode{ModeRouterProtocols, ModeSharedSignals},
		Sink:  bus,
	}, func(ctx context.Context, opt Options) error {
		if opt.Output != "" {
			t.Errorf("expected empty file output when running sink-only mode, got %q", opt.Output)
		}
		mode := ModeRouterProtocols
		if opt.SharedSignalsOnly {
			mode = ModeSharedSignals
		}
		return opt.Sink.Publish(ctx, SignalEnvelope{Mode: mode, SensorID: opt.SensorID, ObservedAt: time.Now().UTC()})
	})
	if err != nil {
		t.Fatalf("unexpected RunMultiSocket error: %v", err)
	}
	_ = bus.Close()
	wg.Wait()

	if received[ModeRouterProtocols] != 1 || received[ModeSharedSignals] != 1 {
		t.Fatalf("expected 1 signal per mode via direct memory bus, got %+v", received)
	}
}
