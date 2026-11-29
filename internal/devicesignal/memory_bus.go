package devicesignal

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"proxy-sentinel/internal/normalized"
)

var ErrSinkClosed = errors.New("device signal event sink is closed")

// SignalEnvelope wraps a normalized device signal produced by one capture socket
// so downstream consumers can process multi-socket traffic directly in memory
// without routing through JSONL files and logrotate IPC.
type SignalEnvelope struct {
	Mode       CaptureMode      `json:"mode"`
	SensorID   string           `json:"sensor_id"`
	ObservedAt time.Time        `json:"observed_at"`
	Event      normalized.Event `json:"event"`
}

// SinkStats exposes bounded queue health and backpressure counters.
type SinkStats struct {
	Capacity  int    `json:"capacity"`
	Buffered  int    `json:"buffered"`
	Published uint64 `json:"published"`
	Dropped   uint64 `json:"dropped"`
	Consumed  uint64 `json:"consumed"`
}

// EventSink is a bounded in-memory delivery sink for unified multi-socket capture.
type EventSink interface {
	Publish(ctx context.Context, env SignalEnvelope) error
	Close() error
	Stats() SinkStats
}

// BoundedMemoryBus connects multiple in-process capture sockets to an in-process
// ingest/materializer consumer with explicit capacity bounds and drop accounting.
type BoundedMemoryBus struct {
	ch         chan SignalEnvelope
	dropOnFull bool
	mu         sync.RWMutex
	closed     bool
	published  atomic.Uint64
	dropped    atomic.Uint64
	consumed   atomic.Uint64
}

func NewBoundedMemoryBus(capacity int, dropOnFull bool) *BoundedMemoryBus {
	if capacity <= 0 {
		capacity = 4096
	}
	return &BoundedMemoryBus{
		ch:         make(chan SignalEnvelope, capacity),
		dropOnFull: dropOnFull,
	}
}

func (b *BoundedMemoryBus) Publish(ctx context.Context, env SignalEnvelope) error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return ErrSinkClosed
	}
	if b.dropOnFull {
		select {
		case b.ch <- env:
			b.published.Add(1)
			return nil
		default:
			b.dropped.Add(1)
			return nil
		}
	}
	select {
	case b.ch <- env:
		b.published.Add(1)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Receive reads the next signal envelope or returns false once closed and drained.
func (b *BoundedMemoryBus) Receive(ctx context.Context) (SignalEnvelope, bool, error) {
	select {
	case env, ok := <-b.ch:
		if !ok {
			return SignalEnvelope{}, false, nil
		}
		b.consumed.Add(1)
		return env, true, nil
	case <-ctx.Done():
		return SignalEnvelope{}, false, ctx.Err()
	}
}

func (b *BoundedMemoryBus) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		close(b.ch)
	}
	return nil
}

func (b *BoundedMemoryBus) Stats() SinkStats {
	return SinkStats{
		Capacity:  cap(b.ch),
		Buffered:  len(b.ch),
		Published: b.published.Load(),
		Dropped:   b.dropped.Load(),
		Consumed:  b.consumed.Load(),
	}
}
