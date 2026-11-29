package devicesignal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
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
	closedCh   chan struct{}
	closeOnce  sync.Once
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
		closedCh:   make(chan struct{}),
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
	case <-b.closedCh:
		return ErrSinkClosed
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
	// 先关闭 closedCh 唤醒任何阻塞于 Publish() 的发送者以释放 RLock，再获取写锁关闭 b.ch，杜绝死锁。
	b.closeOnce.Do(func() {
		if b.closedCh != nil {
			close(b.closedCh)
		}
	})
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

// emitSignalEvents 将标准化事件按配置投递至内存总线和/或追加写入 JSONL 文件。
// 当 path == "" 且 sink != nil 时运行纯内存无落盘模式；两者并存时同时落盘与直投。
func emitSignalEvents(ctx context.Context, path string, sink EventSink, mode CaptureMode, sensorID string, observedAt time.Time, events []normalized.Event) error {
	if len(events) == 0 {
		return nil
	}
	if path == "" && sink == nil {
		return fmt.Errorf("device signal output path or memory sink is required")
	}
	if sink != nil {
		pubCtx := ctx
		var cancel context.CancelFunc
		if pubCtx == nil {
			pubCtx = context.Background()
		} else if pubCtx.Err() != nil {
			// 停机最终 flush 路径传入的 ctx 已取消，使用有界独立超时保证末批事件与覆盖率封口送达。
			pubCtx, cancel = context.WithTimeout(context.WithoutCancel(pubCtx), 2*time.Second)
		}
		var sinkErr error
		for _, ev := range events {
			if err := sink.Publish(pubCtx, SignalEnvelope{
				Mode:       mode,
				SensorID:   sensorID,
				ObservedAt: observedAt,
				Event:      ev,
			}); err != nil {
				sinkErr = err
				break
			}
		}
		if cancel != nil {
			cancel()
		}
		if sinkErr != nil {
			if path == "" {
				return sinkErr
			}
			log.Printf("device signal memory sink publish failed (mode=%s sensor=%s); continuing JSONL write: %v", mode, sensorID, sinkErr)
		}
	}
	if path == "" {
		return nil
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return err
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	for _, ev := range events {
		if err := encoder.Encode(ev); err != nil {
			return err
		}
	}
	return file.Sync()
}
