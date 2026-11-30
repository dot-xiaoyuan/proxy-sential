package radiusacct

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ReceiverConfig 定义有界异步 RADIUS Accounting UDP 接收器配置。
type ReceiverConfig struct {
	ListenAddr    string
	Secret        string
	InstanceID    string
	BatchSize     int
	FlushInterval time.Duration
	QueueCapacity int
	OnBatch       func(ctx context.Context, records []map[string]string, idempotencyKey string) error
	OnError       func(err error)
	OnBadPacket   func(err error)
}

// ReceiverStats 记录 UDP 接收与批量提交运行指标。
type ReceiverStats struct {
	ReceivedPackets  uint64
	BadPackets       uint64
	DroppedRecords   uint64
	CommittedRecords uint64
}

// Receiver 监听 UDP RADIUS Accounting 报文，热路径立即回发 ACK 并异步批量提交标准身份事件。
type Receiver struct {
	cfg              ReceiverConfig
	conn             *net.UDPConn
	queue            chan map[string]string
	receivedPackets  atomic.Uint64
	badPackets       atomic.Uint64
	droppedRecords   atomic.Uint64
	committedRecords atomic.Uint64
}

// NewReceiver 绑定 UDP 监听端口并初始化有界缓冲队列。
func NewReceiver(cfg ReceiverConfig) (*Receiver, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:1813"
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 500
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 500 * time.Millisecond
	}
	if cfg.QueueCapacity <= 0 {
		cfg.QueueCapacity = 8192
	}
	if cfg.OnBatch == nil {
		return nil, fmt.Errorf("radius receiver requires OnBatch callback")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve radius listen addr %q: %w", cfg.ListenAddr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen radius udp %q: %w", cfg.ListenAddr, err)
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	return &Receiver{
		cfg:   cfg,
		conn:  conn,
		queue: make(chan map[string]string, cfg.QueueCapacity),
	}, nil
}

// Addr 返回实际绑定的本地 UDP 地址。
func (r *Receiver) Addr() net.Addr {
	if r.conn == nil {
		return nil
	}
	return r.conn.LocalAddr()
}

// Stats 返回接收与提交计数快照。
func (r *Receiver) Stats() ReceiverStats {
	return ReceiverStats{
		ReceivedPackets:  r.receivedPackets.Load(),
		BadPackets:       r.badPackets.Load(),
		DroppedRecords:   r.droppedRecords.Load(),
		CommittedRecords: r.committedRecords.Load(),
	}
}

// Run 启动读包与批量提交循环，直到 ctx 取消并优雅刷新内存队列后返回。
func (r *Receiver) Run(ctx context.Context) error {
	defer r.conn.Close()
	go func() {
		<-ctx.Done()
		_ = r.conn.SetReadDeadline(time.Now())
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.flushLoop(ctx)
	}()

	buf := make([]byte, 4096)
	for {
		n, remoteAddr, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() && ctx.Err() != nil {
				break
			}
			if r.cfg.OnError != nil {
				r.cfg.OnError(err)
			}
			continue
		}
		r.receivedPackets.Add(1)
		pkt, parseErr := ParseAccountingRequest(buf[:n], r.cfg.Secret)
		if parseErr != nil {
			r.badPackets.Add(1)
			if r.cfg.OnBadPacket != nil {
				r.cfg.OnBadPacket(parseErr)
			}
			continue
		}
		// 热路径立即回复 Accounting-Response，防止认证系统因等待 ACK 触发 UDP 重传风暴。
		_, _ = r.conn.WriteToUDP(BuildAccountingResponse(pkt, r.cfg.Secret), remoteAddr)

		records, convErr := pkt.IdentityRecords(r.cfg.InstanceID, time.Now().UTC())
		if convErr != nil {
			r.badPackets.Add(1)
			if r.cfg.OnBadPacket != nil {
				r.cfg.OnBadPacket(convErr)
			}
			continue
		}
		for _, rec := range records {
			select {
			case r.queue <- rec:
			default:
				r.droppedRecords.Add(1)
			}
		}
	}

	close(r.queue)
	wg.Wait()
	return nil
}

func (r *Receiver) flushLoop(ctx context.Context) {
	batch := make([]map[string]string, 0, r.cfg.BatchSize)
	ticker := time.NewTicker(r.cfg.FlushInterval)
	defer ticker.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		submitCtx := ctx
		var cancel context.CancelFunc
		if submitCtx.Err() != nil {
			submitCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		} else {
			submitCtx, cancel = context.WithTimeout(submitCtx, 15*time.Second)
		}
		key := batchIdempotencyKey(batch)
		err := r.cfg.OnBatch(submitCtx, batch, key)
		cancel()
		if err != nil {
			if r.cfg.OnError != nil {
				r.cfg.OnError(err)
			}
		} else {
			r.committedRecords.Add(uint64(len(batch)))
		}
		batch = batch[:0]
	}

	for {
		select {
		case rec, ok := <-r.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, rec)
			if len(batch) >= r.cfg.BatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func batchIdempotencyKey(records []map[string]string) string {
	raw, _ := json.Marshal(records)
	sum := sha256.Sum256(raw)
	return "radius-acct-" + hex.EncodeToString(sum[:16])
}
