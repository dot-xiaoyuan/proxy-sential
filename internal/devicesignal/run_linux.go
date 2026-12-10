//go:build linux

package devicesignal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"log"
	"net"
	"net/netip"
	"os"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/sharedaccess"
	"syscall"
	"time"
	"unsafe"
)

type Options struct {
	AuthenticatedRouters func() RouterSamplingSnapshot
	ConfirmedAPs         func() APFilterSnapshot
	DisableAPPrefilter   bool
	CollectorInstanceID  string
	CaptureScope         *normalized.CaptureScope
	Interface            string
	Output               string
	SensorID             string
	Bucket               time.Duration
	// StateLiveness bounds how often an unchanged device state is rewritten. Zero keeps the
	// historical behaviour of writing every key every bucket.
	StateLiveness       time.Duration
	RouterProtocolsOnly bool
	SharedSignalsOnly   bool
	// HandshakeOnly attaches the bounded TLS ClientHello / HTTP request BPF and writes device
	// summaries of handshake fields. It runs as its own process so the router control filter
	// and its output stay unchanged.
	HandshakeOnly bool
	// FlowSYNOnly records bounded IP-scoped TCP connection attempts from a
	// registered source range. It does not infer a device MAC or service state.
	FlowSYNOnly bool
	SourceCIDRs []netip.Prefix
	Sink        EventSink
}

func Run(ctx context.Context, opts Options) error {
	if opts.Interface == "" || (opts.Output == "" && opts.Sink == nil) || opts.SensorID == "" {
		return fmt.Errorf("interface, output (or memory sink) and sensor id are required")
	}
	canonicalIface, ifaceNames, err := ResolveInterfaces(opts.Interface)
	if err != nil {
		return err
	}
	opts.Interface = canonicalIface
	if opts.Bucket <= 0 {
		opts.Bucket = 5 * time.Second
	}
	if opts.RouterProtocolsOnly && opts.SharedSignalsOnly {
		return fmt.Errorf("router protocol and shared signal filters are mutually exclusive")
	}
	if opts.HandshakeOnly && (opts.RouterProtocolsOnly || opts.SharedSignalsOnly) {
		return fmt.Errorf("handshake filter cannot be combined with router or shared filters: one socket takes one filter")
	}
	if opts.FlowSYNOnly {
		if opts.RouterProtocolsOnly || opts.SharedSignalsOnly || opts.HandshakeOnly {
			return fmt.Errorf("flow SYN filter cannot be combined with other capture modes: one socket takes one filter")
		}
		if opts.CaptureScope == nil || len(opts.CaptureScope.UserCIDRs) == 0 {
			return fmt.Errorf("flow SYN capture requires a registered capture scope with explicit user CIDRs")
		}
		if opts.CaptureScope.SensorID != opts.SensorID || opts.CaptureScope.CollectorInstanceID != opts.CollectorInstanceID ||
			!opts.CaptureScope.MatchesInterface(opts.Interface) ||
			time.Now().Before(opts.CaptureScope.ValidFrom) || !time.Now().Before(opts.CaptureScope.ValidUntil) {
			return fmt.Errorf("flow SYN capture scope does not match the collector or validity interval")
		}
		opts.SourceCIDRs = nil
		for _, value := range opts.CaptureScope.UserCIDRs {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() {
				return fmt.Errorf("invalid flow SYN capture source CIDR %q", value)
			}
			opts.SourceCIDRs = append(opts.SourceCIDRs, prefix)
		}
		return runFlowSYN(ctx, opts, ifaceNames)
	}
	var priorityCIDRs []netip.Prefix
	if opts.HandshakeOnly {
		var err error
		priorityCIDRs, err = parseHandshakePriorityCIDRs(os.Getenv("PROXY_SENTINEL_HANDSHAKE_PRIORITY_CIDRS"))
		if err != nil {
			return err
		}
	}
	var routerPrevious sharedaccess.CoverageV2
	var routerPreviousKnown bool
	var routerPriorErr error
	if opts.RouterProtocolsOnly && opts.Output != "" {
		// Complete the durable tail lookup before opening the packet sockets,
		// so a slow sync or an extended scan cannot fill the new sockets.
		routerPrevious, routerPreviousKnown, routerPriorErr = lastPersistedCaptureCoverage(opts.Output, opts.SensorID, opts.CollectorInstanceID)
		if errors.Is(routerPriorErr, errCaptureOutputIncomplete) {
			return routerPriorErr
		}
	}
	handshakeCaptureV2 := opts.HandshakeOnly && os.Getenv("PROXY_SENTINEL_HANDSHAKE_CAPTURE_V2") == "true"
	sockets, bindStarted, err := openCaptureSockets(ifaceNames, opts, handshakeCaptureV2)
	if err != nil {
		return err
	}
	defer sockets.close()
	if opts.RouterProtocolsOnly {
		return runRouterCaptureLoop(ctx, opts, sockets, bindStarted, routerPrevious, routerPreviousKnown, routerPriorErr)
	}
	state := newCaptureBucket()
	if opts.DisableAPPrefilter {
		state.apPrefilterCache.disabled = true
	}
	if opts.ConfirmedAPs != nil && !opts.DisableAPPrefilter {
		state.apPrefilterCache.refreshConfirmed(opts.ConfirmedAPs())
	}
	state.handshakeEnabled = opts.HandshakeOnly
	state.handshakeCaptureV2 = handshakeCaptureV2
	var routerSnapshot RouterSamplingSnapshot
	var continuation continuationCapture
	defer continuation.close()
	ifindexes := sockets.ifindexes()
	startHandshakeBucket := func() {
		if opts.AuthenticatedRouters != nil {
			routerSnapshot = opts.AuthenticatedRouters()
			state.authenticatedRouters = routerSnapshot.Keys
			continuation.refresh(ifindexes, routerSnapshot.Keys)
		}
	}
	startHandshakeBucket()
	packetSource := "packet-sidecar"
	if opts.SharedSignalsOnly {
		packetSource = "shared-syn-sidecar"
	}
	tracker := newStateChangeTracker[packetBucketKey](opts.StateLiveness)
	controlTracker := newStateChangeTracker[string](opts.StateLiveness)
	// A device state that has not changed carries no information: write new keys at once,
	// rewrite a still-present key once per liveness interval, and fold the rest into it.
	packetMode := ModeRouterProtocols
	if opts.SharedSignalsOnly {
		packetMode = ModeSharedSignals
	} else if opts.HandshakeOnly {
		packetMode = ModeHandshake
	}
	flushPackets := func(at time.Time, packets map[packetBucketKey]int) error {
		return emitPacketBucketWithSource(ctx, opts.Output, opts.Sink, packetMode, opts.SensorID, opts.Interface, opts.CollectorInstanceID, packetSource, opts.CaptureScope, at, tracker.filter(at, packets))
	}
	coverageFrom := time.Now().UTC()
	// Shutdown writes the state the tracker still holds.
	flushControls := func(at time.Time, controls map[string]controlSignal) error {
		if opts.HandshakeOnly {
			end := time.Now().UTC()
			received, drops, known := sockets.stats()
			coverage := sharedaccess.CoverageV2{SchemaVersion: "capture-coverage/v2", From: coverageFrom, To: end, KernelStatsKnown: known, Received: received, Dropped: drops, KeyDrops: state.droppedPacketKeys, ParseUnknown: state.handshakeParseFailures, Stopped: ctx.Err() != nil}
			coverage.ExcludedFrames = state.handshakeExcludedFrames
			keys := state.selectHandshakes(handshakeBucketLimit(), at, priorityCIDRs)
			for _, summary := range state.handshakes {
				summary.coverage = coverage
				coverage.Truncated += summary.truncated
				coverage.Overflow += summary.overflow
				coverage.MetadataOmitted += summary.metadataOmitted
			}
			// Per-IP summaries inherit only unlocatable loss, never another IP’s truncation.
			for _, summary := range state.handshakes {
				summary.coverage.Truncated = 0
				summary.coverage.Overflow = 0
				summary.coverage.MetadataOmitted = 0
			}
			coverage.Omitted = len(state.handshakes) - len(keys)
			if err := emitHandshakeBucket(ctx, opts.Output, opts.Sink, opts.SensorID, opts.Interface, opts.CollectorInstanceID, opts.CaptureScope, at, state.handshakes, keys); err != nil {
				return err
			}
			doc := captureCoverageDocument{CoverageV2: coverage}
			if opts.AuthenticatedRouters != nil {
				stats := state.routerSamplingCoverage(keys, routerSnapshot)
				doc.RouterSampling = &stats
				continuation.coverage(&state.helloReassembly.stats, len(state.authenticatedRouters))
				doc.TLSReassembly = &state.helloReassembly.stats
				log.Printf("handshake_sampling authenticated_router_keys=%d retained_router_activity=%d summaries=%d omitted=%d missing_counts=%v lookup_failed=%t reused_previous_list=%t", stats.Keys, stats.RetainedActivity, len(keys), coverage.Omitted, stats.Reasons, stats.LookupFailed, stats.ReusedPreviousList)
			}
			if err := emitCaptureCoverageDocument(ctx, opts.Output, opts.Sink, ModeHandshake, opts.SensorID, opts.Interface, opts.CollectorInstanceID, "handshake-sidecar", opts.CaptureScope, doc); err != nil {
				return err
			}
			if ctx.Err() == nil {
				startHandshakeBucket()
			}
			coverageFrom = end
		}
		selected := selectControls(controlTracker, at, controls)
		if !opts.HandshakeOnly && !opts.SharedSignalsOnly {
			end := time.Now().UTC()
			received, drops, known := sockets.stats()
			coverage := sharedaccess.CoverageV2{SchemaVersion: "capture-coverage/v2", From: coverageFrom, To: end, KernelStatsKnown: known, Received: received, Dropped: drops, ParseUnknown: state.controlParseFailures, KeyDrops: state.controlKeyDrops, Stopped: ctx.Err() != nil}
			for key, signal := range selected {
				if signal.Kind == "ieee1905_client_snapshot" || signal.Kind == "ieee1905_client_association" {
					// Copy: the liveness tracker must compare only protocol content.
					payload := make(map[string]any, len(signal.Payload)+1)
					for k, v := range signal.Payload {
						payload[k] = v
					}
					payload["capture_coverage"] = coverage
					signal.Payload = payload
					selected[key] = signal
				}
			}
			if err := emitControlBucket(ctx, opts.Output, opts.Sink, packetMode, opts.SensorID, opts.Interface, opts.CollectorInstanceID, opts.CaptureScope, at, selected); err != nil {
				return err
			}
			state.apPrefilterCache.snapshotStats(&state.apPrefilter)
			apStats := state.apPrefilter
			if apStats.FilteredFrames > 0 || apStats.MarkedAnchors > 0 {
				log.Printf("device signal ap_prefilter: confirmed=%d dynamic=%d marked_anchors=%d filtered_frames=%d filtered_packets=%d filtered_controls=%d",
					apStats.ConfirmedAPs, apStats.DynamicAPs, apStats.MarkedAnchors, apStats.FilteredFrames, apStats.FilteredPackets, apStats.FilteredControls)
			}
			if err := emitCaptureCoverageDocument(ctx, opts.Output, opts.Sink, packetMode, opts.SensorID, opts.Interface, opts.CollectorInstanceID, "packet-sidecar", opts.CaptureScope, captureCoverageDocument{CoverageV2: coverage, IEEE1905: &state.ieee1905, APPrefilter: &apStats}); err != nil {
				return err
			}
			coverageFrom = end
			return nil
		}
		return emitControlBucket(ctx, opts.Output, opts.Sink, packetMode, opts.SensorID, opts.Interface, opts.CollectorInstanceID, opts.CaptureScope, at, selected)
	}
	// Shutdown writes the state the tracker still holds.
	flushHeld := func(at time.Time) error {
		held := tracker.pending()
		if len(held) == 0 {
			return nil
		}
		return emitPacketBucketWithSource(ctx, opts.Output, opts.Sink, packetMode, opts.SensorID, opts.Interface, opts.CollectorInstanceID, packetSource, opts.CaptureScope, at, held)
	}
	bucket := time.Now().UTC().Truncate(opts.Bucket)
	ticker := time.NewTicker(opts.Bucket)
	defer ticker.Stop()
	buffer := make([]byte, 65536+4)
	control := make([]byte, syscall.CmsgSpace(20))
	recvFrame := func(fd int) ([]byte, error) {
		if handshakeCaptureV2 {
			return receiveTaggedHandshake(fd, buffer, control)
		}
		n, _, recvErr := syscall.Recvfrom(fd, buffer[4:], 0)
		if recvErr != nil {
			return nil, recvErr
		}
		return buffer[4 : 4+n], nil
	}
	for {
		// 饱和镜像口上可能始终有待读帧；通过单轮上限 + 跨网卡轮转保证每张网卡和定时刷盘均不被饿死。
		processed, recvErr := sockets.drain(4096, recvFrame, func(frame []byte) {
			state.addFrame(frame, opts.CaptureScope)
		})
		if recvErr != nil {
			return recvErr
		}
		processed += continuation.drain(state, buffer, control)
		select {
		case <-ctx.Done():
			if state.droppedPacketKeys > 0 {
				log.Printf("device signal bucket reached key limit; dropped_new_keys=%d limit=%d", state.droppedPacketKeys, maxPacketBucketKeys)
			}
			if err := flushPackets(bucket, state.packets); err != nil {
				return err
			}
			if err := flushHeld(bucket); err != nil {
				return err
			}
			return flushControls(bucket, state.controls)
		case now := <-ticker.C:
			if state.droppedPacketKeys > 0 {
				log.Printf("device signal bucket reached key limit; dropped_new_keys=%d limit=%d", state.droppedPacketKeys, maxPacketBucketKeys)
			}
			if err := flushPackets(bucket, state.packets); err != nil {
				return err
			}
			if err := flushControls(bucket, state.controls); err != nil {
				return err
			}
			state.packets = map[packetBucketKey]int{}
			state.controls = map[string]controlSignal{}
			state.droppedPacketKeys = 0
			state.resetHandshakes()
			state.controlParseFailures = 0
			state.controlKeyDrops = 0
			state.ieee1905 = ieee1905CaptureStats{}
			state.apPrefilter = apPrefilterStats{}
			if opts.ConfirmedAPs != nil && !opts.DisableAPPrefilter {
				state.apPrefilterCache.refreshConfirmed(opts.ConfirmedAPs())
			}
			bucket = now.UTC().Truncate(opts.Bucket)
		default:
			if processed == 0 {
				select {
				case <-ctx.Done():
					if state.droppedPacketKeys > 0 {
						log.Printf("device signal bucket reached key limit; dropped_new_keys=%d limit=%d", state.droppedPacketKeys, maxPacketBucketKeys)
					}
					if err := flushPackets(bucket, state.packets); err != nil {
						return err
					}
					if err := flushHeld(bucket); err != nil {
						return err
					}
					return flushControls(bucket, state.controls)
				case now := <-ticker.C:
					if state.droppedPacketKeys > 0 {
						log.Printf("device signal bucket reached key limit; dropped_new_keys=%d limit=%d", state.droppedPacketKeys, maxPacketBucketKeys)
					}
					if err := flushPackets(bucket, state.packets); err != nil {
						return err
					}
					if err := flushControls(bucket, state.controls); err != nil {
						return err
					}
					state.packets = map[packetBucketKey]int{}
					state.controls = map[string]controlSignal{}
					state.droppedPacketKeys = 0
					state.resetHandshakes()
					state.controlParseFailures = 0
					state.controlKeyDrops = 0
					state.ieee1905 = ieee1905CaptureStats{}
					state.apPrefilter = apPrefilterStats{}
					if opts.ConfirmedAPs != nil && !opts.DisableAPPrefilter {
						state.apPrefilterCache.refreshConfirmed(opts.ConfirmedAPs())
					}
					bucket = now.UTC().Truncate(opts.Bucket)
				default:
					if err := sockets.wait(20); err != nil {
						return err
					}
				}
			}
		}
	}
}

type captureSocket struct {
	name    string
	ifindex int
	fd      int
}

// captureSocketSet 统一管理单网卡或多网卡的 AF_PACKET 套接字，支持跨网卡公平轮转收包与内核统计汇总。
type captureSocketSet struct {
	sockets []captureSocket
	pollFds []unix.PollFd
	next    int
}

func openCaptureSockets(ifaceNames []string, opts Options, handshakeCaptureV2 bool) (*captureSocketSet, time.Time, error) {
	if len(ifaceNames) == 0 {
		return nil, time.Time{}, fmt.Errorf("at least one capture interface is required")
	}
	requestedBuffer := captureReceiveBufferPerInterface(len(ifaceNames), opts.RouterProtocolsOnly)
	set := &captureSocketSet{
		sockets: make([]captureSocket, 0, len(ifaceNames)),
		pollFds: make([]unix.PollFd, 0, len(ifaceNames)),
	}
	var bindStarted time.Time
	for _, name := range ifaceNames {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			set.close()
			return nil, time.Time{}, fmt.Errorf("resolve capture interface %s: %w", name, err)
		}
		// 零协议 AF_PACKET 套接字在 Bind 之前不会开始收包，先完成缓冲区与 BPF 挂载再绑定网卡。
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
		if err != nil {
			set.close()
			return nil, time.Time{}, fmt.Errorf("open AF_PACKET socket (%s): %w", name, err)
		}
		effectiveBuffer, err := setCaptureReceiveBuffer(fd, requestedBuffer)
		if err != nil {
			_ = syscall.Close(fd)
			set.close()
			return nil, time.Time{}, fmt.Errorf("configure receive buffer (%s): %w", name, err)
		}
		log.Printf("device signal receive buffer: interface=%s requested=%d effective=%d router_protocols_only=%t", name, requestedBuffer, effectiveBuffer, opts.RouterProtocolsOnly)
		if handshakeCaptureV2 {
			if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
				_ = syscall.Close(fd)
				set.close()
				return nil, time.Time{}, fmt.Errorf("enable VLAN capture metadata (%s): %w", name, err)
			}
		}
		if opts.HandshakeOnly {
			if err := attachHandshakeFilter(fd, handshakeCaptureV2); err != nil {
				_ = syscall.Close(fd)
				set.close()
				return nil, time.Time{}, fmt.Errorf("attach handshake BPF (%s): %w", name, err)
			}
		} else if opts.RouterProtocolsOnly {
			if err := attachRouterProtocolFilter(fd); err != nil {
				_ = syscall.Close(fd)
				set.close()
				return nil, time.Time{}, fmt.Errorf("attach router protocol BPF (%s): %w", name, err)
			}
		} else if opts.SharedSignalsOnly {
			if err := attachSharedSignalFilter(fd); err != nil {
				_ = syscall.Close(fd)
				set.close()
				return nil, time.Time{}, fmt.Errorf("attach shared signal BPF (%s): %w", name, err)
			}
		}
		if bindStarted.IsZero() {
			bindStarted = time.Now().UTC()
		}
		if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(0x0003), Ifindex: iface.Index}); err != nil {
			_ = syscall.Close(fd)
			set.close()
			return nil, time.Time{}, fmt.Errorf("bind %s: %w", name, err)
		}
		_ = syscall.SetNonblock(fd, true)
		set.sockets = append(set.sockets, captureSocket{name: name, ifindex: iface.Index, fd: fd})
		set.pollFds = append(set.pollFds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
	}
	return set, bindStarted, nil
}

func (s *captureSocketSet) close() {
	if s == nil {
		return
	}
	for _, sock := range s.sockets {
		_ = syscall.Close(sock.fd)
	}
	s.sockets = nil
	s.pollFds = nil
}

func (s *captureSocketSet) ifindexes() []int {
	if s == nil || len(s.sockets) == 0 {
		return nil
	}
	out := make([]int, len(s.sockets))
	for i, sock := range s.sockets {
		out[i] = sock.ifindex
	}
	return out
}

func (s *captureSocketSet) stats() (uint64, uint64, bool) {
	if s == nil || len(s.sockets) == 0 {
		return 0, 0, false
	}
	var received, dropped uint64
	known := true
	for _, sock := range s.sockets {
		p, d, ok := packetCaptureStats(sock.fd)
		if !ok {
			known = false
			continue
		}
		received += uint64(p)
		dropped += uint64(d)
	}
	return received, dropped, known
}

func (s *captureSocketSet) wait(timeoutMs int) error {
	if s == nil || len(s.pollFds) == 0 {
		return nil
	}
	for i := range s.pollFds {
		s.pollFds[i].Revents = 0
	}
	_, err := unix.Poll(s.pollFds, timeoutMs)
	if err == syscall.EINTR {
		return nil
	}
	return err
}

// drain 按轮转顺序公平排空各网卡套接字，最多处理 limit 帧，防止单张繁忙网卡饿死其余网卡。
func (s *captureSocketSet) drain(limit int, recv func(fd int) ([]byte, error), onFrame func([]byte)) (int, error) {
	if s == nil || len(s.sockets) == 0 || limit <= 0 {
		return 0, nil
	}
	n := len(s.sockets)
	if n == 1 {
		processed := 0
		fd := s.sockets[0].fd
		for processed < limit {
			frame, err := recv(fd)
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
				break
			}
			if err != nil {
				return processed, err
			}
			processed++
			if len(frame) > 0 {
				onFrame(frame)
			}
		}
		return processed, nil
	}
	perSocketQuota := limit / n
	if perSocketQuota < 1 {
		perSocketQuota = 1
	}
	processed := 0
	for i := 0; i < n && processed < limit; i++ {
		idx := (s.next + i) % n
		fd := s.sockets[idx].fd
		socketRead := 0
		for socketRead < perSocketQuota && processed < limit {
			frame, err := recv(fd)
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
				break
			}
			if err != nil {
				return processed, err
			}
			socketRead++
			processed++
			if len(frame) > 0 {
				onFrame(frame)
			}
		}
	}
	s.next = (s.next + 1) % n
	return processed, nil
}

func setCaptureReceiveBuffer(fd, requested int) (int, error) {
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, requested); err != nil {
		return 0, fmt.Errorf("set capture receive buffer: %w", err)
	}
	effective, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	if err != nil {
		return 0, fmt.Errorf("read capture receive buffer: %w", err)
	}
	return effective, nil
}

func htons(value uint16) uint16 { return value<<8 | value>>8 }

// PACKET_STATISTICS reports packets and drops for the same interval, then
// resets both counters. Keep one read per bucket so the denominator matches
// the drop count shown for this source.
func packetCaptureStats(fd int) (uint32, uint32, bool) {
	var stats struct{ Packets, Drops uint32 }
	length := uint32(unsafe.Sizeof(stats))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_PACKET, syscall.PACKET_STATISTICS, uintptr(unsafe.Pointer(&stats)), uintptr(unsafe.Pointer(&length)), 0)
	return stats.Packets, stats.Drops, errno == 0 && length >= 8
}

// The NIC may strip the outer 802.1Q/802.1ad header before AF_PACKET sees
// the frame. Restore that header in the four reserved bytes, retaining the
// original capture prefix without moving the payload.
func receiveTaggedHandshake(fd int, buf, control []byte) ([]byte, error) {
	n, oob, flags, _, err := syscall.Recvmsg(fd, buf[4:], control, 0)
	if err != nil {
		return nil, err
	}
	if flags&syscall.MSG_CTRUNC != 0 {
		return nil, nil
	}
	return restoreHandshakeVLAN(buf, n, control[:oob])
}

func restoreHandshakeVLAN(buf []byte, n int, control []byte) ([]byte, error) {
	messages, err := syscall.ParseSocketControlMessage(control)
	if err != nil {
		return nil, err
	}
	for _, message := range messages {
		if message.Header.Level == unix.SOL_PACKET && message.Header.Type == unix.PACKET_AUXDATA && len(message.Data) >= 20 {
			data := message.Data
			status := binary.NativeEndian.Uint32(data)
			if status&unix.TP_STATUS_VLAN_VALID != 0 && n >= 14 {
				tpid := uint16(0x8100)
				if status&unix.TP_STATUS_VLAN_TPID_VALID != 0 {
					tpid = binary.NativeEndian.Uint16(data[18:20])
				}
				copy(buf[:12], buf[4:16])
				binary.BigEndian.PutUint16(buf[12:14], tpid)
				binary.BigEndian.PutUint16(buf[14:16], binary.NativeEndian.Uint16(data[16:18]))
				return buf[:n+4], nil
			}
		}
	}
	return buf[4 : 4+n], nil
}
