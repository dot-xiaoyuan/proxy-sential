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
			(opts.CaptureScope.InterfaceName != "" && opts.CaptureScope.InterfaceName != opts.Interface) ||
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
		return runFlowSYN(ctx, opts)
	}
	priorityCIDRs, err := parseHandshakePriorityCIDRs(os.Getenv("PROXY_SENTINEL_HANDSHAKE_PRIORITY_CIDRS"))
	if err != nil {
		return err
	}
	if len(priorityCIDRs) > 0 && !opts.HandshakeOnly {
		return fmt.Errorf("handshake priority CIDRs require handshake-only capture")
	}
	var routerPrevious sharedaccess.CoverageV2
	var routerPreviousKnown bool
	var routerPriorErr error
	if opts.RouterProtocolsOnly && opts.Output != "" {
		// Complete the durable tail lookup before opening the packet socket,
		// so a slow sync or an extended scan cannot fill the new socket.
		routerPrevious, routerPreviousKnown, routerPriorErr = lastPersistedCaptureCoverage(opts.Output, opts.SensorID, opts.CollectorInstanceID)
		if errors.Is(routerPriorErr, errCaptureOutputIncomplete) {
			return routerPriorErr
		}
	}
	iface, err := net.InterfaceByName(opts.Interface)
	if err != nil {
		return err
	}
	// A zero-protocol packet socket receives nothing until Bind activates the
	// selected interface and ETH_P_ALL. Configure its buffer and BPF first.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		return fmt.Errorf("open AF_PACKET socket: %w", err)
	}
	defer syscall.Close(fd)
	// Router protocol buckets have a bounded asynchronous writer, but the
	// socket still needs room for bursts and writer backpressure.
	// Linux clamps this request to net.core.rmem_max on each host and reports a
	// doubled effective size. Keep the other capture modes at the prior bound.
	requestedBuffer := 32 << 20
	if opts.RouterProtocolsOnly {
		requestedBuffer = 128 << 20
	}
	effectiveBuffer, err := setCaptureReceiveBuffer(fd, requestedBuffer)
	if err != nil {
		return err
	}
	log.Printf("device signal receive buffer: requested=%d effective=%d router_protocols_only=%t", requestedBuffer, effectiveBuffer, opts.RouterProtocolsOnly)
	handshakeCaptureV2 := opts.HandshakeOnly && os.Getenv("PROXY_SENTINEL_HANDSHAKE_CAPTURE_V2") == "true"
	if handshakeCaptureV2 {
		if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
			return fmt.Errorf("enable VLAN capture metadata: %w", err)
		}
	}
	if opts.HandshakeOnly {
		if err := attachHandshakeFilter(fd, handshakeCaptureV2); err != nil {
			return fmt.Errorf("attach handshake BPF: %w", err)
		}
	} else if opts.RouterProtocolsOnly {
		if err := attachRouterProtocolFilter(fd); err != nil {
			return fmt.Errorf("attach router protocol BPF: %w", err)
		}
	} else if opts.SharedSignalsOnly {
		if err := attachSharedSignalFilter(fd); err != nil {
			return fmt.Errorf("attach shared signal BPF: %w", err)
		}
	}
	// Attach the filter before binding. Otherwise an unrestricted mirror burst
	// can fill the socket during startup before the collector begins reading.
	bindStarted := time.Now().UTC()
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(0x0003), Ifindex: iface.Index}); err != nil {
		return fmt.Errorf("bind %s: %w", opts.Interface, err)
	}
	_ = syscall.SetNonblock(fd, true)
	if opts.RouterProtocolsOnly {
		return runRouterCaptureLoop(ctx, opts, fd, bindStarted, routerPrevious, routerPreviousKnown, routerPriorErr)
	}
	state := newCaptureBucket()
	state.handshakeEnabled = opts.HandshakeOnly
	state.handshakeCaptureV2 = handshakeCaptureV2
	var routerSnapshot RouterSamplingSnapshot
	var continuation continuationCapture
	defer continuation.close()
	startHandshakeBucket := func() {
		if opts.AuthenticatedRouters != nil {
			routerSnapshot = opts.AuthenticatedRouters()
			state.authenticatedRouters = routerSnapshot.Keys
			continuation.refresh(iface.Index, routerSnapshot.Keys)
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
			received, drops, known := packetCaptureStats(fd)
			coverage := sharedaccess.CoverageV2{SchemaVersion: "capture-coverage/v2", From: coverageFrom, To: end, KernelStatsKnown: known, Received: uint64(received), Dropped: uint64(drops), KeyDrops: state.droppedPacketKeys, ParseUnknown: state.handshakeParseFailures, Stopped: ctx.Err() != nil}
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
			received, drops, known := packetCaptureStats(fd)
			coverage := sharedaccess.CoverageV2{SchemaVersion: "capture-coverage/v2", From: coverageFrom, To: end, KernelStatsKnown: known, Received: uint64(received), Dropped: uint64(drops), ParseUnknown: state.controlParseFailures, KeyDrops: state.controlKeyDrops, Stopped: ctx.Err() != nil}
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
			if err := emitCaptureCoverageDocument(ctx, opts.Output, opts.Sink, packetMode, opts.SensorID, opts.Interface, opts.CollectorInstanceID, "packet-sidecar", opts.CaptureScope, captureCoverageDocument{CoverageV2: coverage, IEEE1905: &state.ieee1905}); err != nil {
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
	for {
		processed := 0
		// A saturated mirror interface may always have another frame ready.
		// Bound each receive burst so the bucket ticker cannot be starved and
		// observations do not grow in memory indefinitely.
		for processed < 4096 {
			var frame []byte
			var recvErr error
			if handshakeCaptureV2 {
				frame, recvErr = receiveTaggedHandshake(fd, buffer, control)
			} else {
				var n int
				n, _, recvErr = syscall.Recvfrom(fd, buffer[4:], 0)
				if recvErr == nil {
					frame = buffer[4 : 4+n]
				}
			}
			if recvErr == syscall.EAGAIN || recvErr == syscall.EWOULDBLOCK {
				break
			}
			if recvErr != nil {
				return recvErr
			}
			processed++
			state.addFrame(frame, opts.CaptureScope)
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
					bucket = now.UTC().Truncate(opts.Bucket)
				case <-time.After(20 * time.Millisecond):
				}
			}
		}
	}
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
