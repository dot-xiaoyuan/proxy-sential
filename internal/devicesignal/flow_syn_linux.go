//go:build linux

package devicesignal

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"time"

	"proxy-sentinel/internal/sharedaccess"
)

// 184 校园网高峰期并发在线终端 1.6 万~2 万台，单 30 秒分桶唯一 (src_ip, dst_port) 键
// 峰值约 1.3 万、10 分钟跟踪键峰值超 5 万；扩大有界上限（内存仍严格受控约 20–25 MB）以消除持续丢键。
const maxFlowSYNBucketKeys = 50000
const maxTrackedFlowSYNKeys = 200000

// runFlowSYN has its own socket set and source file. It never changes the router
// protocol or handshake collectors and never reads application payload.
// 多网卡模式下所有物理网卡的 SYN / SYN-ACK 共享同一 matcher 与去重桶，支持上下行非对称分光。
func runFlowSYN(ctx context.Context, opts Options, ifaceNames []string) error {
	rings, err := newFlowRingSet(ifaceNames)
	if err != nil {
		return err
	}
	defer rings.close()
	log.Printf("flow SYN capture active: interfaces=%v blocks_per_interface=%d", ifaceNames, flowRingBlocksPerInterface(len(ifaceNames)))
	tracker := newStateChangeTracker[flowSYNKey](10 * time.Minute)
	tracker.limit = maxTrackedFlowSYNKeys
	responseTracker := newStateChangeTracker[flowSYNKey](10 * time.Minute)
	responseTracker.limit = maxTrackedFlowSYNKeys
	matcher := newFlowSYNMatcher(maxTrackedFlowSYNKeys)
	values := make(map[flowSYNKey]int)
	responses := make(map[flowSYNKey]int)
	coverageFrom := time.Now().UTC()
	bucket := coverageFrom
	var attemptDrops, responseDrops, parseUnknown, ringBlockErrors int
	var firstRingBlockError error
	flush := func(stopped bool) error {
		at := time.Now().UTC()
		if !at.Before(opts.CaptureScope.ValidUntil) {
			return fmt.Errorf("flow SYN capture scope expired before bucket flush")
		}
		bucket = at
		selected := tracker.filter(bucket, values)
		selectedResponses := responseTracker.filter(bucket, responses)
		if err := emitFlowSYNBucket(ctx, opts.Output, opts.Sink, opts.SensorID, opts.Interface, opts.CollectorInstanceID, opts.CaptureScope, bucket, selected, selectedResponses); err != nil {
			return err
		}
		matcher.prune(at)
		received, dropped, freezes, known := rings.stats()
		coverage := sharedaccess.CoverageV2{
			SchemaVersion: "capture-coverage/v2", From: coverageFrom, To: at,
			KernelStatsKnown: known, Received: received, Dropped: dropped, QueueFreezes: freezes, KeyDrops: attemptDrops + responseDrops + tracker.dropped + responseTracker.dropped + matcher.dropped,
			ParseUnknown: parseUnknown, Stopped: stopped,
		}
		if err := emitCaptureCoverageDocument(ctx, opts.Output, opts.Sink, ModeFlowSYN, opts.SensorID, opts.Interface, opts.CollectorInstanceID, "flow-syn-sidecar", opts.CaptureScope, captureCoverageDocument{CoverageV2: coverage}); err != nil {
			return err
		}
		if coverage.KeyDrops > 0 || coverage.Dropped > 0 || coverage.QueueFreezes > 0 || ringBlockErrors > 0 {
			log.Printf("flow SYN capture incomplete: source=%s received=%d key_drops=%d kernel_drops=%d queue_freezes=%d attempt_bucket_drops=%d response_bucket_drops=%d attempt_tracker_drops=%d response_tracker_drops=%d matcher_drops=%d invalid_ring_blocks=%d first_ring_error=%v", opts.Output, coverage.Received, coverage.KeyDrops, coverage.Dropped, coverage.QueueFreezes, attemptDrops, responseDrops, tracker.dropped, responseTracker.dropped, matcher.dropped, ringBlockErrors, firstRingBlockError)
		}
		values = make(map[flowSYNKey]int)
		responses = make(map[flowSYNKey]int)
		coverageFrom = at
		bucket = at
		attemptDrops, responseDrops, parseUnknown, ringBlockErrors = 0, 0, 0, 0
		tracker.dropped, responseTracker.dropped, matcher.dropped = 0, 0, 0
		firstRingBlockError = nil
		return nil
	}
	ticker := time.NewTicker(opts.Bucket)
	defer ticker.Stop()
	consume := func(frame []byte) {
		observation, ok := parseFlowSYNFrame(frame)
		if !ok {
			parseUnknown++
			return
		}
		at := time.Now().UTC()
		if observation.Response {
			key, matched := matcher.matchResponse(observation, at)
			if !matched {
				return
			}
			if _, found := responses[key]; !found && len(responses) >= maxFlowSYNBucketKeys {
				responseDrops++
				return
			}
			responses[key]++
			return
		}
		if !flowSourceAllowed(observation.SourceIP, opts.SourceCIDRs) {
			return
		}
		key := flowSYNKey{SourceIP: observation.SourceIP, DestinationPort: observation.DestinationPort}
		if _, found := values[key]; !found && len(values) >= maxFlowSYNBucketKeys {
			attemptDrops++
			return
		}
		if !matcher.recordInitial(observation, at) {
			// Retain the attempt but record that response correlation was incomplete.
			// The matcher capacity drop appears in the next coverage record.
		}
		values[key]++
	}
	for {
		processed := 0
		for processed < 8 {
			ready, readErr := rings.readReady(consume)
			if readErr != nil {
				// readReady returns every inspected block to the kernel.
				// Record a coverage gap and keep processing later blocks.
				parseUnknown++
				ringBlockErrors++
				if firstRingBlockError == nil {
					firstRingBlockError = readErr
				}
			}
			if !ready {
				break
			}
			processed++
		}
		select {
		case <-ctx.Done():
			return flush(true)
		case <-ticker.C:
			if err := flush(false); err != nil {
				return err
			}
		default:
			if processed == 0 {
				select {
				case <-ctx.Done():
					return flush(true)
				case <-ticker.C:
					if err := flush(false); err != nil {
						return err
					}
				default:
					if err := rings.wait(); err != nil {
						return err
					}
				}
			}
		}
	}
}

func flowSourceAllowed(source netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(source.Unmap()) {
			return true
		}
	}
	return false
}
