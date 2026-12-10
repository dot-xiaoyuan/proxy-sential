package devicesignal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/sharedaccess"
	"time"
)

// Diagnostics are serialized once per heartbeat. Per-device coverage proofs
// consumed by policy retain their original shape.
type captureCoverageDocument struct {
	sharedaccess.CoverageV2
	TLSReassembly  *helloReassemblyStats   `json:"priority_tls_reassembly,omitempty"`
	IEEE1905       *ieee1905CaptureStats   `json:"ieee1905,omitempty"`
	RouterSampling *routerSamplingCoverage `json:"authenticated_router_sampling,omitempty"`
	APPrefilter    *apPrefilterStats       `json:"ap_prefilter,omitempty"`
}

func writeCaptureCoverage(path, sensor, iface, instance, source string, scope *normalized.CaptureScope, coverage sharedaccess.CoverageV2) error {
	return emitCaptureCoverageDocument(context.Background(), path, nil, ModeFlowSYN, sensor, iface, instance, source, scope, captureCoverageDocument{CoverageV2: coverage})
}

func writeCaptureCoverageDocument(path, sensor, iface, instance, source string, scope *normalized.CaptureScope, document captureCoverageDocument) error {
	return emitCaptureCoverageDocument(context.Background(), path, nil, ModeRouterProtocols, sensor, iface, instance, source, scope, document)
}

func emitCaptureCoverageDocument(ctx context.Context, path string, sink EventSink, mode CaptureMode, sensor, iface, instance, source string, scope *normalized.CaptureScope, document captureCoverageDocument) error {
	sum := sha256.Sum256([]byte(source + "/" + sensor + "/" + instance + "/" + document.From.Format(time.RFC3339Nano)))
	event := scope.Apply(normalized.Event{SchemaVersion: "v1", EventID: "coverage-" + hex.EncodeToString(sum[:16]), Source: source, SourceEventType: "capture_coverage", Type: "device", Timestamp: document.To.Format(time.RFC3339Nano), Observer: map[string]any{"sensor_id": sensor, "interface": iface, "collector_instance_id": instance}, Subject: map[string]any{}, Payload: map[string]any{"capture_coverage": document}})
	return emitSignalEvents(ctx, path, sink, mode, sensor, document.To, []normalized.Event{event})
}
