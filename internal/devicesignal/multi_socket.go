package devicesignal

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/normalized"
)

// CaptureMode 描述多 socket 单进程采集模式下的一种独立内核 BPF 采集子链路。
type CaptureMode string

const (
	ModeRouterProtocols CaptureMode = "router"
	ModeSharedSignals   CaptureMode = "shared"
	ModeHandshake       CaptureMode = "handshake"
	ModeFlowSYN         CaptureMode = "flow-syn"
)

// DefaultMultiSocketModes 对应原先 4 个独立 systemd 抓包进程承担的全部采集链路。
var DefaultMultiSocketModes = []CaptureMode{
	ModeRouterProtocols,
	ModeSharedSignals,
	ModeHandshake,
	ModeFlowSYN,
}

// MultiSocketOptions 定义单进程多 socket 统一采集模式的运行参数。
// 每个模式仍保有独立的 AF_PACKET socket 与内核 BPF 过滤器，同时共享同一进程生命周期、
// capture scope 与可选的认证路由器优先采样快照，显著降低多进程维护和 RSS 重复开销。
type MultiSocketOptions struct {
	Base            Options
	OutputDir       string
	Modes           []CaptureMode
	BucketOverrides map[CaptureMode]time.Duration
	ScopeOverrides  map[CaptureMode]*normalized.CaptureScope
	OutputOverrides map[CaptureMode]string
	Sink            EventSink
}

// ParseCaptureModes 解析逗号分隔的采集模式列表（支持简称与全称）并去重。
func ParseCaptureModes(raw string) ([]CaptureMode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		out := make([]CaptureMode, len(DefaultMultiSocketModes))
		copy(out, DefaultMultiSocketModes)
		return out, nil
	}
	seen := make(map[CaptureMode]struct{})
	out := make([]CaptureMode, 0, 4)
	for _, token := range strings.Split(trimmed, ",") {
		mode, err := normalizeCaptureMode(token)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[mode]; dup {
			continue
		}
		seen[mode] = struct{}{}
		out = append(out, mode)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one capture mode is required")
	}
	return out, nil
}

// ParseModeBuckets 解析形如 "router=5s,shared=60s,handshake=30s,flow-syn=30s" 的按模式窗口配置。
func ParseModeBuckets(raw string) (map[CaptureMode]time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	out := make(map[CaptureMode]time.Duration)
	for _, entry := range strings.Split(trimmed, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("invalid mode-buckets entry %q: expected <mode>=<duration>", entry)
		}
		mode, err := normalizeCaptureMode(k)
		if err != nil {
			return nil, err
		}
		dur, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil || dur <= 0 {
			return nil, fmt.Errorf("invalid bucket duration for mode %q: %q", mode, v)
		}
		out[mode] = dur
	}
	return out, nil
}

func normalizeCaptureMode(token string) (CaptureMode, error) {
	switch strings.ToLower(strings.TrimSpace(token)) {
	case "router", "router-protocols", "router_protocols":
		return ModeRouterProtocols, nil
	case "shared", "shared-signals", "shared_signals":
		return ModeSharedSignals, nil
	case "handshake":
		return ModeHandshake, nil
	case "flow-syn", "flow_syn", "flowsyn":
		return ModeFlowSYN, nil
	default:
		return "", fmt.Errorf("unsupported capture mode %q (allowed: router, shared, handshake, flow-syn)", token)
	}
}

func defaultFilenameForMode(mode CaptureMode) (string, error) {
	switch mode {
	case ModeRouterProtocols:
		return "ttl.jsonl", nil
	case ModeSharedSignals:
		return "shared.jsonl", nil
	case ModeHandshake:
		return "handshake.jsonl", nil
	case ModeFlowSYN:
		return "flow-syn.jsonl", nil
	default:
		return "", fmt.Errorf("unsupported capture mode %q", mode)
	}
}

// BuildMultiSocketPlans 将统一配置展开为每个子 socket 独立的 Options。
func BuildMultiSocketPlans(opts MultiSocketOptions) ([]Options, error) {
	canonicalIface, _, err := ResolveInterfaces(opts.Base.Interface)
	if err != nil {
		return nil, fmt.Errorf("interface is required for multi-socket capture: %w", err)
	}
	opts.Base.Interface = canonicalIface
	outDir := strings.TrimSpace(opts.OutputDir)
	sink := opts.Sink
	if sink == nil {
		sink = opts.Base.Sink
	}
	if outDir == "" && sink == nil {
		return nil, fmt.Errorf("output-dir or memory sink is required for multi-socket capture")
	}
	modes := opts.Modes
	if len(modes) == 0 {
		modes = DefaultMultiSocketModes
	}
	plans := make([]Options, 0, len(modes))
	seen := make(map[CaptureMode]struct{}, len(modes))
	for _, mode := range modes {
		if _, dup := seen[mode]; dup {
			continue
		}
		seen[mode] = struct{}{}
		filename, err := defaultFilenameForMode(mode)
		if err != nil {
			return nil, err
		}
		child := opts.Base
		if override, ok := opts.OutputOverrides[mode]; ok && strings.TrimSpace(override) != "" {
			child.Output = strings.TrimSpace(override)
		} else if outDir != "" {
			child.Output = filepath.Join(outDir, filename)
		} else {
			child.Output = ""
		}
		if scopeOverride, ok := opts.ScopeOverrides[mode]; ok && scopeOverride != nil {
			child.CaptureScope = scopeOverride
			if scopeOverride.CollectorInstanceID != "" {
				child.CollectorInstanceID = scopeOverride.CollectorInstanceID
			}
		}
		child.Sink = sink
		child.RouterProtocolsOnly = mode == ModeRouterProtocols
		child.SharedSignalsOnly = mode == ModeSharedSignals
		child.HandshakeOnly = mode == ModeHandshake
		child.FlowSYNOnly = mode == ModeFlowSYN
		if d, ok := opts.BucketOverrides[mode]; ok && d > 0 {
			child.Bucket = d
		}
		if mode != ModeHandshake {
			child.AuthenticatedRouters = nil
		}
		plans = append(plans, child)
	}
	if len(plans) == 0 {
		return nil, fmt.Errorf("no capture modes configured")
	}
	return plans, nil
}

// RunMultiSocket 在单个进程中并发调度多个隔离 BPF socket 采集器。
// 任一子模式异常失败时立即取消其余子模式并等待全部优雅退出。
func optionsModeName(opts Options) string {
	switch {
	case opts.FlowSYNOnly:
		return string(ModeFlowSYN)
	case opts.HandshakeOnly:
		return string(ModeHandshake)
	case opts.SharedSignalsOnly:
		return string(ModeSharedSignals)
	case opts.RouterProtocolsOnly:
		return string(ModeRouterProtocols)
	default:
		return "default"
	}
}

func RunMultiSocket(ctx context.Context, opts MultiSocketOptions, runner func(context.Context, Options) error) error {
	plans, err := BuildMultiSocketPlans(opts)
	if err != nil {
		return err
	}
	if runner == nil {
		runner = Run
	}
	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for _, plan := range plans {
		plan := plan
		wg.Add(1)
		go func() {
			defer wg.Done()
			runErr := runner(childCtx, plan)
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				mu.Lock()
				if firstErr == nil {
					outputName := filepath.Base(plan.Output)
					if plan.Output == "" {
						outputName = "memory"
					}
					firstErr = fmt.Errorf("mode=%s output=%s: %w", optionsModeName(plan), outputName, runErr)
				}
				mu.Unlock()
				cancel()
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return nil
}
