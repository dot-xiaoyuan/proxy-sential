package devicesignal

import (
	"fmt"

	"proxy-sentinel/internal/normalized"
)

// ResolveInterfaces 解析单个或逗号分隔的多网卡采集配置，返回规范化逻辑名称及去重排序后的物理网卡列表。
func ResolveInterfaces(raw string) (string, []string, error) {
	canonical, list, err := normalized.CanonicalCaptureInterface(raw)
	if err != nil {
		return "", nil, fmt.Errorf("invalid capture interface %q: %w", raw, err)
	}
	return canonical, list, nil
}

// flowRingBlocksPerInterface 为多网卡 TPACKET_V3 接收环计算每网卡有界块数（每块 1 MiB）。
// 单网卡保持历史 64 MiB；多网卡时总环内存控制在约 128 MiB 以内，同时保证每口不少于 16 MiB。
func flowRingBlocksPerInterface(ifaceCount int) int {
	if ifaceCount <= 1 {
		return 64
	}
	if ifaceCount == 2 {
		return 64
	}
	perIface := 128 / ifaceCount
	if perIface < 16 {
		return 16
	}
	return perIface
}

// captureReceiveBufferPerInterface 为多网卡 AF_PACKET 套接字计算每网卡有界 SO_RCVBUF 申请字节数。
// 单网卡保持历史配置（路由器协议模式 128 MiB、其余模式 32 MiB）；多网卡时按总预算均摊且不低于 16 MiB。
func captureReceiveBufferPerInterface(ifaceCount int, routerProtocolsOnly bool) int {
	base := 32 << 20
	totalBudget := 64 << 20
	if routerProtocolsOnly {
		base = 128 << 20
		totalBudget = 256 << 20
	}
	if ifaceCount <= 1 {
		return base
	}
	perIface := totalBudget / ifaceCount
	if perIface > base {
		perIface = base
	}
	const minPerIface = 16 << 20
	if perIface < minPerIface {
		return minPerIface
	}
	return perIface
}
