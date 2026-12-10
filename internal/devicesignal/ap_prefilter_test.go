package devicesignal

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/normalized"
)

func buildTestLLDPFrame(srcMAC [6]byte, sysName, sysDesc string, capabilities uint16, mgmtIP [4]byte) []byte {
	frame := make([]byte, 0, 128)
	frame = append(frame, 0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e)
	frame = append(frame, srcMAC[:]...)
	frame = append(frame, 0x88, 0xcc)
	appendTLV := func(kind int, val []byte) {
		hdr := uint16(kind<<9) | uint16(len(val)&0x01ff)
		frame = append(frame, byte(hdr>>8), byte(hdr))
		frame = append(frame, val...)
	}
	appendTLV(1, append([]byte{4}, srcMAC[:]...))
	appendTLV(2, []byte{5, 'e', 't', 'h', '0'})
	appendTLV(3, []byte{0, 120})
	if sysName != "" {
		appendTLV(5, []byte(sysName))
	}
	if sysDesc != "" {
		appendTLV(6, []byte(sysDesc))
	}
	if capabilities != 0 {
		capVal := []byte{0, byte(capabilities), byte(capabilities >> 8), 0}
		binary.BigEndian.PutUint16(capVal[0:2], capabilities)
		binary.BigEndian.PutUint16(capVal[2:4], capabilities)
		appendTLV(7, capVal)
	}
	if mgmtIP != [4]byte{} {
		appendTLV(8, []byte{5, 1, mgmtIP[0], mgmtIP[1], mgmtIP[2], mgmtIP[3], 2, 0, 0, 0, 1, 0})
	}
	frame = append(frame, 0x00, 0x00)
	return frame
}

func buildTestIPv4TCPFrame(srcMAC [6]byte, srcIP, dstIP [4]byte, ttl uint8) []byte {
	frame := make([]byte, 14+20+20)
	copy(frame[:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	frame[14] = 0x45
	binary.BigEndian.PutUint16(frame[16:18], 40)
	frame[22] = ttl
	frame[23] = 6
	copy(frame[26:30], srcIP[:])
	copy(frame[30:34], dstIP[:])
	binary.BigEndian.PutUint16(frame[34:36], 51234)
	binary.BigEndian.PutUint16(frame[36:38], 443)
	frame[46] = 0x50
	frame[47] = 0x02
	return frame
}

func buildTestSSDPFrame(srcMAC [6]byte, srcIP [4]byte, body string) []byte {
	ipLen := 20 + 8 + len(body)
	frame := make([]byte, 14+ipLen)
	copy(frame[:6], []byte{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa})
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	frame[14] = 0x45
	binary.BigEndian.PutUint16(frame[16:18], uint16(ipLen))
	frame[22] = 64
	frame[23] = 17
	copy(frame[26:30], srcIP[:])
	copy(frame[30:34], []byte{239, 255, 255, 250})
	binary.BigEndian.PutUint16(frame[34:36], 1900)
	binary.BigEndian.PutUint16(frame[36:38], 1900)
	binary.BigEndian.PutUint16(frame[38:40], uint16(8+len(body)))
	copy(frame[42:], []byte(body))
	return frame
}

// TestAPPrefilterMarksAnchorAndDropsRedundantTraffic 验证明确 AP 保留唯一标记锚点、后续冗余控制/TTL 报文前置过滤，且不误拦终端与路由设备。
func TestAPPrefilterMarksAnchorAndDropsRedundantTraffic(t *testing.T) {
	apMAC := [6]byte{0x84, 0xa9, 0xc4, 0x8d, 0xd6, 0xa0}
	clientMAC := [6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x66}

	// capability bit 4=bridge, bit 8=wlan -> 12
	lldpAP := buildTestLLDPFrame(apMAC, "Huawei AP-AirEngine5762", "Huawei AirEngine5762-13HW", 4|8, [4]byte{10, 10, 1, 20})
	apTTL := buildTestIPv4TCPFrame(apMAC, [4]byte{10, 10, 1, 20}, [4]byte{10, 10, 1, 1}, 255)
	clientTTL := buildTestIPv4TCPFrame(clientMAC, [4]byte{192, 168, 10, 50}, [4]byte{8, 8, 8, 8}, 64)

	apCache := newAPPrefilterCache()
	bucket1 := newCaptureBucketWithAPCache(apCache)
	bucket1.addFrame(lldpAP, nil)
	bucket1.addFrame(lldpAP, nil) // 同桶重复 LLDP
	bucket1.addFrame(apTTL, nil)
	bucket1.addFrame(clientTTL, nil)
	apCache.snapshotStats(&bucket1.apPrefilter)

	if len(bucket1.controls) != 1 {
		t.Fatalf("首次 AP 应仅保留 1 条锚点控制信号, got %d", len(bucket1.controls))
	}
	if len(bucket1.packets) != 1 {
		t.Fatalf("应仅保留桥接终端 TTL 流量并过滤 AP TTL 流量, got %d packets", len(bucket1.packets))
	}
	if bucket1.apPrefilter.MarkedAnchors != 1 || bucket1.apPrefilter.FilteredControls != 1 || bucket1.apPrefilter.FilteredPackets != 1 || bucket1.apPrefilter.FilteredFrames != 2 {
		t.Fatalf("AP 前置过滤审计计数异常: %+v", bucket1.apPrefilter)
	}

	bus := NewBoundedMemoryBus(16, false)
	now := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	if err := emitControlBucket(context.Background(), "", bus, ModeRouterProtocols, "s1", "eth0", "inst1", nil, now, bucket1.controls); err != nil {
		t.Fatal(err)
	}
	env, ok, err := bus.Receive(context.Background())
	if err != nil || !ok {
		t.Fatalf("读取内存总线锚点事件失败: ok=%t err=%v", ok, err)
	}
	if env.Event.Subject["entity_role"] != "infrastructure" {
		t.Fatalf("AP 锚点事件 entity_role 应为 infrastructure, got %v", env.Event.Subject["entity_role"])
	}
	if pre, _ := env.Event.Payload["ap_prefiltered"].(bool); !pre || env.Event.Payload["pre_excluded_role"] != "ap" {
		t.Fatalf("AP 锚点事件缺少前置排除标记: %+v", env.Event.Payload)
	}

	// 将采集层输出的锚点事件送入路由器证据层，应直接跳过路由器打分并记录审计计数。
	routerRes, err := evidence.AnalyzeRouters([]normalized.Event{env.Event}, evidence.RouterOptions{AsOf: now})
	if err != nil {
		t.Fatal(err)
	}
	if routerRes.APPrefilteredEvents != 1 || len(routerRes.Assessments) != 0 {
		t.Fatalf("前置标记 AP 事件仍进入了路由器打分: %+v", routerRes)
	}

	// 跨桶继续收到该 AP 的 LLDP 与 TTL，应全量前置过滤。
	bucket2 := newCaptureBucketWithAPCache(apCache)
	bucket2.addFrame(lldpAP, nil)
	bucket2.addFrame(apTTL, nil)
	if len(bucket2.controls) != 0 || len(bucket2.packets) != 0 {
		t.Fatalf("跨桶 AP 冗余流量未被前置过滤: controls=%d packets=%d", len(bucket2.controls), len(bucket2.packets))
	}
	if bucket2.apPrefilter.FilteredControls != 1 || bucket2.apPrefilter.FilteredPackets != 1 {
		t.Fatalf("跨桶 AP 前置过滤计数异常: %+v", bucket2.apPrefilter)
	}

	// 204 资产发现导出接口 DecodeDiscoveryControls 仍可正常解码该 LLDP 帧。
	if discovered := DecodeDiscoveryControls(lldpAP); len(discovered) != 1 || discovered[0].Kind != "lldp" {
		t.Fatalf("204 发现解码接口不应受前置过滤影响: %+v", discovered)
	}
}

// TestAPPrefilterConfirmedSnapshotAndRouterSafety 验证外部确认 AP 快照过滤握手/报文、故障降级复用旧快照以及路由器能力撤销保护。
func TestAPPrefilterConfirmedSnapshotAndRouterSafety(t *testing.T) {
	confirmedMAC := [6]byte{0x00, 0xd0, 0xf8, 0x22, 0x33, 0x44}
	confirmedIP := netip.MustParseAddr("10.20.30.40")

	apCache := newAPPrefilterCache()
	apCache.refreshConfirmed(APFilterSnapshot{
		MACs: map[[6]byte]struct{}{confirmedMAC: {}},
		IPs:  map[netip.Addr]struct{}{confirmedIP: {}},
	})
	// 外部查询失败时保留历史确认列表并标记 ReusedPreviousList。
	apCache.refreshConfirmed(APFilterSnapshot{LookupFailed: true})

	bucket := newCaptureBucketWithAPCache(apCache)
	bucket.handshakeEnabled = true
	bucket.recordHandshake(handshakeObservation{
		IP:              confirmedIP,
		MAC:             confirmedMAC,
		DestinationPort: 443,
		SNI:             "ap.mgmt.test",
	})
	apCache.snapshotStats(&bucket.apPrefilter)
	if len(bucket.handshakes) != 0 || bucket.apPrefilter.FilteredHandshakes != 1 || !bucket.apPrefilter.ReusedPreviousList {
		t.Fatalf("已确认 AP 握手过滤或失败复用异常: handshakes=%d stats=%+v", len(bucket.handshakes), bucket.apPrefilter)
	}

	// 家用无线路由器（同时宣告 wlan + router 或 SSDP InternetGatewayDevice）不得被 AP 前置过滤。
	homeRouterMAC := [6]byte{0xd0, 0x76, 0xe7, 0xaa, 0xbb, 0xcc}
	lldpRouter := buildTestLLDPFrame(homeRouterMAC, "Home-WiFi-Router", "OpenWrt", 4|8|16, [4]byte{192, 168, 1, 1})
	ssdpGateway := buildTestSSDPFrame(homeRouterMAC, [4]byte{192, 168, 1, 1},
		"NOTIFY * HTTP/1.1\r\nNT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nNTS: ssdp:alive\r\nSERVER: TPOS/1.0.0 UPnP/1.0 TL-WDR5620/9.0\r\nUSN: uuid:gw::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")

	routerBucket := newCaptureBucketWithAPCache(newAPPrefilterCache())
	routerBucket.addFrame(lldpRouter, nil)
	routerBucket.addFrame(ssdpGateway, nil)
	if len(routerBucket.controls) != 2 || len(routerBucket.packets) != 1 || routerBucket.apPrefilter.MarkedAnchors != 0 || routerBucket.apPrefilter.FilteredFrames != 0 {
		t.Fatalf("同时具备路由能力的设备被误当作 AP 前置过滤: controls=%d packets=%d stats=%+v", len(routerBucket.controls), len(routerBucket.packets), routerBucket.apPrefilter)
	}
	for _, sig := range routerBucket.controls {
		if pre, _ := sig.Payload["ap_prefiltered"].(bool); pre {
			t.Fatalf("路由器控制信号不应被打上 ap_prefiltered 标记: %+v", sig)
		}
	}
}
