package radiusacct

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func buildTestAccountingRequest(id byte, secret string, attrs ...[]byte) []byte {
	totalLen := 20
	for _, a := range attrs {
		totalLen += len(a)
	}
	pkt := make([]byte, totalLen)
	pkt[0] = CodeAccountingRequest
	pkt[1] = id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	off := 20
	for _, a := range attrs {
		copy(pkt[off:], a)
		off += len(a)
	}
	h := md5.New()
	h.Write(pkt[:4])
	var zero [16]byte
	h.Write(zero[:])
	h.Write(pkt[20:])
	h.Write([]byte(secret))
	copy(pkt[4:20], h.Sum(nil))
	return pkt
}

func attrString(t byte, s string) []byte {
	b := make([]byte, 2+len(s))
	b[0] = t
	b[1] = byte(len(b))
	copy(b[2:], s)
	return b
}

func attrUint32(t byte, v uint32) []byte {
	b := make([]byte, 6)
	b[0] = t
	b[1] = 6
	binary.BigEndian.PutUint32(b[2:6], v)
	return b
}

func attrIPv4(t byte, ip string) []byte {
	addr := netip.MustParseAddr(ip).As4()
	b := make([]byte, 6)
	b[0] = t
	b[1] = 6
	copy(b[2:6], addr[:])
	return b
}

func attrIPv6(t byte, ip string) []byte {
	addr := netip.MustParseAddr(ip).As16()
	b := make([]byte, 18)
	b[0] = t
	b[1] = 18
	copy(b[2:18], addr[:])
	return b
}

func TestParseAndConvertDualStackStartPacket(t *testing.T) {
	raw := buildTestAccountingRequest(0xe5, "campus-secret",
		attrUint32(AttrAcctStatusType, StatusStart),
		attrString(AttrAcctSessionID, "74128e68-0-0-202611300048010004694e28"),
		attrString(AttrUserName, "001294"),
		attrIPv4(AttrFramedIPAddress, "10.202.89.186"),
		attrIPv6(AttrFramedIPv6Address, "240c:c901:2:bb6f:ccf:7dd7:70f4:683e"),
		attrString(AttrClass, "3"),
		attrString(AttrCallingStationID, "02-4E-FD-28-DB-2C"),
		attrString(AttrNASPortID, "slot=0;subslot=0;port=1;vlanid=992;"),
	)

	// 错误 secret 应拒收
	if _, err := ParseAccountingRequest(raw, "wrong-secret"); !errors.Is(err, ErrInvalidAuthenticator) {
		t.Fatalf("expected ErrInvalidAuthenticator, got %v", err)
	}

	// 正确 secret 与空 secret（宽松模式）均应成功解析
	pkt, err := ParseAccountingRequest(raw, "campus-secret")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if _, err := ParseAccountingRequest(raw, ""); err != nil {
		t.Fatalf("permissive parse failed: %v", err)
	}

	now := time.Date(2026, 11, 30, 5, 31, 37, 0, time.UTC)
	records, err := pkt.IdentityRecords("redis-inst-1", now)
	if err != nil {
		t.Fatalf("IdentityRecords failed: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 dual-stack records, got %d: %+v", len(records), records)
	}
	if records[0]["action"] != "login" || records[0]["account_id"] != "001294" || records[0]["ip"] != "10.202.89.186" {
		t.Fatalf("unexpected ipv4 record: %+v", records[0])
	}
	if records[1]["ip"] != "240c:c901:2:bb6f:ccf:7dd7:70f4:683e" || records[1]["mac"] != "02:4e:fd:28:db:2c" || records[1]["vlan"] != "992" {
		t.Fatalf("unexpected ipv6 record: %+v", records[1])
	}
	if records[0]["session_id"] != "redis-inst-1:74128e68-0-0-202611300048010004694e28" {
		t.Fatalf("unexpected session_id: %s", records[0]["session_id"])
	}
}

func TestUDPReceiverRepliesAndBatchesRecords(t *testing.T) {
	var mu sync.Mutex
	var collected []map[string]string
	receiver, err := NewReceiver(ReceiverConfig{
		ListenAddr:    "127.0.0.1:0",
		Secret:        "s3cr3t",
		InstanceID:    "inst",
		BatchSize:     2,
		FlushInterval: 50 * time.Millisecond,
		OnBatch: func(_ context.Context, records []map[string]string, _ string) error {
			mu.Lock()
			collected = append(collected, records...)
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewReceiver failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- receiver.Run(ctx) }()

	client, err := net.Dial("udp", receiver.Addr().String())
	if err != nil {
		cancel()
		t.Fatalf("dial udp failed: %v", err)
	}
	defer client.Close()

	req := buildTestAccountingRequest(0x42, "s3cr3t",
		attrUint32(AttrAcctStatusType, StatusInterimUpdate),
		attrString(AttrAcctSessionID, "sess-1"),
		attrString(AttrUserName, "student01"),
		attrIPv4(AttrFramedIPAddress, "10.10.1.2"),
		attrString(AttrCallingStationID, "AA-BB-CC-DD-EE-FF"),
	)
	if _, err := client.Write(req); err != nil {
		cancel()
		t.Fatalf("write udp failed: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	ack := make([]byte, 64)
	n, err := client.Read(ack)
	if err != nil {
		cancel()
		t.Fatalf("expected Accounting-Response ACK, got err: %v", err)
	}
	if n != 20 || ack[0] != CodeAccountingResponse || ack[1] != 0x42 {
		cancel()
		t.Fatalf("invalid ACK packet: len=%d code=%d id=%d", n, ack[0], ack[1])
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("receiver exited with error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(collected) != 1 || collected[0]["action"] != "heartbeat" || collected[0]["account_id"] != "student01" {
		t.Fatalf("unexpected collected batch: %+v", collected)
	}
}
