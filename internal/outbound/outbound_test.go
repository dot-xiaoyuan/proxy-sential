package outbound

import (
	"net/netip"
	"testing"
)

func TestIsBlockedOutboundIP(t *testing.T) {
	cases := []struct {
		addr          string
		allowLoopback bool
		blocked       bool
	}{
		{"169.254.169.254", false, true},
		{"::ffff:169.254.169.254", false, true},
		{"fe80::1", false, true},
		{"0.0.0.0", false, true},
		{"224.0.0.1", false, true},
		{"127.0.0.1", false, true},
		{"::1", false, true},
		{"::ffff:127.0.0.1", false, true},
		{"127.0.0.1", true, false},
		{"10.10.1.20", false, false},
		{"222.204.3.184", false, false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		if got := isBlockedOutboundIP(addr, tc.allowLoopback); got != tc.blocked {
			t.Fatalf("isBlockedOutboundIP(%s, allowLoopback=%v) = %v, want %v", tc.addr, tc.allowLoopback, got, tc.blocked)
		}
	}
	if defaultTransport.Proxy != nil {
		t.Fatalf("expected defaultTransport.Proxy to be nil to prevent proxy SSRF bypass")
	}
}
