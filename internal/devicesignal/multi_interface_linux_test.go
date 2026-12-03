//go:build linux

package devicesignal

import (
	"syscall"
	"testing"
)

func TestCaptureSocketSetDrainFairnessAcrossInterfaces(t *testing.T) {
	set := &captureSocketSet{
		sockets: []captureSocket{
			{name: "enp8s0f0", ifindex: 10, fd: 100},
			{name: "enp8s0f1", ifindex: 11, fd: 101},
			{name: "enp8s0f2", ifindex: 12, fd: 102},
		},
	}
	// 模拟 3 张网卡均处于饱和状态，总限额 9 帧时每张网卡各得 3 帧。
	counts := map[int]int{}
	recv := func(fd int) ([]byte, error) {
		counts[fd]++
		return []byte{byte(fd)}, nil
	}
	var got int
	processed, err := set.drain(9, recv, func(frame []byte) {
		got++
	})
	if err != nil {
		t.Fatalf("drain failed: %v", err)
	}
	if processed != 9 || got != 9 {
		t.Fatalf("processed=%d got=%d, want 9", processed, got)
	}
	for _, fd := range []int{100, 101, 102} {
		if counts[fd] != 3 {
			t.Fatalf("fd %d read %d frames, want 3 (counts=%v)", fd, counts[fd], counts)
		}
	}

	// 验证存在空闲网卡时立即跳过 EAGAIN 并消费其余有数据的网卡。
	rem := map[int]int{100: 0, 101: 2, 102: 1}
	recvSparse := func(fd int) ([]byte, error) {
		if rem[fd] <= 0 {
			return nil, syscall.EAGAIN
		}
		rem[fd]--
		return []byte{byte(fd)}, nil
	}
	processed, err = set.drain(9, recvSparse, func([]byte) {})
	if err != nil {
		t.Fatalf("sparse drain failed: %v", err)
	}
	if processed != 3 {
		t.Fatalf("sparse processed=%d, want 3", processed)
	}
}
