//go:build linux

package devicesignal

import (
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The receive ring is fixed at 64 MiB. The SYN BPF still truncates each frame
// to 128 bytes, and the source map remains separately bounded.
const flowRingBlockSize = 1 << 20
const flowRingBlocks = 64
const flowRingFrameSize = 256

type flowRing struct {
	name   string
	fd     int
	data   []byte
	block  int
	blocks int
}

func newFlowRing(interfaceName string) (*flowRing, error) {
	return newFlowRingWithBlocks(interfaceName, flowRingBlocks)
}

func newFlowRingWithBlocks(interfaceName string, blocks int) (_ *flowRing, err error) {
	if blocks <= 0 {
		blocks = flowRingBlocks
	}
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("open flow SYN AF_PACKET socket (%s): %w", interfaceName, err)
	}
	defer func() {
		if err != nil {
			_ = unix.Close(fd)
		}
	}()
	// Attach before bind and ring allocation. Otherwise the ring can collect
	// unrestricted packets during setup, including application payload.
	if err = attachFlowSignalFilter(fd); err != nil {
		return nil, fmt.Errorf("attach bounded SYN/SYN-ACK filter (%s): %w", interfaceName, err)
	}
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index}); err != nil {
		return nil, fmt.Errorf("bind flow SYN socket to %s: %w", interfaceName, err)
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		return nil, fmt.Errorf("select TPACKET_V3 (%s): %w", interfaceName, err)
	}
	request := unix.TpacketReq3{
		Block_size:     flowRingBlockSize,
		Block_nr:       uint32(blocks),
		Frame_size:     flowRingFrameSize,
		Frame_nr:       uint32(flowRingBlockSize / flowRingFrameSize * blocks),
		Retire_blk_tov: 100,
	}
	if err = unix.SetsockoptTpacketReq3(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &request); err != nil {
		return nil, fmt.Errorf("allocate bounded flow SYN ring (%s): %w", interfaceName, err)
	}
	data, err := unix.Mmap(fd, 0, flowRingBlockSize*blocks, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("map flow SYN receive ring (%s): %w", interfaceName, err)
	}
	return &flowRing{name: interfaceName, fd: fd, data: data, blocks: blocks}, nil
}

// flowRingSet 管理单网卡或多网卡并行的 TPACKET_V3 接收环集合，按轮转顺序公平消费并汇总统计。
type flowRingSet struct {
	rings   []*flowRing
	pollFds []unix.PollFd
	next    int
}

func newFlowRingSet(interfaceNames []string) (*flowRingSet, error) {
	if len(interfaceNames) == 0 {
		return nil, fmt.Errorf("flow SYN capture requires at least one interface")
	}
	blocks := flowRingBlocksPerInterface(len(interfaceNames))
	set := &flowRingSet{
		rings:   make([]*flowRing, 0, len(interfaceNames)),
		pollFds: make([]unix.PollFd, 0, len(interfaceNames)),
	}
	for _, name := range interfaceNames {
		ring, err := newFlowRingWithBlocks(name, blocks)
		if err != nil {
			set.close()
			return nil, err
		}
		set.rings = append(set.rings, ring)
		set.pollFds = append(set.pollFds, unix.PollFd{Fd: int32(ring.fd), Events: unix.POLLIN})
	}
	return set, nil
}

func (s *flowRingSet) close() {
	if s == nil {
		return
	}
	for _, ring := range s.rings {
		ring.close()
	}
	s.rings = nil
	s.pollFds = nil
}

// readReady 以轮转方式从所有网卡接收环中消费下一个就绪块，避免高负载网卡饿死低负载网卡。
func (s *flowRingSet) readReady(onFrame func([]byte)) (bool, error) {
	if s == nil || len(s.rings) == 0 {
		return false, nil
	}
	n := len(s.rings)
	for i := 0; i < n; i++ {
		idx := (s.next + i) % n
		ready, err := s.rings[idx].readReady(onFrame)
		if ready || err != nil {
			s.next = (idx + 1) % n
			return ready, err
		}
	}
	return false, nil
}

func (s *flowRingSet) wait() error {
	if s == nil || len(s.pollFds) == 0 {
		return nil
	}
	for i := range s.pollFds {
		s.pollFds[i].Revents = 0
	}
	_, err := unix.Poll(s.pollFds, 20)
	if err == syscall.EINTR {
		return nil
	}
	return err
}

func (s *flowRingSet) stats() (uint64, uint64, uint64, bool) {
	if s == nil || len(s.rings) == 0 {
		return 0, 0, 0, false
	}
	var packets, drops, freezes uint64
	known := true
	for _, ring := range s.rings {
		p, d, f, ok := ring.stats()
		if !ok {
			known = false
			continue
		}
		packets += uint64(p)
		drops += uint64(d)
		freezes += uint64(f)
	}
	return packets, drops, freezes, known
}

func (r *flowRing) close() {
	if r == nil {
		return
	}
	_ = unix.Munmap(r.data)
	_ = unix.Close(r.fd)
}

// readReady walks one kernel-owned block without copying its packet bytes.
// The callback must finish with each slice before the block is returned.
func (r *flowRing) readReady(onFrame func([]byte)) (bool, error) {
	base := r.block * flowRingBlockSize
	block := r.data[base : base+flowRingBlockSize]
	desc := (*unix.TpacketBlockDesc)(unsafe.Pointer(&block[0]))
	header := (*unix.TpacketHdrV1)(unsafe.Pointer(&desc.Hdr[0]))
	if atomic.LoadUint32(&header.Block_status)&unix.TP_STATUS_USER == 0 {
		return false, nil
	}
	defer func() {
		atomic.StoreUint32(&header.Block_status, unix.TP_STATUS_KERNEL)
		blocks := r.blocks
		if blocks <= 0 {
			blocks = flowRingBlocks
		}
		r.block = (r.block + 1) % blocks
	}()
	if desc.Version != unix.TPACKET_V3 {
		return true, fmt.Errorf("invalid flow SYN ring block version: %d", desc.Version)
	}
	if header.Blk_len < uint32(unsafe.Sizeof(*desc)) || header.Blk_len > uint32(len(block)) {
		return true, fmt.Errorf("invalid flow SYN ring block length: %d", header.Blk_len)
	}
	if header.Num_pkts == 0 {
		return true, nil
	}
	// TPACKET_V3 packs RX records at variable lengths. The configured frame
	// size is not the stride between packets inside a block.
	if header.Offset_to_first_pkt < uint32(unsafe.Sizeof(*desc)) || header.Offset_to_first_pkt >= header.Blk_len {
		return true, fmt.Errorf("invalid flow SYN ring first packet offset: offset=%d block_length=%d", header.Offset_to_first_pkt, header.Blk_len)
	}
	block = block[:header.Blk_len]
	if header.Num_pkts > (header.Blk_len-header.Offset_to_first_pkt)/unix.SizeofTpacket3Hdr {
		return true, fmt.Errorf("invalid flow SYN ring packet count: count=%d first_offset=%d block_length=%d", header.Num_pkts, header.Offset_to_first_pkt, header.Blk_len)
	}
	offset := int(header.Offset_to_first_pkt)
	for i := uint32(0); i < header.Num_pkts; i++ {
		if offset+unix.SizeofTpacket3Hdr > len(block) {
			return true, fmt.Errorf("flow SYN ring packet header outside block")
		}
		packet := (*unix.Tpacket3Hdr)(unsafe.Pointer(&block[offset]))
		recordEnd := len(block)
		if i+1 < header.Num_pkts {
			if packet.Next_offset < unix.SizeofTpacket3Hdr || packet.Next_offset > uint32(len(block)-offset-unix.SizeofTpacket3Hdr) {
				return true, fmt.Errorf("invalid flow SYN ring next packet offset: offset=%d next=%d block_length=%d", offset, packet.Next_offset, len(block))
			}
			recordEnd = offset + int(packet.Next_offset)
		}
		start := offset + int(packet.Mac)
		if start < offset+unix.SizeofTpacket3Hdr || start > recordEnd || packet.Snaplen > 128 || packet.Snaplen > uint32(recordEnd-start) {
			return true, fmt.Errorf("flow SYN ring packet outside bounded frame: offset=%d mac=%d snaplen=%d record_end=%d", offset, packet.Mac, packet.Snaplen, recordEnd)
		}
		onFrame(block[start : start+int(packet.Snaplen)])
		offset = recordEnd
	}
	return true, nil
}

func (r *flowRing) wait() error {
	_, err := unix.Poll([]unix.PollFd{{Fd: int32(r.fd), Events: unix.POLLIN}}, 20)
	if err == syscall.EINTR {
		return nil
	}
	return err
}

// PACKET_STATISTICS resets both counters on read, so each call describes one
// measured bucket. V3 also reports frozen blocks for stalled readers.
func (r *flowRing) stats() (uint32, uint32, uint32, bool) {
	stats, err := unix.GetsockoptTpacketStatsV3(r.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return 0, 0, 0, false
	}
	return stats.Packets, stats.Drops, stats.Freeze_q_cnt, true
}
