package core

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"time"
)

// How large a packet a tunnel carries once it has moved to the user's own line.
//
// 0.22.0 on a phone: M-H3 and M-H2 went well, but WireGuard inside the moved tunnel shook hands and
// carried nothing, and an inner QUIC never answered at all (without a move both are fine). A QUIC server
// that sees its client on a new path starts again with 1200-byte packets (RFC 9000, 14.1), so what it
// wraps in a DATAGRAM is about 1150 bytes until it learns better, if it ever does. TCP inside is told
// (by its segment size, or by the network's own «too big»); UDP is just lost.
//
// 0.23.0 on a phone: whole 1280-byte packets did come back through three moved tunnels, so this is a
// safeguard and not what stopped the others (movedFrom); WireGuard's trouble was most likely insideWG.

const (
	// wholeRoom is what a tunnel carries in one piece when nothing is wrong
	wholeRoom = 1280
	// movedRoom is the largest packet that surely fits QUIC's smallest ones (1200 bytes, every path)
	movedRoom = 1150
	// wgHeaders is what one WireGuard packet adds: an IPv4, a UDP and its own header
	wgHeaders = 60
)

// insideWG is the largest packet for a WireGuard tunnel whose own packets must fit in room. WireGuard
// fills every packet up to a multiple of 16 bytes: one byte over it costs up to 15 more.
func insideWG(room int) int { return (room - wgHeaders) &^ 15 }

// roomSizes are the packet sizes asked about, the largest first.
var roomSizes = []int{wholeRoom, 1228, movedRoom}

// sizeProbe finds out which of roomSizes come back whole from the other end.
type sizeProbe struct {
	id   uint16
	best atomic.Int32
	all  chan struct{} // the largest one is back
}

// take is given every packet of the tunnel; true: it was an answer to the probe.
func (q *sizeProbe) take(p []byte) bool {
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 1 {
		return false
	}
	ihl := int(p[0]&15) * 4
	frag := binary.BigEndian.Uint16(p[6:]) & 0x3fff
	if frag&0x1fff != 0 || len(p) < ihl+8 || p[ihl] != 0 || binary.BigEndian.Uint16(p[ihl+4:]) != q.id {
		return false
	}
	if frag != 0 {
		return true // cut on the way: this size does not fit
	}
	for n := int32(len(p)); ; {
		old := q.best.Load()
		if n <= old {
			return true
		}
		if q.best.CompareAndSwap(old, n) {
			if int(n) == roomSizes[0] {
				close(q.all)
			}
			return true
		}
	}
}

// measure asks (with pings that may not be cut) how large a packet comes through t both ways; 0: nothing
// answered. t must be pumped meanwhile.
func (t *masqueTunnel) measure(ctx context.Context, src, to netip.Addr) int {
	if !src.Is4() || !to.Is4() {
		return 0
	}
	q := &sizeProbe{id: binary.BigEndian.Uint16(randBytes(2)), all: make(chan struct{})}
	t.sizes.Store(q)
	defer t.sizes.CompareAndSwap(q, nil)
	for round := range 3 {
		for i, n := range roomSizes {
			if n <= int(q.best.Load()) {
				break
			}
			_, _ = t.ip.WritePacket(echoRequest(src, to, q.id, uint16(round*len(roomSizes)+i), n))
		}
		select {
		case <-q.all:
			return wholeRoom
		case <-ctx.Done():
			return 0
		case <-time.After(400 * time.Millisecond):
		}
	}
	return int(q.best.Load())
}

// echoRequest is a ping of size bytes, headers included, that may not be cut.
func echoRequest(src, dst netip.Addr, id, seq uint16, size int) []byte {
	b := make([]byte, size)
	ipv4Head(b, 1, src, dst)
	b[20] = 8
	binary.BigEndian.PutUint16(b[24:], id)
	binary.BigEndian.PutUint16(b[26:], seq)
	binary.BigEndian.PutUint16(b[22:], ipSum(0, b[20:]))
	return b
}

// tooBig answers a UDP packet of the phone's that may not be cut and does not fit in room, the way a
// router does: its sender makes smaller ones, or (QUIC, whose first packets cannot be smaller) goes to
// TCP at once and not after a silent wait. nil: p fits, or is none of these.
func tooBig(p []byte, room int) []byte {
	if len(p) <= room || len(p) < 28 || p[0]>>4 != 4 || p[9] != 17 || p[6]&0x40 == 0 {
		return nil
	}
	head := int(p[0]&15)*4 + 8
	if len(p) < head {
		return nil
	}
	b := make([]byte, 28+head)
	ipv4Head(b, 1, netip.AddrFrom4([4]byte(p[16:20])), netip.AddrFrom4([4]byte(p[12:16])))
	b[20], b[21] = 3, 4 // unreachable: fragmentation needed
	binary.BigEndian.PutUint16(b[26:], uint16(room))
	copy(b[28:], p[:head])
	binary.BigEndian.PutUint16(b[22:], ipSum(0, b[20:]))
	return b
}

// ipv4Head writes the header of an uncut IPv4 packet that fills b.
func ipv4Head(b []byte, proto byte, src, dst netip.Addr) {
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[4:6], randBytes(2))
	b[6], b[8], b[9] = 0x40, 64, proto
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[10:], ipSum(0, b[:20]))
}

// ipSum is the Internet checksum of b on top of start.
func ipSum(start uint32, b []byte) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		start += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		start += uint32(b[len(b)-1]) << 8
	}
	for start > 0xffff {
		start = start>>16 + start&0xffff
	}
	return ^uint16(start)
}
