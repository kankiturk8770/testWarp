package core

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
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
// 0.23.0 and 0.23.1 on a phone: whole 1280-byte pings did come back through about half of the moved
// tunnels, so this is a safeguard and not what stopped the others (move.go). But WireGuard inside a good
// one still shook hands and carried nothing larger, at both sizes tried, and no large UDP question of ours
// was ever answered in one, while TCP was fine: so WireGuard in there measures its own size (wgReady), and
// the log says what became of a large UDP packet in either direction (largeUDP).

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

// sizeProbe finds out which of sizes (the largest first) come back whole from the other end.
type sizeProbe struct {
	id    uint16
	sizes []int
	best  atomic.Int32
	all   chan struct{} // the largest one is back
}

func newSizeProbe(sizes []int) *sizeProbe {
	return &sizeProbe{id: binary.BigEndian.Uint16(randBytes(2)), sizes: sizes, all: make(chan struct{})}
}

// run asks with pings that may not be cut, and gives the largest size that came back (0: none).
func (q *sizeProbe) run(ctx context.Context, src, to netip.Addr, rounds int, send func([]byte)) int {
	if !src.Is4() || !to.Is4() {
		return 0
	}
	for round := range rounds {
		for i, n := range q.sizes {
			if n <= int(q.best.Load()) {
				break
			}
			send(echoRequest(src, to, q.id, uint16(round*len(q.sizes)+i), n))
		}
		select {
		case <-q.all:
			return q.sizes[0]
		case <-ctx.Done():
			return int(q.best.Load())
		case <-time.After(400 * time.Millisecond):
		}
	}
	return int(q.best.Load())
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
			if int(n) == q.sizes[0] {
				close(q.all)
			}
			return true
		}
	}
}

// measure asks how large a packet comes through t both ways; 0: nothing answered. t must be pumped
// meanwhile.
func (t *masqueTunnel) measure(ctx context.Context, src, to netip.Addr) int {
	q := newSizeProbe(roomSizes)
	t.sizes.Store(q)
	defer t.sizes.CompareAndSwap(q, nil)
	return q.run(ctx, src, to, 3, func(b []byte) { _, _ = t.ip.WritePacket(b) })
}

// wgSizes are the packet sizes asked about in a WireGuard tunnel inside another one that takes room.
func wgSizes(room int) []int {
	out := []int{room}
	for _, n := range []int{1000, 800, 600, 420} {
		if n < room {
			out = append(out, n)
		}
	}
	return out
}

// smaller is the next room to try when nothing says what fits.
func smaller(room int) int {
	for _, n := range []int{movedRoom, 900, 600} {
		if n < room {
			return n
		}
	}
	return room
}

// wgReady is hopReady for a WireGuard tunnel inside another one: beside the request it asks how large a
// packet comes through, tells everybody inside, and asks again when that is less than thought.
func (s *Session) wgReady(ctx context.Context, role string, acc *Account, w *wgTunnel) (*Trace, error) {
	src, ok := accountV4(acc)
	if role != "inner" || !*s.cfg.Verify || !ok {
		return s.hopReady(ctx, role)
	}
	room := int(w.tun.room.Load())
	if room == 0 {
		room = insideWG(wholeRoom)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		tr  *Trace
		err error
		n   int // of which check
	}
	res, sizes := make(chan result, 4), make(chan int, 1)
	checks, stop := 0, context.CancelFunc(func() {})
	check := func() {
		stop() // it had packets that do not come through
		checks++
		n := checks
		var one context.Context
		one, stop = context.WithCancel(cctx)
		go func() {
			tr, err := s.hopReady(one, role)
			res <- result{tr, err, n}
		}()
	}
	check()
	mctx, enough := context.WithCancel(cctx)
	defer enough()
	go func(to netip.Addr, room int) { sizes <- w.tun.measure(mctx, src, to, room) }(moveDNS[0].Addr(), room)
	fits := func(n int) {
		w.tun.room.Store(int32(n))
		around := wgHeaders // for the next gateway
		if s.nat64.IsValid() {
			around = wholeRoom - nat64Room
		}
		s.outerRoom.Store(int32(n + around))
	}
	blind := s.outerRoom.Load() > 0 // the tunnel under it moved
	slow := time.NewTimer(wgStep)
	defer slow.Stop()
	var good *Trace
	var late <-chan time.Time
	for {
		select {
		case r := <-res:
			switch {
			case r.err == nil:
				if good, late = r.tr, time.After(wgLate); sizes == nil {
					return good, nil
				}
			case r.n == checks && good == nil:
				return r.tr, r.err
			}
		case n := <-sizes:
			sizes = nil
			if n > 0 && n < room {
				logf("inner wireguard: packets of up to %d bytes come through", n)
				room = n
				fits(n)
				if good == nil {
					check()
				}
			}
			if n > 0 {
				blind = false
			}
			if good != nil {
				return good, nil
			}
		case <-late:
			// the pings are back by now, or never; when only small ones are, the large one gets the rest of
			// its rounds: a packet lost by chance must not make every later one smaller
			if q := w.tun.sizes.Load(); q == nil || q.best.Load() == 0 {
				enough()
			}
		case <-slow.C:
			// no answer to anything, and it may be the size
			if n := lower(room); blind && good == nil && n < room {
				logf("inner wireguard: nothing came back in %.1f s; with packets of up to %d bytes now", wgStep.Seconds(), n)
				room = n
				fits(n)
				check()
				slow.Reset(wgStep)
			}
		}
	}
}

var (
	// after so long without an answer inside a tunnel that moved, smaller packets are tried
	wgStep = 1800 * time.Millisecond
	// a tunnel that answered waits so long for what its pings say
	wgLate = 500 * time.Millisecond
)

// lower is the size tried blindly after room did not work.
func lower(room int) int {
	for _, n := range []int{800, 420} {
		if n < room {
			return n
		}
	}
	return room
}

// largeUDP asks a DNS server through a tunnel, over UDP, for a small answer with a question as large as a
// packet gets, and for an answer that large with a small one. Which of them came is for the log: it tells
// in which direction large UDP packets are lost, if they are.
func largeUDP(ctx context.Context, st *Stack, server netip.AddrPort) (up, down int, small bool) {
	u, err := st.ListenUDP(false)
	if err != nil {
		return
	}
	defer u.Close()
	to := net.UDPAddrFromAddrPort(server)
	question := func(id byte, padded bool) []byte {
		return dnsQuestion(netip.IPv4Unspecified(), server, 0, id, padded)[28:] // without its headers
	}
	asked := time.Now()
	for time.Since(asked) < 1300*time.Millisecond && ctx.Err() == nil && (up == 0 || down == 0 || !small) {
		_, _ = u.WriteTo(question(1, false), to)
		_, _ = u.WriteTo(question(2, true), to)
		_, _ = u.WriteTo(rootKeys(3), to)
		_ = u.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		b := make([]byte, 2000)
		for {
			n, _, err := u.ReadFrom(b)
			if err != nil {
				break
			}
			if n < 12 || b[2]&0x80 == 0 {
				continue
			}
			switch b[1] {
			case 1:
				small = true
			case 2:
				up = wholeRoom - 20
			case 3:
				down = n + 28
			}
			if up > 0 && down > 0 && small {
				return
			}
		}
	}
	return
}

// rootKeys asks for the keys of the DNS root with their signature: more than a thousand bytes.
func rootKeys(id byte) []byte {
	q := []byte{0, id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 48, 0, 1}
	return append(q, 0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0) // OPT: 1232-byte answers, DNSSEC
}

// tellLargeUDP writes what became of them.
func (s *Session) tellLargeUDP(ctx context.Context, st *Stack, server netip.AddrPort) {
	up, down, small := largeUDP(ctx, st, server)
	if ctx.Err() != nil {
		return
	}
	yes := func(n int) string {
		if n > 0 {
			return fmt.Sprintf("came (%d bytes)", n)
		}
		return "never came"
	}
	word := map[bool]string{true: "came", false: "never came"}
	logf("udp through this tunnel: the answer to a small question %s, to a large question %s; a large answer %s", word[small], word[up > 0], yes(down))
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
