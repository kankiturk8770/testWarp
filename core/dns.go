package core

import (
	"context"

	"net/netip"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// dohRelay answers the phone's plain DNS (UDP port 53, any server) with DNS-over-HTTPS asked
// through the tunnel, so no question leaves in the clear, not even inside the tunnel, and
// the answers are not the ones a filter could rewrite.
type dohRelay struct {
	ask      dnsAsker
	write    func([]byte)
	inflight atomic.Int32
}

func newDoHRelay(server string, st *Stack, write func([]byte)) *dohRelay {
	return &dohRelay{ask: dohAsker(server, st.DialContext), write: write}
}

// take answers p itself when it is a DNS question; false leaves it to the tunnel.
func (r *dohRelay) take(p []byte) bool {
	src, dst, payload, ok := udpOf(p)
	if !ok || dst.Port() != 53 || len(payload) < 12 {
		return false
	}
	if r.inflight.Load() > 64 {
		return true // too many at once: dropped, the phone asks again
	}
	q := append([]byte(nil), payload...)
	r.inflight.Add(1)
	go func() {
		defer r.inflight.Add(-1)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		ans, err := r.ask(ctx, q)
		if err != nil || len(ans) < 12 {
			return
		}
		r.write(udpPacketFrom(dst, src, ans))
	}()
	return true
}

// udpOf reads the addresses and payload of an unfragmented UDP packet.
func udpOf(p []byte) (src, dst netip.AddrPort, payload []byte, ok bool) {
	switch {
	case len(p) >= 28 && p[0]>>4 == 4:
		ihl := int(p[0]&0x0f) * 4
		if p[9] != 17 || ihl < 20 || len(p) < ihl+8 {
			return
		}
		if frag := uint16(p[6]&0x3f)<<8 | uint16(p[7]); frag != 0 {
			return
		}
		u := header.UDP(p[ihl:])
		src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), u.SourcePort())
		dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[16:20])), u.DestinationPort())
		end := ihl + int(u.Length())
		if end > len(p) || end < ihl+8 {
			return
		}
		return src, dst, p[ihl+8 : end], true
	case len(p) >= 48 && p[0]>>4 == 6:
		if p[6] != 17 {
			return
		}
		u := header.UDP(p[40:])
		src = netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[8:24])), u.SourcePort())
		dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[24:40])), u.DestinationPort())
		end := 40 + int(u.Length())
		if end > len(p) || end < 48 {
			return
		}
		return src, dst, p[48:end], true
	}
	return
}

// udpPacketFrom builds an IPv4 or IPv6 UDP packet with correct checksums.
func udpPacketFrom(src, dst netip.AddrPort, payload []byte) []byte {
	ulen := header.UDPMinimumSize + len(payload)
	var b []byte
	var srcA, dstA tcpip.Address
	var u header.UDP
	if src.Addr().Is4() {
		b = make([]byte, header.IPv4MinimumSize+ulen)
		ip := header.IPv4(b)
		srcA, dstA = tcpip.AddrFrom4(src.Addr().As4()), tcpip.AddrFrom4(dst.Addr().As4())
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber), SrcAddr: srcA, DstAddr: dstA})
		ip.SetChecksum(^ip.CalculateChecksum())
		u = header.UDP(b[header.IPv4MinimumSize:])
	} else {
		b = make([]byte, header.IPv6MinimumSize+ulen)
		ip := header.IPv6(b)
		srcA, dstA = tcpip.AddrFrom16(src.Addr().As16()), tcpip.AddrFrom16(dst.Addr().As16())
		ip.Encode(&header.IPv6Fields{PayloadLength: uint16(ulen), TransportProtocol: header.UDPProtocolNumber, HopLimit: 64, SrcAddr: srcA, DstAddr: dstA})
		u = header.UDP(b[header.IPv6MinimumSize:])
	}
	u.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(ulen)})
	copy(u.Payload(), payload)
	x := header.PseudoHeaderChecksum(header.UDPProtocolNumber, srcA, dstA, uint16(ulen))
	x = checksum.Checksum(payload, x)
	u.SetChecksum(^u.CalculateChecksum(x))
	return b
}

