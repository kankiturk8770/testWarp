package core

import (
	"encoding/binary"
	"hash/crc32"
	"net"
	"sync/atomic"
	"time"
)

// A filter that watches UDP looks at how a flow begins. Some networks let a QUIC flow to Cloudflare
// live for a dozen packets and then drop it, but leave flows alone that begin like a call: two STUN
// Binding Requests, the connectivity checks WebRTC opens every call with (RFC 8445, RFC 8489). The
// gateway drops them unread (no QUIC packet starts with those bits), so they cost two packets.
//
// The names of the opener setting: "stun" always, "off" never, "auto" (also "") with it, and every
// fourth attempt without, in case a network dislikes calls more than QUIC.
const openerIdle = 15 * time.Second

// openerOn says whether attempt number try (from 0) of a flow opens with STUN.
func openerOn(setting string, try int) bool {
	switch setting {
	case "off":
		return false
	case "stun":
		return true
	}
	return try%4 != 3
}

const stunCookie = 0x2112a442

// stunCheck is one ICE connectivity check, as a browser sends it. The integrity bytes are random:
// only the other side of a call could check them, and there is none.
func stunCheck(ufrag string, controlling bool, tie []byte) []byte {
	b := make([]byte, 20, 128)
	binary.BigEndian.PutUint16(b[0:], 0x0001) // Binding Request
	binary.BigEndian.PutUint32(b[4:], stunCookie)
	copy(b[8:20], randBytes(12))
	attr := func(typ uint16, v []byte) {
		b = binary.BigEndian.AppendUint16(b, typ)
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	attr(0x0006, []byte(ufrag))                // USERNAME
	attr(0xc057, []byte{0x00, 0x01, 0x00, 10}) // NETWORK-INFO, as Chrome adds
	role := uint16(0x8029)                     // ICE-CONTROLLED
	if controlling {
		role = 0x802a // ICE-CONTROLLING
	}
	attr(role, tie)
	attr(0x0024, []byte{0x6e, 0x7f, 0x1e, 0xff}) // PRIORITY of a host candidate
	attr(0x0008, randBytes(20))                  // MESSAGE-INTEGRITY
	// the length counts the fingerprint attribute before its value is computed (RFC 8489 §14.7)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+8))
	fp := crc32.ChecksumIEEE(b) ^ 0x5354554e
	attr(0x8028, binary.BigEndian.AppendUint32(nil, fp))
	return b
}

// iceName is a USERNAME of two four-letter ICE fragments.
func iceName() string {
	const set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	r := randBytes(8)
	b := make([]byte, 0, 9)
	for i, x := range r {
		if i == 4 {
			b = append(b, ':')
		}
		b = append(b, set[int(x)%len(set)])
	}
	return string(b)
}

// openLikeCall sends the two checks through send.
func openLikeCall(send func([]byte) error) {
	name, tie := iceName(), randBytes(8)
	_ = send(stunCheck(name, true, tie))
	_ = send(stunCheck(name, true, tie))
}

// openerConn is a UDP socket whose flow opens like a call, at first and again after a silence (a
// filter forgets a quiet flow and judges it anew). It stays a full UDP socket for quic-go, which
// writes with WriteMsgUDP and reads in batches.
type openerConn struct {
	*net.UDPConn
	last atomic.Int64 // unix nanoseconds of the last packet sent
}

func (c *openerConn) before(to *net.UDPAddr) {
	now := time.Now().UnixNano()
	if last := c.last.Swap(now); now-last < int64(openerIdle) {
		return
	}
	openLikeCall(func(b []byte) error { _, err := c.UDPConn.WriteToUDP(b, to); return err })
}

func (c *openerConn) WriteMsgUDP(b, oob []byte, to *net.UDPAddr) (int, int, error) {
	c.before(to)
	return c.UDPConn.WriteMsgUDP(b, oob, to)
}

func (c *openerConn) WriteTo(b []byte, to net.Addr) (int, error) {
	if u, ok := to.(*net.UDPAddr); ok {
		c.before(u)
	}
	return c.UDPConn.WriteTo(b, to)
}

// listenDirect opens a UDP socket on the phone's own line for a tunnel to peer.
func listenDirect(v6, opener bool) (net.PacketConn, error) {
	network := "udp4"
	if v6 {
		network = "udp6"
	}
	u, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	_ = u.SetReadBuffer(udpBuffer())
	_ = u.SetWriteBuffer(udpBuffer())
	if opener {
		return &openerConn{UDPConn: u}, nil
	}
	return u, nil
}
