package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"
)

// Noize is junk sent next to a UDP tunnel so its flow does not look like what a filter
// expects: datagrams before the handshake, a few right after it, and now and then beside the
// keepalives. Cloudflare's gateways drop all of it unread (a QUIC packet without the fixed
// bit, or an IKE packet for a port that has no IKE), so it costs nothing but bytes.
type Noize struct {
	Name string
	// before the handshake: Count datagrams of Lo..Hi bytes, GapLo..GapHi ms apart
	Count, Lo, Hi, GapLo, GapHi int
	// random, ike (shaped as an IKEv2 IKE_SA_INIT) or mixed
	Shape string
	// datagrams right after the handshake
	After int
	// one datagram every Every (0: none) while the tunnel lives
	Every time.Duration
}

// NoizeLevels from strongest to weakest: the order a gateway is tried in when the level is
// "auto". "off" sends nothing.
var NoizeLevels = []string{"gfw", "aggressive", "firewall", "balanced", "light", "off"}

// NoizeOf returns the junk of a named level; nil for off or an unknown name.
func NoizeOf(name string) *Noize {
	switch name {
	case "light":
		return &Noize{Name: name, Count: 2, Lo: 20, Hi: 60, GapLo: 2, GapHi: 8, Shape: "random"}
	case "balanced":
		return &Noize{Name: name, Count: 4, Lo: 40, Hi: 160, GapLo: 2, GapHi: 10, Shape: "random", After: 1}
	case "firewall":
		return &Noize{Name: name, Count: 5, Lo: 60, Hi: 220, GapLo: 3, GapHi: 12, Shape: "mixed", After: 1}
	case "aggressive":
		return &Noize{Name: name, Count: 6, Lo: 80, Hi: 320, GapLo: 2, GapHi: 12, Shape: "mixed", After: 2, Every: 30 * time.Second}
	case "gfw":
		return &Noize{Name: name, Count: 8, Lo: 120, Hi: 600, GapLo: 4, GapHi: 16, Shape: "ike", After: 3, Every: 15 * time.Second}
	}
	return nil
}

// noizeLadder is the list of levels to try for one gateway: auto is every level strongest
// first; a named level is that one, then none.
func noizeLadder(level string) []string {
	switch level {
	case "", "off":
		return []string{"off"}
	case "auto":
		return NoizeLevels
	}
	if NoizeOf(level) == nil {
		return []string{"off"}
	}
	return []string{level, "off"}
}

// packet makes one junk datagram for a QUIC flow (forQUIC) or a WireGuard one.
func (n *Noize) packet(i int, forQUIC bool) []byte {
	size := between(n.Lo, n.Hi)
	if size < 1 {
		size = 1 // never an empty datagram (and never b[0] of nothing)
	}
	shape := n.Shape
	if shape == "mixed" {
		shape = []string{"ike", "random"}[i%2]
	}
	if shape == "ike" && size >= 28 {
		return ikePacket(size)
	}
	b := make([]byte, size)
	_, _ = rand.Read(b)
	if len(b) == 0 {
		return b
	}
	if forQUIC {
		// top bits 00: a short-header packet without QUIC's fixed bit, which a QUIC
		// endpoint must drop without answering
		b[0] &= 0x3f
	} else if len(b) >= 4 {
		// not one of WireGuard's four message types
		b[0] = byte(between(5, 255))
	}
	return b
}

// ikePacket looks like the first packet of an IKEv2 exchange (RFC 7296): a random initiator
// SPI, a zero responder SPI, an SA payload next, version 2.0, IKE_SA_INIT, the initiator
// flag, message id 0 and the right length; the payloads are random.
func ikePacket(size int) []byte {
	b := make([]byte, size)
	_, _ = rand.Read(b)
	for i := 8; i < 16; i++ {
		b[i] = 0
	}
	b[16] = 33   // next payload: SA
	b[17] = 0x20 // version 2.0
	b[18] = 34   // IKE_SA_INIT
	b[19] = 0x08 // initiator
	binary.BigEndian.PutUint32(b[20:], 0)
	binary.BigEndian.PutUint32(b[24:], uint32(size))
	return b
}

// before sends the pre-handshake junk on pc; it stops when ctx ends (false then).
func (n *Noize) before(ctx context.Context, pc net.PacketConn, to net.Addr, forQUIC bool) bool {
	if n == nil {
		return true
	}
	for i := 0; i < n.Count; i++ {
		_, _ = pc.WriteTo(n.packet(i, forQUIC), to)
		if !waitCtx(ctx, time.Duration(between(n.GapLo, n.GapHi))*time.Millisecond) {
			return false
		}
	}
	return true
}

// afterAndEvery sends the post-handshake junk, then one now and then until stop closes.
func (n *Noize) afterAndEvery(pc net.PacketConn, to net.Addr, forQUIC bool, stop <-chan struct{}) {
	if n == nil || (n.After == 0 && n.Every == 0) {
		return
	}
	go func() {
		for i := 0; i < n.After; i++ {
			_, _ = pc.WriteTo(n.packet(i, forQUIC), to)
		}
		if n.Every == 0 {
			return
		}
		for {
			// a little jitter so the junk has no clock of its own
			d := n.Every + time.Duration(between(0, 4000))*time.Millisecond
			t := time.NewTimer(d)
			select {
			case <-stop:
				t.Stop()
				return
			case <-t.C:
				_, _ = pc.WriteTo(n.packet(0, forQUIC), to)
			}
		}
	}()
}
