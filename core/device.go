package core

import (
	"context"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Packet buffers: room for the largest packet a 1500-byte link carries plus the byte
// CONNECT-IP puts in front of it, so packets are sent where they were read.
const (
	headroom = 8
	bufSize  = 2048
)

var bufPool = sync.Pool{New: func() any { b := make([]byte, bufSize); return &b }}

func getBuf() *[]byte  { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) { bufPool.Put(b) }

// Packet is one IP packet in a pooled buffer: Data is (*Buf)[headroom:headroom+n].
type Packet struct {
	Buf  *[]byte
	Data []byte
}

func (p Packet) Free() { putBuf(p.Buf) }

// Device is one end where IP packets enter and leave a tunnel: the phone's TUN (with our
// own stack beside it) or a stack alone (the outer hop of a two-layer tunnel).
type Device interface {
	// Out delivers the packets to send through the tunnel; the reader frees each.
	Out() <-chan Packet
	// In takes one packet that came out of the tunnel.
	In(p []byte) error
	Close() error
}

// stackDevice is a Stack used as a whole device.
type stackDevice struct {
	st   *Stack
	out  chan Packet
	once sync.Once
}

func newStackDevice(st *Stack) *stackDevice {
	d := &stackDevice{st: st, out: make(chan Packet, 256)}
	go d.loop()
	return d
}

func (d *stackDevice) loop() {
	for {
		b := getBuf()
		n, err := d.st.ReadPacket((*b)[headroom:])
		if err != nil {
			putBuf(b)
			return
		}
		select {
		case d.out <- Packet{Buf: b, Data: (*b)[headroom : headroom+n]}:
		case <-d.st.ctx.Done():
			putBuf(b)
			return
		}
	}
}

func (d *stackDevice) Out() <-chan Packet { return d.out }
func (d *stackDevice) In(p []byte) error  { return d.st.WritePacket(p) }
func (d *stackDevice) Close() error {
	d.once.Do(func() { d.st.Close() })
	return nil
}

// tunExtras are what the TUN does itself before the tunnel sees a packet: destinations it
// drops, and DNS questions it answers by DoH through the tunnel.
type tunExtras struct {
	block  []netip.Prefix
	doh    string
	routes *Routes // what goes by the phone's own line, or nowhere (route.go)
	dns    []string
	ctx    context.Context
}

// tunDevice is the phone's TUN, with our own stack beside it on the same addresses:
// packets that come back to the stack's ports go to it, the rest to the phone.
type tunDevice struct {
	f      *os.File
	x      tunExtras
	dns    *dohRelay
	route  *router
	st     *Stack
	out    chan Packet
	ctx    context.Context
	cancel context.CancelFunc
	// bytes from the phone into the tunnel, and from the tunnel to the phone
	Up, Down atomic.Uint64
	once     sync.Once
}

// newTunDevice takes the TUN descriptor (the core closes it) and the stack.
func newTunDevice(fd int, st *Stack, x tunExtras) (*tunDevice, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	parent := x.ctx
	if parent == nil {
		parent = context.Background()
	}
	// the session's context is the parent: stopping it ends the device and its DoH questions
	ctx, cancel := context.WithCancel(parent)
	d := &tunDevice{x: x, st: st, out: make(chan Packet, perfProfile().Queue), ctx: ctx, cancel: cancel}
	r, err := newRouter(ctx, x.routes, x.dns, st, x.doh != "", func(p []byte) { _, _ = d.f.Write(p) })
	if err != nil {
		cancel()
		return nil, err
	}
	d.route = r
	d.f = os.NewFile(uintptr(fd), "tun") // from here on closed with the device
	if x.doh != "" {
		d.dns = newDoHRelay(ctx, x.doh, st, d.writeTun)
		logf("dns: the phone's questions go by DoH (%s) through the tunnel", x.doh)
	}
	go d.readTun()
	go d.readStack()
	return d, nil
}

func (d *tunDevice) send(p Packet) bool {
	select {
	case d.out <- p:
		return true
	case <-d.ctx.Done():
		p.Free()
		return false
	}
}

func (d *tunDevice) readTun() {
	for {
		b := getBuf()
		n, err := d.f.Read((*b)[headroom:])
		if err != nil {
			putBuf(b)
			if d.ctx.Err() == nil {
				logf("tun: read ended: %v", err)
				d.cancel()
			}
			return
		}
		if n == 0 {
			putBuf(b)
			continue
		}
		pkt := (*b)[headroom : headroom+n]
		if len(d.x.block) > 0 && blocked(pkt, d.x.block) {
			putBuf(b)
			continue
		}
		if d.route != nil && d.route.take(pkt) {
			putBuf(b)
			continue
		}
		// counted once it is not dropped: what goes up is what the tunnel (or the DoH relay) takes
		d.Up.Add(uint64(n))
		if d.dns != nil && d.dns.take(pkt) {
			putBuf(b)
			continue
		}
		if !d.send(Packet{Buf: b, Data: pkt}) {
			return
		}
	}
}

func (d *tunDevice) readStack() {
	for {
		b := getBuf()
		n, err := d.st.ReadPacket((*b)[headroom:])
		if err != nil {
			putBuf(b)
			return
		}
		if !d.send(Packet{Buf: b, Data: (*b)[headroom : headroom+n]}) {
			return
		}
	}
}

func (d *tunDevice) Out() <-chan Packet { return d.out }

func (d *tunDevice) In(p []byte) error {
	if ownsPort(p) {
		return d.st.WritePacket(p)
	}
	n, err := d.f.Write(p)
	if err == nil {
		d.Down.Add(uint64(n))
	}
	return err
}

// writeTun hands one packet to the phone.
func (d *tunDevice) writeTun(p []byte) {
	if n, err := d.f.Write(p); err == nil {
		d.Down.Add(uint64(n))
	}
}

// blocked says whether a packet's destination is in one of the prefixes.
func blocked(p []byte, block []netip.Prefix) bool {
	var dst netip.Addr
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		dst = netip.AddrFrom4([4]byte(p[16:20]))
	case len(p) >= 40 && p[0]>>4 == 6:
		dst = netip.AddrFrom16([16]byte(p[24:40]))
	default:
		return false
	}
	for _, b := range block {
		if b.Contains(dst) {
			return true
		}
	}
	return false
}

func (d *tunDevice) Close() error {
	d.once.Do(func() {
		d.cancel()
		if d.dns != nil {
			d.dns.Close()
		}
		if d.route != nil {
			d.route.Close()
		}
		_ = d.f.Close()
		_ = d.st.Close()
	})
	return nil
}

// Done ends when the TUN can no longer be read (the app closed it).
func (d *tunDevice) Done() <-chan struct{} { return d.ctx.Done() }
