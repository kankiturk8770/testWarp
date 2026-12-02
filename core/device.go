package core

import (
	"context"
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

// tunDevice is the phone's TUN, with our own stack beside it on the same addresses:
// packets that come back to the stack's ports go to it, the rest to the phone.
type tunDevice struct {
	f      *os.File
	st     *Stack
	out    chan Packet
	ctx    context.Context
	cancel context.CancelFunc
	// bytes from the phone into the tunnel, and from the tunnel to the phone
	Up, Down atomic.Uint64
	once     sync.Once
}

// newTunDevice takes the TUN descriptor (the core closes it) and the stack.
func newTunDevice(fd int, st *Stack) (*tunDevice, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &tunDevice{f: os.NewFile(uintptr(fd), "tun"), st: st, out: make(chan Packet, 512), ctx: ctx, cancel: cancel}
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
		d.Up.Add(uint64(n))
		if !d.send(Packet{Buf: b, Data: (*b)[headroom : headroom+n]}) {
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

func (d *tunDevice) Close() error {
	d.once.Do(func() {
		d.cancel()
		_ = d.f.Close()
		_ = d.st.Close()
	})
	return nil
}

// Done ends when the TUN can no longer be read (the app closed it).
func (d *tunDevice) Done() <-chan struct{} { return d.ctx.Done() }
