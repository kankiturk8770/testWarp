package core

import (
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
)

// shapeBind sits between the WireGuard engine and its socket. It can
//   - stamp a Zero Trust team's client id into bytes 1..3 of every packet we send (Cloudflare
//     reads the device from there) and clear them on the way in, so the engine sees plain
//     WireGuard;
//   - send junk (Noize) before our handshake, after the gateway's answer, and beside the
//     keepalives.
type shapeBind struct {
	conn.Bind
	clientID []byte // 3 bytes, or nil
	junk     *Noize

	mu      sync.Mutex
	lastEP  conn.Endpoint
	stop    chan struct{}
	stopped bool
	sent    int // junk after the answer, so far
	ticking bool
}

func newShapeBind(inner conn.Bind, clientID []byte, junk *Noize) conn.Bind {
	if len(clientID) < 3 && junk == nil {
		return inner
	}
	b := &shapeBind{Bind: inner, junk: junk, stop: make(chan struct{})}
	if len(clientID) >= 3 {
		b.clientID = clientID[:3]
	}
	return b
}

func (b *shapeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	if b.stopped {
		b.stopped, b.ticking, b.stop = false, false, make(chan struct{})
	}
	b.mu.Unlock()
	out := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		fn := fn
		out[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				pkt := packets[j][:sizes[j]]
				if len(pkt) < 4 {
					continue
				}
				if b.clientID != nil && pkt[0] >= 1 && pkt[0] <= 4 {
					pkt[1], pkt[2], pkt[3] = 0, 0, 0
				}
				if pkt[0] == 2 && b.junk != nil {
					b.afterAnswer(eps[j])
				}
			}
			return n, err
		}
	}
	return out, p, nil
}

func (b *shapeBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, buf := range bufs {
		if len(buf) < 4 {
			continue
		}
		if b.junk != nil && buf[0] == 1 {
			// our handshake initiation: junk first
			b.mu.Lock()
			b.lastEP = ep
			b.sent = 0
			b.mu.Unlock()
			// spaced a little, as the level says, never one burst
			for i := 0; i < b.junk.Count; i++ {
				_ = b.Bind.Send([][]byte{b.junk.packet(i, false)}, ep)
				time.Sleep(time.Duration(between(b.junk.GapLo, b.junk.GapHi)) * time.Millisecond)
			}
		}
		if b.clientID != nil && buf[0] >= 1 && buf[0] <= 4 {
			buf[1], buf[2], buf[3] = b.clientID[0], b.clientID[1], b.clientID[2]
		}
	}
	return b.Bind.Send(bufs, ep)
}

// afterAnswer sends the junk that follows a handshake, once per handshake, and starts the
// junk beside the keepalives.
func (b *shapeBind) afterAnswer(ep conn.Endpoint) {
	b.mu.Lock()
	if b.sent > 0 || b.stopped {
		b.mu.Unlock()
		return
	}
	b.sent = 1
	if b.lastEP == nil {
		b.lastEP = ep
	}
	target := b.lastEP
	first := !b.ticking
	b.ticking = true
	stop := b.stop
	b.mu.Unlock()
	go func() {
		for i := 0; i < b.junk.After; i++ {
			_ = b.Bind.Send([][]byte{b.junk.packet(i, false)}, target)
			time.Sleep(time.Duration(between(b.junk.GapLo, b.junk.GapHi)) * time.Millisecond)
		}
	}()
	if b.junk.Every > 0 && first {
		go b.every(stop)
	}
}

func (b *shapeBind) every(stop chan struct{}) {
	for {
		t := time.NewTimer(b.junk.Every + time.Duration(between(0, 4000))*time.Millisecond)
		select {
		case <-stop:
			t.Stop()
			return
		case <-t.C:
		}
		b.mu.Lock()
		ep := b.lastEP
		b.mu.Unlock()
		if ep != nil {
			_ = b.Bind.Send([][]byte{b.junk.packet(0, false)}, ep)
		}
	}
}

func (b *shapeBind) Close() error {
	b.mu.Lock()
	if !b.stopped {
		b.stopped = true
		close(b.stop)
	}
	b.mu.Unlock()
	return b.Bind.Close()
}
