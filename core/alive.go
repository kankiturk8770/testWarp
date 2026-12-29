package core

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// How a tunnel that died without a word is noticed soon. A phone that sleeps stops every timer of
// the core with it: the gateway forgets the connection meanwhile, and on waking nothing here knows.
// 0.21.0 on a phone: Gool then walked round its inner gateways for 30 to 95 seconds before the outer
// tunnel's own timeout ended, every few minutes of the night.

// pulse wakes everyone who waits on its channel, once per fire.
type pulse struct {
	mu sync.Mutex
	ch chan struct{}
}

// C is closed by the next fire. A caller takes the next one before it looks at what it was woken
// for, so nothing is missed.
func (p *pulse) C() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ch == nil {
		p.ch = make(chan struct{})
	}
	return p.ch
}

func (p *pulse) fire() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ch != nil {
		close(p.ch)
		p.ch = nil
	}
}

var (
	// a sleep shorter than this is no reason to look
	sleepLong = 10 * time.Second
	// how long a tunnel gets to show a sign of life
	pingWait = 4 * time.Second
)

// sleptSoFar is how long the machine has been asleep since it started: the clock that goes on in
// sleep (as the gateway's does) less the one that stops (as our timers do).
var sleptSoFar = func() time.Duration {
	var boot, mono unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono) != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil {
		return 0
	}
	return time.Duration(boot.Nano() - mono.Nano())
}

// noticeSleep tells the session's tunnels when the phone wakes up.
func (s *Session) noticeSleep(slept func() time.Duration) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for last := slept(); ; {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		now := slept()
		if now-last > sleepLong {
			s.slept.fire()
		}
		last = now
	}
}

var errSilent = errors.New("no sign of life")

// alive asks a tunnel's gateway for a sign of life. True as well when it cannot be asked.
func alive(ctx context.Context, ping func(context.Context) error) bool {
	if ping == nil {
		return true
	}
	pctx, cancel := context.WithTimeout(ctx, pingWait)
	defer cancel()
	return ping(pctx) == nil || ctx.Err() != nil
}

// signOfLife calls send now and every second until seen says yes, or ctx ends.
func signOfLife(ctx context.Context, send func(), seen func() bool) error {
	again, look := time.NewTicker(time.Second), time.NewTicker(40*time.Millisecond)
	defer again.Stop()
	defer look.Stop()
	send()
	for {
		select {
		case <-ctx.Done():
			return errSilent
		case <-again.C:
			send()
		case <-look.C:
			if seen() {
				return nil
			}
		}
	}
}

// pingPacket is a small packet for the tunnel to carry; the gateway acknowledges it whatever becomes
// of it. Nil when the account has no IPv4 address.
func pingPacket(acc *Account) []byte {
	src, ok := accountV4(acc)
	if !ok {
		return nil
	}
	return dnsQuestion(src, netip.MustParseAddrPort("1.1.1.1:53"), 0, 0, false)
}

// accountV4 is the account's IPv4 address in the tunnel.
func accountV4(acc *Account) (netip.Addr, bool) {
	addrs, _ := accountAddrs(acc)
	for _, a := range addrs {
		if a.Is4() {
			return a, true
		}
	}
	return netip.Addr{}, false
}
