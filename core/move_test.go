package core

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// Reading the own line and the old way through one socket: every packet comes once, from whichever way,
// and what was let go is not read any more.
func TestSwitchConnReadsBothWays(t *testing.T) {
	gate, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	peer := gate.LocalAddr().(*net.UDPAddr).AddrPort()
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sc := newSwitchConn(peer, u)
	defer sc.Close()
	got := make(chan string, 64)
	go func() {
		b := make([]byte, 100)
		for {
			n, from, err := sc.ReadFrom(b)
			if err != nil {
				close(got)
				return
			}
			if from.String() != peer.String() {
				t.Errorf("from %v", from)
			}
			got <- string(b[:n])
		}
	}()
	wait := func(want string) {
		t.Helper()
		select {
		case s := <-got:
			if s != want {
				t.Fatalf("%q, not %q", s, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no %q", want)
		}
	}
	gate.WriteTo([]byte("old 1"), u.LocalAddr())
	wait("old 1")
	l, err := listenOwn(peer, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	sc.readToo(l)
	sc.goBy(l)
	gate.WriteTo([]byte("old 2"), u.LocalAddr()) // the reader is still in the old way: it changes over now
	wait("old 2")
	if _, err := sc.WriteTo([]byte("up"), sc.addr); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 10)
	_ = gate.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, own, err := gate.ReadFrom(b)
	if err != nil || own.String() == u.LocalAddr().String() {
		t.Fatalf("written by %v: %v", own, err)
	}
	for range 5 {
		gate.WriteTo([]byte("own"), own)
		wait("own")
		gate.WriteTo([]byte("old"), u.LocalAddr())
		wait("old")
	}
	sc.letGo()
	gate.WriteTo([]byte("late"), u.LocalAddr())
	gate.WriteTo([]byte("own"), own)
	wait("own")
	select {
	case s := <-got:
		t.Fatalf("%q came by the way that was let go", s)
	case <-time.After(100 * time.Millisecond):
	}
	if m := l.got.all.Load(); m != 6 {
		t.Fatalf("%d packets counted by the own line", m)
	}
}
