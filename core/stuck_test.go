package core

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// silentGateway takes the QUIC handshake and never answers the tunnel request.
func silentGateway(t *testing.T) (netip.AddrPort, string) {
	t.Helper()
	cert, pemKey := serverCert(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	end := make(chan struct{})
	srv := &http3.Server{
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}),
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		EnableDatagrams: true,
		Handler:         http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-end }),
	}
	go srv.Serve(udp)
	t.Cleanup(func() { close(end); srv.Close(); udp.Close() })
	return udp.LocalAddr().(*net.UDPAddr).AddrPort(), pemKey
}

// freezer is a TCP relay that can stop reading: the network that swallows everything while the
// connection stays open.
type freezer struct {
	addr string
	mu   sync.Mutex
	cond *sync.Cond
	ice  bool
}

func newFreezer(t *testing.T, to string) *freezer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &freezer{addr: ln.Addr().String()}
	f.cond = sync.NewCond(&f.mu)
	t.Cleanup(func() { ln.Close(); f.set(false) })
	pipe := func(dst, src net.Conn) {
		defer dst.Close()
		defer src.Close()
		b := make([]byte, 16<<10)
		for {
			f.mu.Lock()
			for f.ice {
				f.cond.Wait()
			}
			f.mu.Unlock()
			n, err := src.Read(b)
			f.mu.Lock()
			for f.ice {
				f.cond.Wait()
			}
			f.mu.Unlock()
			if n > 0 {
				if _, err := dst.Write(b[:n]); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				up, err := net.Dial("tcp", to)
				if err != nil {
					c.Close()
					return
				}
				go pipe(up, c)
				pipe(c, up)
			}()
		}
	}()
	return f
}

func (f *freezer) set(on bool) {
	f.mu.Lock()
	f.ice = on
	f.mu.Unlock()
	f.cond.Broadcast()
}

// flood pushes packets into the tunnel until the test ends, so whatever writes to it has to wait.
func flood(t *testing.T, st *Stack) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for i := 0; i < 4; i++ {
		c, err := st.dialAddr(ctx, "udp", netip.MustParseAddrPort(farIP+":9"))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer c.Close()
			b := make([]byte, 1200)
			for ctx.Err() == nil {
				_ = c.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := c.Write(b); err != nil {
					time.Sleep(time.Millisecond)
				}
			}
		}()
	}
}

// stopsAtOnce: Stop returns quickly, the port is free, and the next session of the same port comes up.
func stopsAtOnce(t *testing.T, s *Session, socks string) {
	t.Helper()
	start := time.Now()
	s.Stop()
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("stopping took %v", d)
	}
	ln, err := net.Listen("tcp", socks)
	if err != nil {
		t.Fatalf("the port is still taken: %v\n%s", err, DrainLog())
	}
	ln.Close()
	select {
	case <-s.Done():
	case <-time.After(200 * time.Millisecond):
		t.Errorf("the session never ended\n%s", DrainLog())
	}
}

// 0.21.0 on a phone: the gateway took the handshake but not the tunnel request, the wait for its
// answer had no end, «stop» did nothing, and every later connect found the port taken.
func TestAGatewayThatNeverAnswersTheRequest(t *testing.T) {
	addr, key := silentGateway(t)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	acc, err := LoadAccount(filepath.Join(dir, "masque.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("its time ends", func(t *testing.T) {
		start := time.Now()
		_, err := dialMasque(context.Background(), acc, addr, MasqueOpts{Keepalive: 5 * time.Second}, 1500*time.Millisecond)
		if err == nil || !errorsIsDeadline(err) || time.Since(start) > 3*time.Second {
			t.Fatalf("%v after %v", err, time.Since(start))
		}
	})
	t.Run("stop", func(t *testing.T) {
		socks := freeTCPAddr(t)
		raw, _ := jsonMarshal(Config{Transport: "masque", Accounts: dir, TunFd: -1, Socks: socks, Peers: []string{addr.String()}, PeerWait: 30})
		s, err := Start(raw)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(700 * time.Millisecond)
		stopsAtOnce(t, s, socks)
	})
}

func errorsIsDeadline(err error) bool { return shortErr(err) == context.DeadlineExceeded.Error() }

// Whatever the network does while packets are waiting to go out, «stop» ends the session.
func TestStopWithADeadNetwork(t *testing.T) {
	t.Run("http3", func(t *testing.T) {
		r := newHandoffRig(t)
		s, socks := r.start(t, "", nil)
		waitReady(t, s)
		r.gw.block.Store(true)
		flood(t, s.stack)
		time.Sleep(700 * time.Millisecond)
		stopsAtOnce(t, s, socks)
	})
	t.Run("http2", func(t *testing.T) {
		addr, key, _ := h2Server(t, farStack(t))
		f := newFreezer(t, addr.String())
		dir := t.TempDir()
		masqueAccount(t, dir, "masque.json", key)
		socks := freeTCPAddr(t)
		raw, _ := jsonMarshal(Config{Transport: "masque", H2: true, Accounts: dir, TunFd: -1, Socks: socks, Peers: []string{f.addr}})
		s, err := Start(raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Stop)
		waitReady(t, s)
		f.set(true)
		flood(t, s.stack)
		time.Sleep(700 * time.Millisecond)
		stopsAtOnce(t, s, socks)
	})
	t.Run("the helper carries it", func(t *testing.T) {
		r := newHandoffRig(t)
		f := newFreezer(t, r.helper.addr)
		s, socks := r.start(t, "all", func(c *Config) { c.Helper.Config = "socks5://u:p@" + f.addr })
		waitReady(t, s)
		f.set(true)
		flood(t, s.stack)
		time.Sleep(700 * time.Millisecond)
		stopsAtOnce(t, s, socks)
	})
	t.Run("the helper freezes during the handshake", func(t *testing.T) {
		r := newHandoffRig(t)
		f := newFreezer(t, r.helper.addr)
		var once sync.Once
		s, socks := r.start(t, "", func(c *Config) { c.Helper.Config = "socks5://u:p@" + f.addr })
		waitFor(t, "no first tunnel", func() bool {
			if s.Status().Stage == "handshake" {
				once.Do(func() { f.set(true) })
				return true
			}
			return s.Status().State == "ready"
		})
		time.Sleep(300 * time.Millisecond)
		stopsAtOnce(t, s, socks)
	})
}
