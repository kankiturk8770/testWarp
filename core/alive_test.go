package core

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// forgetful is the way to a UDP gateway (a relay) that can forget the connections it carries, as a
// gateway does with a phone that slept: nothing more comes of them, while new ones work.
type forgetful struct {
	addr netip.AddrPort
	mu   sync.Mutex
	seen map[netip.AddrPort]net.Conn // the phone's address: its way on, or nil once forgotten
}

func newForgetful(t *testing.T, to netip.AddrPort) *forgetful {
	t.Helper()
	in, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &forgetful{addr: in.LocalAddr().(*net.UDPAddr).AddrPort(), seen: map[netip.AddrPort]net.Conn{}}
	t.Cleanup(func() { in.Close(); f.forget() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := in.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			f.mu.Lock()
			c, known := f.seen[from]
			if !known {
				c, err = net.Dial("udp4", to.String())
				if err != nil {
					f.mu.Unlock()
					return
				}
				f.seen[from] = c
				go func() {
					b := make([]byte, 2000)
					for {
						n, err := c.Read(b)
						if err != nil {
							return
						}
						_, _ = in.WriteToUDPAddrPort(b[:n], from)
					}
				}()
			}
			f.mu.Unlock()
			if c != nil {
				_, _ = c.Write(b[:n])
			}
		}
	}()
	return f
}

func (f *forgetful) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for a, c := range f.seen {
		if c != nil {
			c.Close()
			f.seen[a] = nil
		}
	}
}

// goolRig is Gool with its outer gateway behind a relay that can forget it.
func goolRig(t *testing.T, change func(*Config)) (*Session, string, *forgetful) {
	t.Helper()
	outer, inner := farStack(t), webStack(t, "10.8.0.1")
	addr, key := h3Server(t, outer)
	way := newForgetful(t, addr)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	spub := wgServerOn(t, outer, 2408, inner, cpriv.PublicKey().Bytes(), "10.8.0.2")
	a := &Account{Kind: "wg", ID: "t", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(cpriv.Bytes()),
		PeerPublic: base64.StdEncoding.EncodeToString(spub), V4: "10.8.0.2"}
	if err := a.Save(filepath.Join(dir, "wg.json")); err != nil {
		t.Fatal(err)
	}
	socks := freeTCPAddr(t)
	c := Config{Transport: "gool", Accounts: dir, TunFd: -1, Socks: socks, Peers: []string{way.addr.String()},
		InnerPeers: []string{farIP + ":2408"}, VerifyURLs: []string{"http://10.8.0.1/cdn-cgi/trace"}, Remember: ptr(false)}
	if change != nil {
		change(&c)
	}
	raw, _ := jsonMarshal(c)
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	waitReady(t, s)
	return s, socks, way
}

// fakeSleep makes the phone's clock of sleep the test's own.
func fakeSleep(t *testing.T) *atomic.Int64 {
	t.Helper()
	old, slept := sleptSoFar, new(atomic.Int64)
	sleptSoFar = func() time.Duration { return time.Duration(slept.Load()) }
	t.Cleanup(func() { sleptSoFar = old })
	return slept
}

func backWithin(t *testing.T, s *Session, socks, ip string, most time.Duration) {
	t.Helper()
	start, was := time.Now(), s.Status().Connects
	waitFor(t, "not back", func() bool { return s.Status().Connects > was && s.Status().State == "ready" })
	if d := time.Since(start); d > most {
		t.Fatalf("back after %v\n%s", d, DrainLog())
	}
	if got := getFrom(t, socks, ip, "back"); got != "hello /back" {
		t.Fatalf("got %q", got)
	}
}

// 0.21.0 on a phone: every few minutes of the night the outer tunnel of Gool was gone, and the inner
// one walked round its gateways for 30 to 95 seconds before anyone noticed.
func TestADeadOuterTunnelIsNoticed(t *testing.T) {
	t.Run("on waking", func(t *testing.T) {
		slept := fakeSleep(t)
		s, socks, way := goolRig(t, nil)
		way.forget()
		slept.Add(int64(3 * time.Minute))
		backWithin(t, s, socks, "10.8.0.1", 8*time.Second)
	})
	t.Run("by the inner one", func(t *testing.T) {
		s, socks, way := goolRig(t, func(c *Config) { c.Health, c.VerifyWait = 1, 1 })
		way.forget()
		backWithin(t, s, socks, "10.8.0.1", 9*time.Second)
	})
}

// wakeUp starts a session whose gateway is behind way, then lets the phone sleep: once with a gateway
// that still knows the connection (nothing may change), once with one that forgot it.
func wakeUp(t *testing.T, c Config, way *forgetful, settle time.Duration, forget bool) {
	t.Helper()
	slept := fakeSleep(t)
	c.TunFd, c.Socks, c.Peers = -1, freeTCPAddr(t), []string{way.addr.String()}
	raw, _ := jsonMarshal(c)
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	waitReady(t, s)
	time.Sleep(settle)
	if forget {
		way.forget()
		slept.Add(int64(3 * time.Minute))
		backWithin(t, s, c.Socks, farIP, 8*time.Second)
		return
	}
	slept.Add(int64(time.Minute))
	time.Sleep(1600 * time.Millisecond)
	if st := s.Status(); st.State != "ready" || st.Connects != 1 {
		t.Fatalf("a healthy tunnel was dropped: %+v\n%s", st, DrainLog())
	}
	if got := getViaSocks(t, c.Socks, "awake"); got != "hello /awake" {
		t.Fatalf("got %q", got)
	}
}

func TestMasqueOnWaking(t *testing.T) {
	for _, forget := range []bool{false, true} {
		t.Run(map[bool]string{false: "remembered", true: "forgotten"}[forget], func(t *testing.T) {
			addr, key := h3Server(t, farStack(t))
			dir := t.TempDir()
			masqueAccount(t, dir, "masque.json", key)
			wakeUp(t, Config{Transport: "masque", Accounts: dir}, newForgetful(t, addr), 0, forget)
		})
	}
}

// WireGuard makes no second handshake within five seconds of the last.
func TestWireGuardOnWaking(t *testing.T)          { wakeWG(t, false) }
func TestWireGuardOnWakingForgotten(t *testing.T) { wakeWG(t, true) }

func wakeWG(t *testing.T, forget bool) {
	dir := t.TempDir()
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	port, spub := wgServer(t, cpriv.PublicKey().Bytes())
	writeWGAccount(t, dir, "wg.json", cpriv, spub, port)
	way := newForgetful(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)))
	wakeUp(t, Config{Transport: "wg", Accounts: dir}, way, 5200*time.Millisecond, forget)
}

// layersOn puts the inner gateway of a two-layer tunnel behind the handoff rig's far end.
func layersOn(t *testing.T, r *handoffRig, transport string) func(*Config) {
	t.Helper()
	inner := webStack(t, "10.8.0.1", r.pings...)
	if transport == "gool" {
		cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		spub := wgServerOn(t, r.far, 2408, inner, cpriv.PublicKey().Bytes(), "10.8.0.2")
		a := &Account{Kind: "wg", ID: "t", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(cpriv.Bytes()),
			PeerPublic: base64.StdEncoding.EncodeToString(spub), V4: "10.8.0.2", EndpointV4: farIP}
		if err := a.Save(filepath.Join(r.dir, "wg.json")); err != nil {
			t.Fatal(err)
		}
	} else {
		// the inner gateway speaks HTTP/3 and HTTP/2 on one port, as Cloudflare's do
		pc, err := r.far.ListenUDPPort(443)
		if err != nil {
			t.Fatal(err)
		}
		_, key := h3ServerOn(t, pc, inner)
		fa, proto := fullAddr(netip.MustParseAddrPort(farIP + ":443"))
		ln, err := gonet.ListenTCP(r.far.s, fa, proto)
		if err != nil {
			t.Fatal(err)
		}
		h2ServerOn(t, ln, inner)
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalECPrivateKey(priv)
		a := &Account{Kind: "masque", ID: "t", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(der), PeerPublic: key, V4: "10.8.0.2"}
		if err := a.Save(filepath.Join(r.dir, "masque2.json")); err != nil {
			t.Fatal(err)
		}
	}
	port := map[string]string{"gool": ":2408", "mim": ":443"}[transport]
	return func(c *Config) {
		c.Transport, c.VerifyURLs, c.InnerPeers = transport, []string{"http://10.8.0.1/cdn-cgi/trace"}, []string{farIP + port}
	}
}

// The own line takes only QUIC's smallest packets: the tunnel says so to TCP and is used all the same,
// and MiM's inner tunnel is made over TCP.
func TestMovedTunnelWithSmallPacketsOnly(t *testing.T) {
	long := strings.Repeat("x", 6000)
	for _, tr := range []string{"masque", "gool", "mim"} {
		t.Run(tr, func(t *testing.T) {
			r := newHandoffRig(t)
			r.gw.max.Store(1230)
			ip := farIP
			var change func(*Config)
			if tr != "masque" {
				ip, change = "10.8.0.1", layersOn(t, r, tr)
			}
			// packets that do not fit get no answer (a real path tells nobody either)
			s, socks := r.start(t, "", change)
			st := waitReady(t, s)
			if st.Path != "direct" || (tr == "mim" && !strings.HasSuffix(st.Detail, "→ MASQUE HTTP/2")) {
				t.Fatalf("status %+v\n%s", st, DrainLog())
			}
			if got := getFrom(t, socks, ip, long); got != "hello /"+long {
				t.Fatalf("got %d bytes", len(got))
			}
		})
	}
}

// 0.21.0 on a phone: a tunnel that answered one small question on the own line counted as up, and MiM
// asked every inner gateway for 40 seconds. What carries no traffic is no tunnel.
func TestMovedTunnelThatCarriesNothing(t *testing.T) {
	r := newHandoffRig(t)
	drop := func(p []byte) bool { return r.gw.fromOut.Load() > 0 && len(p) > 20 && p[9] == 6 } // TCP, once moved
	farDrops.Store(&drop)
	t.Cleanup(func() { farDrops.Store(nil) })
	old := movedTry
	movedTry = 1200 * time.Millisecond
	t.Cleanup(func() { movedTry = old })
	t.Run("handshake", func(t *testing.T) {
		start := time.Now()
		s, _ := r.start(t, "handshake", func(c *Config) { c.Peers = append(c.Peers, r.peer.String()) })
		waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
		if st := s.Status(); st.Code != "HANDOFF_FAILED" || time.Since(start) > 12*time.Second || st.Why == nil || st.Why.Cause != causeMovedDead {
			t.Fatalf("%v: %+v\n%s", time.Since(start), st, DrainLog())
		}
		waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
	})
	t.Run("auto", func(t *testing.T) {
		s, socks := r.start(t, "auto", nil)
		if st := waitReady(t, s); st.Path != "helper" || st.Detail != "MASQUE HTTP/2" {
			t.Fatalf("status %+v", st)
		}
		if got := getViaSocks(t, socks, "h"); got != "hello /h" {
			t.Fatalf("got %q", got)
		}
	})
}

// A gateway that carried nothing before the move either is a bad gateway, not a move that failed.
func TestAGatewayThatCarriesNothingIsNotAFailedMove(t *testing.T) {
	r := newHandoffRig(t)
	drop := func([]byte) bool { return true }
	farDrops.Store(&drop)
	t.Cleanup(func() { farDrops.Store(nil) })
	oldTry, oldSettle := movedTry, moveSettle
	movedTry, moveSettle = time.Second, 500*time.Millisecond
	t.Cleanup(func() { movedTry, moveSettle = oldTry, oldSettle })
	s, _ := r.start(t, "handshake", nil)
	// six connections, for it may be their way that carries nothing; three seconds each
	waitFor(t, "no third connection", func() bool { return r.helper.all.Load() >= 3 })
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	if st := s.Status(); st.Code == "HANDOFF_FAILED" || !strings.Contains(st.Error, "before the move") || st.Why == nil || st.Why.Cause != causeNoTraffic {
		t.Fatalf("status %+v", st)
	}
}
