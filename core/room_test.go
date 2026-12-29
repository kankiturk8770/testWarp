package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
)

// 0.22.0 on a phone: once a tunnel had moved to the own line, large UDP packets of the gateway never
// came through it (TCP did). WireGuard in there shook hands and carried nothing, an inner QUIC never
// answered. Every protocol has to live with that.
func TestInsideATunnelThatMoved(t *testing.T) {
	long := strings.Repeat("x", 6000)
	disguise := &AWG{Jc: 3, Jmin: 20, Jmax: 40, I: []string{"<r 60>"}}
	for _, c := range []struct {
		name   string
		change func(t *testing.T, r *handoffRig) func(*Config)
		detail string
	}{
		{"gool", func(t *testing.T, r *handoffRig) func(*Config) { return layersOn(t, r, "gool") }, "MASQUE HTTP/3 → WireGuard plain"},
		{"mim", func(t *testing.T, r *handoffRig) func(*Config) { return layersOn(t, r, "mim") }, "MASQUE HTTP/3 → MASQUE HTTP/2"},
		{"awg", func(t *testing.T, r *handoffRig) func(*Config) {
			gool := layersOn(t, r, "gool")
			return func(c *Config) {
				gool(c)
				c.Transport, c.Peers, c.InnerPeers, c.AWG, c.Helper.Outer = "wg", c.InnerPeers, nil, disguise, []string{r.peer.String()}
			}
		}, "Amnezia · full disguise"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newHandoffRig(t)
			change := c.change(t, r)
			// what a DATAGRAM in QUIC's smallest packet cannot carry; TCP's path is told its size
			drop := func(p []byte) bool { return r.gw.fromOut.Load() > 0 && len(p) > 1154 && p[9] != 6 }
			farBack.Store(&drop)
			t.Cleanup(func() { farBack.Store(nil) })
			start := time.Now()
			s, socks := r.start(t, "", change)
			st := waitReady(t, s)
			if st.Path != "direct" || !strings.HasSuffix(st.Detail, c.detail) || time.Since(start) > 5*time.Second {
				t.Fatalf("%v: %+v\n%s", time.Since(start), st, DrainLog())
			}
			if got := getFrom(t, socks, "10.8.0.1", long); got != "hello /"+long {
				t.Fatalf("got %d bytes", len(got))
			}
			waitFor(t, "the size of the own line's packets is not told", func() bool {
				return strings.Contains(DrainLog(), "packets of up to 1150 bytes come through")
			})
		})
	}
}

// The largest packet that is asked about and comes back whole is what counts.
func TestMeasure(t *testing.T) {
	addr, key := h3Server(t, farStack(t))
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	raw, _ := jsonMarshal(Config{Transport: "masque", Accounts: dir, TunFd: -1, Peers: []string{addr.String()}, Socks: "127.0.0.1:0"})
	for _, c := range []struct{ most, want int }{{0, wholeRoom}, {1240, 1228}, {1160, movedRoom}, {20, 0}} {
		drop := func(p []byte) bool { return c.most > 0 && len(p) > c.most && p[9] == 1 }
		farBack.Store(&drop)
		t.Cleanup(func() { farBack.Store(nil) })
		s, err := Start(raw)
		if err != nil {
			t.Fatal(err)
		}
		waitReady(t, s)
		s.Stop()
		acc, _ := LoadAccount(dir + "/masque.json")
		ctx, cancel := context.WithCancel(context.Background())
		mt, err := dialMasque(ctx, acc, addr, MasqueOpts{PacketSize: handoffPacket}, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		st, err := NewStack([]netip.Addr{netip.MustParseAddr(nearIP)}, 1280, nil)
		if err != nil {
			t.Fatal(err)
		}
		dev := newStackDevice(st)
		go pumpMasque(ctx, dev, mt)
		if n := mt.measure(ctx, netip.MustParseAddr(nearIP), netip.MustParseAddr(farIP)); n != c.want {
			t.Fatalf("with %d: %d, not %d", c.most, n, c.want)
		}
		cancel()
		_ = dev.Close()
	}
}

func TestTooBig(t *testing.T) {
	src, dst := netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("1.2.3.4:443")
	p := ipv4UDP(src, dst, make([]byte, 1200))
	if tooBig(p, 1088) != nil {
		t.Fatal("a packet that may be cut is let through")
	}
	p[6] = 0x40
	if tooBig(p, len(p)) != nil {
		t.Fatal("it fits")
	}
	b := tooBig(p, 1088)
	if len(b) != 56 || b[9] != 1 || b[20] != 3 || b[21] != 4 || binary.BigEndian.Uint16(b[26:]) != 1088 ||
		netip.AddrFrom4([4]byte(b[12:16])) != dst.Addr() || netip.AddrFrom4([4]byte(b[16:20])) != src.Addr() ||
		string(b[28:]) != string(p[:28]) || ipSum(0, b[:20]) != 0 || ipSum(0, b[20:]) != 0 {
		t.Fatalf("%x", b)
	}
	for _, room := range []int{wholeRoom, movedRoom} {
		if n := insideWG(room); n%16 != 0 || n+wgHeaders > room || n+16+wgHeaders <= room {
			t.Fatal(room, n)
		}
	}
}

// 0.22.0 on a phone: a WireGuard server of the user's kept the addresses of Cloudflare's gateways for
// itself on TCP. It carries UDP, so the handshake goes through it as it is.
func TestWireGuardHelperWithoutTCP(t *testing.T) {
	r := newHandoffRig(t)
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	pc.Close()
	pub := wgServerBind(t, conn.NewDefaultBind(), port, r.first, cpriv.PublicKey().Bytes(), nearIP)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nMTU = 1280\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%d\n",
		base64.StdEncoding.EncodeToString(cpriv.Bytes()), nearIP, base64.StdEncoding.EncodeToString(pub), port)
	s, socks := r.start(t, "handshake", func(c *Config) {
		c.Helper.Config, c.Helper.Boot = conf, []string{netip.AddrPortFrom(r.peer.Addr(), 1).String()}
	})
	if st := waitReady(t, s); st.Path != "direct" || st.Way != "move" {
		t.Fatalf("%+v", st)
	}
	if got := getViaSocks(t, socks, "h"); got != "hello /h" {
		t.Fatalf("got %q", got)
	}
	if l := DrainLog(); !strings.Contains(l, "as plain UDP") {
		t.Fatal(l)
	}
	s.Stop()
	// «تست» of the same config says that it works
	old := checkGateways
	checkGateways = []netip.AddrPort{r.peer}
	defer func() { checkGateways = old }()
	file := filepath.Join(r.dir, "masque.json")
	h, err := ParseHelper(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !gatewayOverUDP(t.Context(), h, file) {
		t.Fatal("the test of the config does not try UDP")
	}
	checkGateways = []netip.AddrPort{netip.AddrPortFrom(r.peer.Addr(), 1)}
	start := time.Now()
	if gatewayOverUDP(t.Context(), h, file) || time.Since(start) > 7*time.Second {
		t.Fatal("nobody is there")
	}
	// neither TCP nor UDP: the server's own fault, told at once
	r2 := newHandoffRig(t)
	r2.gw.in.Close()
	s, _ = r2.start(t, "handshake", func(c *Config) {
		c.Helper.Config, c.Helper.Boot = conf, []string{netip.AddrPortFrom(r.peer.Addr(), 1).String()}
		c.Peers = append(c.Peers, "10.1.1.1:443")
	})
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	if st := s.Status(); st.Code != "HELPER_FAILED" && st.Code != "HELPER_NO_CLOUDFLARE" {
		t.Fatalf("%+v", st)
	}
}
