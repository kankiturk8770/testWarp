package core

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// quicheGate is the gateway of a handoff test on quiche, the QUIC library Cloudflare publishes: what a
// moved connection meets there is not what quic-go's own server does.
type quicheGate struct {
	mu   sync.Mutex
	log  []string
	ways [2]*lineWay // through the first tunnel, the phone's own line
}

// lineWay is one way to the gateway: how long a packet takes on it, and what is lost.
type lineWay struct {
	delay    time.Duration
	up, down atomic.Int64
	bytes    atomic.Int64
	drop     atomic.Pointer[func(up bool, n int) bool]
	// astray, when set, says of what the gateway sends by this way that it goes by the other one
	astray atomic.Pointer[func(n int) bool]
	back   atomic.Pointer[func([]byte)] // to the newest flow of this way
}

func (q *quicheGate) lines() string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return strings.Join(q.log, "\n")
}

// late hands packets over after d, in their order.
func late(d time.Duration, to func([]byte)) func([]byte) {
	type p struct {
		b  []byte
		at time.Time
	}
	ch := make(chan p, 4096)
	go func() {
		for x := range ch {
			time.Sleep(time.Until(x.at))
			to(x.b)
		}
	}()
	return func(b []byte) {
		select {
		case ch <- p{append([]byte(nil), b...), time.Now().Add(d)}:
		default:
		}
	}
}

func (q *quicheGate) relay(t *testing.T, c net.PacketConn, w *lineWay, server string) {
	var mu sync.Mutex
	flows := map[string]func([]byte){}
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if d := w.drop.Load(); d != nil && (*d)(true, n) {
				continue
			}
			w.up.Add(1)
			mu.Lock()
			send := flows[from.String()]
			if send == nil {
				u, err := net.Dial("udp", server)
				if err != nil {
					t.Error(err)
					return
				}
				t.Cleanup(func() { u.Close() })
				send = late(w.delay, func(b []byte) { _, _ = u.Write(b) })
				flows[from.String()] = send
				back := late(w.delay, func(b []byte) { _, _ = c.WriteTo(b, from) })
				w.back.Store(&back)
				go func() {
					b := make([]byte, 2000)
					for {
						n, err := u.Read(b)
						if err != nil {
							return
						}
						if d := w.drop.Load(); d != nil && (*d)(false, n) {
							continue
						}
						if a := w.astray.Load(); a != nil && (*a)(n) {
							if o := q.ways[0]; o != w && o.back.Load() != nil {
								o.down.Add(1)
								(*o.back.Load())(b[:n])
								continue
							}
						}
						w.down.Add(1)
						w.bytes.Add(int64(n))
						back(b[:n])
					}
				}()
			}
			mu.Unlock()
			send(b[:n])
		}
	}()
}

// newQuicheRig is newHandoffRig with the gateway on quiche (KANKI_QGATE names its program, see
// quichegate/), its two ways as long as a phone's.
func newQuicheRig(t *testing.T, env ...string) (*handoffRig, *quicheGate) {
	bin := os.Getenv("KANKI_QGATE")
	if bin == "" {
		t.Skip("KANKI_QGATE is not set")
	}
	r := newHandoffRig(t)
	q := &quicheGate{ways: [2]*lineWay{{delay: 75 * time.Millisecond}, {delay: 40 * time.Millisecond}}}
	dir := t.TempDir()
	cert, pemKey := serverCert(t)
	writeCert(t, dir, cert)
	masqueAccount(t, r.dir, "masque.json", pemKey)
	masqueAccount(t, r.dir, personalFirst, pemKey) // the first tunnel's own device
	farU, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { farU.Close() })
	cmd := exec.Command(bin, "127.0.0.1:0", farU.LocalAddr().String(), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	cmd.Env = append(os.Environ(), env...)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	sc := bufio.NewScanner(out)
	var listen, packets string
	for (listen == "" || packets == "") && sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		switch k {
		case "listen":
			listen = v
		case "packets":
			packets = v
		}
	}
	go func() {
		for sc.Scan() {
			q.mu.Lock()
			q.log = append(q.log, sc.Text())
			q.mu.Unlock()
		}
	}()
	pk := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(packets))
	go func() {
		b := make([]byte, 2000)
		for {
			n, _, err := farU.ReadFrom(b)
			if err != nil {
				return
			}
			_ = r.far.WritePacket(append([]byte(nil), b[:n]...))
		}
	}()
	go func() {
		b := make([]byte, 2000)
		for {
			n, err := r.far.ReadPacket(b)
			if err != nil {
				return
			}
			_, _ = farU.WriteTo(b[:n], pk)
		}
	}()
	// the gateway's own two sockets, beside the ones of the rig
	ip := r.peer.Addr()
	own, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { own.Close() })
	port := uint16(own.LocalAddr().(*net.UDPAddr).Port)
	fa, proto := fullAddr(netip.AddrPortFrom(ip, port))
	in, err := gonet.DialUDP(r.first.s, &fa, nil, proto)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	r.peer = netip.AddrPortFrom(ip, port)
	q.relay(t, in, q.ways[0], listen)
	q.relay(t, own, q.ways[1], listen)
	return r, q
}

func writeCert(t *testing.T, dir string, c tls.Certificate) {
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*pem.Block{"cert.pem": {Type: "CERTIFICATE", Bytes: c.Certificate[0]}, "key.pem": {Type: "PRIVATE KEY", Bytes: key}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// What a phone's own line can do to a tunnel that moves to it, on Cloudflare's own library.
func TestQuicheMove(t *testing.T) {
	small := func(up bool, n int) bool { return !up && n > 1210 }
	const probed, swapped = "(asked first, against its wish)", "(swapped, "
	for _, c := range []struct {
		name   string
		env    string
		drop   func(up bool, n int) bool
		astray func(n int) bool
		mode   string
		path   string
		log    []string
	}{
		{"a good line", "", nil, nil, "handshake", "direct", []string{probed, "the config is off"}},
		// without a spare connection ID there is nothing to ask with
		{"no spare ID", "QGATE_SPARE=0", nil, nil, "handshake", "direct", []string{swapped + "no spare connection ID)", "the config is off"}},
		{"a tenth is lost", "", func(bool, int) bool { return rand.IntN(10) == 0 }, nil, "handshake", "direct", []string{"the config is off"}},
		// the phone of 0.23.1: small answers by the own line, large ones by the way the connection came by
		{"large answers by the config", "", nil, func(n int) bool { return n >= 1200 }, "handshake", "both", []string{"goes on by the config", "which stays on"}},
		{"the same without a spare ID", "QGATE_SPARE=0", nil, func(n int) bool { return n >= 1200 }, "handshake", "both", []string{"goes on by the config", "which stays on"}},
		{"every other answer by the config", "", nil, func(int) bool { return rand.IntN(2) == 0 }, "handshake", "", []string{"which stays on"}},
		{"a line without large packets", "", small, nil, "auto", "helper", []string{"now «whole»"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, q := newQuicheRig(t, c.env)
			if c.drop != nil {
				q.ways[1].drop.Store(&c.drop)
			}
			if c.astray != nil {
				q.ways[1].astray.Store(&c.astray)
			}
			start := time.Now()
			s, socks := r.start(t, c.mode, nil)
			st := waitReady(t, s)
			took := time.Since(start)
			long := strings.Repeat("x", 6000)
			for range 3 {
				if got := getFrom(t, socks, farIP, long); got != "hello /"+long {
					t.Fatalf("got %d bytes", len(got))
				}
			}
			log := ""
			for end := time.Now().Add(5 * time.Second); slices.ContainsFunc(c.log, func(l string) bool { return !strings.Contains(log, l) }); time.Sleep(20 * time.Millisecond) {
				if log += DrainLog(); time.Now().After(end) {
					t.Fatalf("not all of %q in the log after %v:\n%s\n%s", c.log, took, log, q.lines())
				}
			}
			if c.path != "" && (st.Path != c.path || s.Status().Path != c.path) {
				t.Fatalf("%+v\n%s\n%s", st, log, q.lines())
			}
			on := strings.Contains(log, "which stays on") || c.mode == "auto"
			if open := r.helper.open.Load() > 0; open != on {
				t.Fatalf("the helper is connected: %v\n%s", open, log)
			}
			// the tunnel lives on whatever became of the old way
			if got := getViaSocks(t, socks, "still"); got != "hello /still" {
				t.Fatalf("got %q", got)
			}
			t.Logf("ready after %d ms, path %s", took.Milliseconds(), st.Path)
			if os.Getenv("KANKI_QLOG") != "" {
				t.Log("\n" + log + "\n" + q.lines())
			}
		})
	}
}

// Every protocol inside a tunnel that moved there.
func TestQuicheInside(t *testing.T) {
	disguise := &AWG{Jc: 3, Jmin: 20, Jmax: 40, I: []string{"<r 60>"}}
	for _, c := range []struct {
		name, layers, detail string
		change               func(c *Config)
	}{
		{"AWG", "gool", "Amnezia · full disguise", func(c *Config) { c.Transport, c.Peers, c.InnerPeers, c.AWG = "wg", c.InnerPeers, nil, disguise }},
		{"WG", "gool", "WireGuard plain", func(c *Config) { c.Transport, c.Peers, c.InnerPeers = "wg", c.InnerPeers, nil }},
		{"M-H2", "mim", "MASQUE HTTP/2", func(c *Config) { c.Transport, c.H2, c.Peers, c.InnerPeers = "masque", true, c.InnerPeers, nil }},
		{"Gool", "gool", "Gool · MASQUE HTTP/3 → WireGuard plain", nil},
		{"MiM", "mim", "MASQUE in MASQUE · MASQUE HTTP/3 → MASQUE HTTP/2", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, q := newQuicheRig(t)
			layered := layersOn(t, r, c.layers)
			if c.name == "M-H2" {
				swapMasque(t, r)
			}
			start := time.Now()
			s, socks := r.start(t, "handshake", func(x *Config) {
				x.Helper.Outer = []string{r.peer.String()}
				layered(x)
				if c.change != nil {
					c.change(x)
				}
			})
			st := waitReady(t, s)
			took := time.Since(start)
			if st.Detail != c.detail || st.Path != "direct" {
				t.Fatalf("status %+v\n%s\n%s", st, DrainLog(), q.lines())
			}
			long := strings.Repeat("x", 6000)
			if got := getFrom(t, socks, innerWeb, long); got != "hello /"+long {
				t.Fatalf("got %d bytes", len(got))
			}
			waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
			if got := getFrom(t, socks, innerWeb, "still"); got != "hello /still" {
				t.Fatalf("got %q", got)
			}
			t.Logf("ready after %d ms", took.Milliseconds())
		})
	}
}
