package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// hostIP is an address of this machine that is not loopback (the tunnels' stacks drop 127.x).
func hostIP(t *testing.T) netip.Addr {
	t.Helper()
	list, _ := net.InterfaceAddrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			ip, _ := netip.AddrFromSlice(n.IP.To4())
			return ip
		}
	}
	t.Skip("this machine has no address but loopback")
	return netip.Addr{}
}

// twoWay is the gateway's UDP socket as the handoff sees it: reachable inside the first tunnel (a
// socket of the far stack) and from the phone's own line (a real socket), one QUIC server on both.
type twoWay struct {
	in, out net.PacketConn
	ch      chan [2]any
	done    chan struct{}
	once    sync.Once
	fromOut atomic.Int64 // packets that came by the phone's own line
	stun    atomic.Int64
	first   atomic.Int64 // the first byte + 1 of the first packet on the own line
	block   atomic.Bool  // the own line loses everything
	max     atomic.Int64 // the own line loses larger packets than this, both ways (0: none)
	// quiet, when set, is how many packets the first so many flows on the own line get back before they
	// are silent for good
	quiet atomic.Pointer[quietFlows]
	seen  sync.Map
	flows atomic.Int64 // on the own line
}

type quietFlows struct {
	sync.Mutex
	flows, packets int
	seen           map[string]int
}

func (q *quietFlows) lost(to string) bool {
	q.Lock()
	defer q.Unlock()
	if _, ok := q.seen[to]; !ok && len(q.seen) < q.flows {
		q.seen[to] = 0
	}
	n, ok := q.seen[to]
	if !ok {
		return false
	}
	q.seen[to]++
	return n >= q.packets
}

func newTwoWay(in, out net.PacketConn) *twoWay {
	w := &twoWay{in: in, out: out, ch: make(chan [2]any, 512), done: make(chan struct{})}
	for _, c := range []net.PacketConn{in, out} {
		go func() {
			for {
				b := make([]byte, 2000)
				n, from, err := c.ReadFrom(b)
				if err != nil {
					return
				}
				if c == out {
					if m := w.max.Load(); w.block.Load() || (m > 0 && n > int(m)) {
						continue
					}
					w.fromOut.Add(1)
					if _, ok := w.seen.LoadOrStore(from.String(), true); !ok {
						w.flows.Add(1)
					}
					w.first.CompareAndSwap(0, int64(b[0])+1)
					if b[0] == 0 && b[1] == 1 {
						w.stun.Add(1)
					}
				}
				select {
				case w.ch <- [2]any{b[:n], from}:
				case <-w.done:
					return
				}
			}
		}()
	}
	return w
}

func (w *twoWay) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-w.ch:
		return copy(b, p[0].([]byte)), p[1].(net.Addr), nil
	case <-w.done:
		return 0, nil, net.ErrClosed
	}
}

func (w *twoWay) WriteTo(b []byte, to net.Addr) (int, error) {
	if u := to.(*net.UDPAddr); u.IP.String() == bootNear {
		return w.in.WriteTo(b, to)
	}
	if m := w.max.Load(); w.block.Load() || (m > 0 && len(b) > int(m)) {
		return len(b), nil
	}
	if q := w.quiet.Load(); q != nil && q.lost(to.String()) {
		return len(b), nil
	}
	return w.out.WriteTo(b, to)
}

func (w *twoWay) Close() error {
	w.once.Do(func() { close(w.done); w.in.Close(); w.out.Close() })
	return nil
}
func (w *twoWay) LocalAddr() net.Addr              { return w.out.LocalAddr() }
func (w *twoWay) SetDeadline(time.Time) error      { return nil }
func (w *twoWay) SetReadDeadline(time.Time) error  { return nil }
func (w *twoWay) SetWriteDeadline(time.Time) error { return nil }

// the account's address in both tunnels
const bootNear = nearIP

// answerDNS makes port 53 of a far stack answer every question with an empty answer.
func answerDNS(t *testing.T, st *Stack) {
	u, err := st.ListenUDPPort(53)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil || len(m.Questions) != 1 || m.Questions[0].Name.String() != "cloudflare.com." {
				continue
			}
			m.Response, m.Additionals = true, nil
			out, _ := m.Pack()
			_, _ = u.WriteTo(out, from)
		}
	}()
}

// socksHelper is the user's own server: a SOCKS5 proxy with a password that counts its connections.
type socksHelper struct {
	addr      string
	open, all atomic.Int64
	noUDP     atomic.Bool // refuses to carry UDP
	mute      atomic.Bool // says it does, and loses it
	relays    sync.Map    // the ports its UDP leaves from
	live      sync.Map
}

// cut ends every connection there is.
func (h *socksHelper) cut() {
	h.live.Range(func(c, _ any) bool { _ = c.(net.Conn).Close(); return true })
}

func newSocksHelper(t *testing.T) *socksHelper {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	h := &socksHelper{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(c)
		}
	}()
	return h
}

func (h *socksHelper) serve(c net.Conn) {
	defer c.Close()
	b := make([]byte, 300)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return
	}
	_, _ = io.ReadFull(c, b[:b[1]])
	_, _ = c.Write([]byte{5, 2})
	_, _ = io.ReadFull(c, b[:2])
	n := int(b[1])
	_, _ = io.ReadFull(c, b[:n+1])
	user := string(b[:n])
	n = int(b[n])
	_, _ = io.ReadFull(c, b[:n])
	if user != "u" || string(b[:n]) != "p" {
		_, _ = c.Write([]byte{1, 1})
		return
	}
	_, _ = c.Write([]byte{1, 0})
	if _, err := io.ReadFull(c, b[:4]); err != nil || b[3] != 1 {
		return
	}
	command := b[1]
	_, _ = io.ReadFull(c, b[:6])
	h.live.Store(c, true)
	defer h.live.Delete(c)
	if command == 3 {
		h.packets(c)
		return
	}
	to, err := net.DialTimeout("tcp", netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[:4])), uint16(b[4])<<8|uint16(b[5])).String(), 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer to.Close()
	h.all.Add(1)
	h.open.Add(1)
	defer h.open.Add(-1)
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go func() { _, _ = io.Copy(to, c); to.Close() }()
	_, _ = io.Copy(c, to)
}

// packets is UDP ASSOCIATE: a port for the client's packets, and one they leave from.
func (h *socksHelper) packets(c net.Conn) {
	lo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	in, err1 := net.ListenUDP("udp4", lo)
	out, err2 := net.ListenUDP("udp4", lo)
	if err1 != nil || err2 != nil || h.noUDP.Load() {
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer in.Close()
	defer out.Close()
	h.relays.Store(out.LocalAddr().(*net.UDPAddr).Port, true)
	h.all.Add(1)
	h.open.Add(1)
	defer h.open.Add(-1)
	p := in.LocalAddr().(*net.UDPAddr).Port
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, byte(p >> 8), byte(p)})
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := in.ReadFromUDP(b)
			if err != nil {
				return
			}
			client.Store(from)
			if n > 10 && !h.mute.Load() {
				_, _ = out.WriteToUDP(b[10:n], &net.UDPAddr{IP: net.IP(b[4:8]), Port: int(b[8])<<8 | int(b[9])})
			}
		}
	}()
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := out.ReadFromUDP(b)
			if err != nil {
				return
			}
			head := append([]byte{0, 0, 0, 1}, from.IP.To4()...)
			_, _ = in.WriteToUDP(append(append(head, byte(from.Port>>8), byte(from.Port)), b[:n]...), client.Load())
		}
	}()
	_, _ = io.Copy(io.Discard, c)
}

type handoffRig struct {
	dir    string
	peer   netip.AddrPort
	boot   netip.AddrPort
	gw     *twoWay
	helper *socksHelper
	far    *Stack
	first  *Stack       // the far end of the first tunnel
	pings  []netip.Addr // what else answers pings inside the inner tunnel of layersOn
}

// webOnFirst puts Gool's inner gateway behind the first tunnel (for a config that carries it all).
func (r *handoffRig) webOnFirst(t *testing.T) {
	t.Helper()
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	spub := wgServerOn(t, r.first, 2408, webStack(t, innerWeb), cpriv.PublicKey().Bytes(), "10.8.0.2")
	a := &Account{Kind: "wg", ID: "t", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(cpriv.Bytes()),
		PeerPublic: base64.StdEncoding.EncodeToString(spub), V4: "10.8.0.2"}
	if err := a.Save(filepath.Join(r.dir, "wg.json")); err != nil {
		t.Fatal(err)
	}
}

// newHandoffRig: a helper, an HTTP/2 gateway, and behind it the HTTP/3 gateway, at one address both
// inside the first tunnel and on this machine.
func newHandoffRig(t *testing.T) *handoffRig {
	t.Helper()
	ip := hostIP(t)
	shareCert(t)
	oldDNS, oldBudget, oldStays, oldQuiet := moveDNS, moveBudget, oldWayStays, oldWayQuiet
	moveDNS, moveBudget = []netip.AddrPort{netip.MustParseAddrPort(farIP + ":53")}, 4*time.Second
	oldWayStays, oldWayQuiet = 1500*time.Millisecond, 500*time.Millisecond
	oldLine := askOwnSite
	// a line on which Cloudflare's own page is slow; the real one would leave this machine
	askOwnSite = func(ctx context.Context) (*Trace, error) {
		select {
		case <-time.After(2500 * time.Millisecond):
			return &Trace{Colo: "OWN"}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	t.Cleanup(func() {
		moveDNS, moveBudget, oldWayStays, oldWayQuiet, askOwnSite = oldDNS, oldBudget, oldStays, oldQuiet, oldLine
	})

	// the far end of the first tunnel; the web is reachable from there too
	first, err := NewStack([]netip.Addr{ip, netip.MustParseAddr(farIP)}, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	serveWeb(t, first, farIP)
	boot, _, _ := h2Server(t, first)
	out, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	port := out.LocalAddr().(*net.UDPAddr).Port
	// bound to its address, so its answers come from it (the stack has two)
	fa, proto := fullAddr(netip.AddrPortFrom(ip, uint16(port)))
	in, err := gonet.DialUDP(first.s, &fa, nil, proto)
	if err != nil {
		t.Fatal(err)
	}
	gw := newTwoWay(in, out)
	far := farStack(t)
	answerDNS(t, far)
	_, key := h3ServerOn(t, gw, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	return &handoffRig{dir: dir, peer: netip.AddrPortFrom(ip, uint16(port)), boot: boot, gw: gw, helper: newSocksHelper(t), far: far, first: first}
}

func (r *handoffRig) start(t *testing.T, mode string, change func(*Config)) (*Session, string) {
	t.Helper()
	socks := freeTCPAddr(t)
	c := Config{Transport: "masque", Accounts: r.dir, TunFd: -1, Socks: socks, Peers: []string{r.peer.String()},
		Helper: &HelperCfg{Config: "socks5://u:p@" + r.helper.addr, Mode: mode, Boot: []string{r.boot.String()}}}
	if change != nil {
		change(&c)
	}
	raw, _ := jsonMarshal(c)
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s, socks
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("%s\n%s", what, DrainLog())
}

// The handshake goes through the helper; then the same tunnel lives on the phone's own line, whole
// 1280-byte packets pass, and nothing is left of the helper.
func TestHandoffMovesToTheOwnLine(t *testing.T) {
	r := newHandoffRig(t)
	echoUDP(t, r.far, 7)
	s, socks := r.start(t, "", nil)
	st := waitReady(t, s)
	if st.Path != "direct" || st.Detail != "MASQUE HTTP/3" || st.Gateway != r.peer.String() || st.Stage != "" {
		t.Fatalf("status %+v", st)
	}
	if r.helper.all.Load() == 0 || r.gw.fromOut.Load() == 0 {
		t.Fatalf("helper used %d times, %d packets on the own line", r.helper.all.Load(), r.gw.fromOut.Load())
	}
	if r.gw.first.Load() != 1 || r.gw.stun.Load() < 2 {
		t.Fatalf("the flow on the own line did not open like a call (first byte %d, %d checks)", r.gw.first.Load()-1, r.gw.stun.Load())
	}
	waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
	used := r.helper.all.Load()
	for i := 0; i < 3; i++ {
		if got := getViaSocks(t, socks, fmt.Sprint("own", i)); got != fmt.Sprint("hello /own", i) {
			t.Fatalf("got %q", got)
		}
	}
	bigPackets(t, s)
	if r.helper.all.Load() != used {
		t.Fatal("the helper was used after the handoff")
	}
}

// The phone of 0.23.1 and 0.23.2: some connections get small answers only after the move, and never a page.
// The pings tell at once, and the next connection is a new one; one that is all there is gets its time.
func TestMoveWithSmallAnswersOnlyIsLeftAtOnce(t *testing.T) {
	t.Run("two of them", func(t *testing.T) {
		r := newHandoffRig(t)
		drop := func(p []byte) bool { // nothing but small questions, once the first or the second has moved
			n := r.gw.flows.Load()
			return n > 0 && n <= 2 && n == r.helper.all.Load() && len(p) > 20 && p[9] != 17
		}
		farDrops.Store(&drop)
		t.Cleanup(func() { farDrops.Store(nil) })
		DrainLog()
		start := time.Now()
		s, socks := r.start(t, "handshake", nil)
		st := waitReady(t, s)
		log := DrainLog()
		if st.Path != "direct" || strings.Count(log, "only small ones") != 2 || time.Since(start) > 7*time.Second {
			t.Fatalf("after %v: %+v\n%s", time.Since(start), st, log)
		}
		if got := getFrom(t, socks, farIP, strings.Repeat("x", 6000)); len(got) != 6007 {
			t.Fatalf("got %d bytes", len(got))
		}
		t.Logf("ready after %d ms", time.Since(start).Milliseconds())
	})
	t.Run("where pings are never answered", func(t *testing.T) {
		r := newHandoffRig(t)
		drop := func(p []byte) bool { return len(p) > 20 && p[9] == 1 }
		farDrops.Store(&drop)
		t.Cleanup(func() { farDrops.Store(nil) })
		s, _ := r.start(t, "handshake", nil)
		waitReady(t, s)
		if log := DrainLog(); strings.Contains(log, "only small ones") {
			t.Fatalf("their silence says nothing here\n%s", log)
		}
	})
}

// echoUDP answers every datagram on a port of a stack with itself.
func echoUDP(t *testing.T, st *Stack, port uint16) {
	u, err := st.ListenUDPPort(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = u.WriteTo(b[:n], from)
		}
	}()
}

// bigPackets sends full 1280-byte packets through the session's tunnel and wants them back.
func bigPackets(t *testing.T, s *Session) {
	t.Helper()
	c, err := s.stack.dialAddr(context.Background(), "udp", netip.MustParseAddrPort(farIP+":7"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	out, in := randBytes(1280-28), make([]byte, 2000)
	for try := 0; ; try++ {
		_, _ = c.Write(out)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if n, err := c.Read(in); err == nil && bytes.Equal(in[:n], out) {
			return
		}
		if try == 5 {
			t.Fatalf("a 1280-byte packet does not pass\n%s", DrainLog())
		}
	}
}

// When the own line does not reach the connection: «auto» keeps the tunnel on the helper,
// «handshake» says so.
func TestHandoffThatCannotMove(t *testing.T) {
	t.Run("auto", func(t *testing.T) {
		r := newHandoffRig(t)
		r.gw.block.Store(true)
		s, socks := r.start(t, "auto", nil)
		st := waitReady(t, s)
		if st.Path != "helper" || st.Detail != "MASQUE HTTP/2" || st.Gateway != r.boot.String() {
			t.Fatalf("status %+v", st)
		}
		if got := getViaSocks(t, socks, "h"); got != "hello /h" {
			t.Fatalf("got %q", got)
		}
		if n := r.helper.open.Load(); n != 1 {
			t.Fatalf("%d connections to the helper", n)
		}
		s.Stop()
		waitFor(t, "the helper outlives the session", func() bool { return r.helper.open.Load() == 0 })
	})
	t.Run("handshake", func(t *testing.T) {
		r := newHandoffRig(t)
		r.gw.block.Store(true)
		s, _ := r.start(t, "handshake", nil)
		waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
		if st := s.Status(); st.Code != "HANDOFF_FAILED" || !strings.Contains(st.ErrorFa, "کانفیگ") || st.Why == nil || st.Why.Cause != causeLineMute {
			t.Fatalf("status %+v", st)
		}
		waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
	})
}

func TestHelperCarriesItAll(t *testing.T) {
	r := newHandoffRig(t)
	s, socks := r.start(t, "all", nil)
	if st := waitReady(t, s); st.Path != "helper" || st.Detail != "MASQUE HTTP/2" {
		t.Fatalf("status %+v", st)
	}
	if got := getViaSocks(t, socks, "h"); got != "hello /h" {
		t.Fatalf("got %q", got)
	}
	if r.gw.fromOut.Load() != 0 {
		t.Fatal("packets went by the own line")
	}
}

// A tunnel that dies later is made again the same way: through the helper, then off it.
func TestHandoffAgainAfterADrop(t *testing.T) {
	r := newHandoffRig(t)
	s, socks := r.start(t, "", func(c *Config) { c.Health, c.VerifyWait, c.Reconnect = 1, 1, 1 })
	waitReady(t, s)
	used := r.helper.all.Load()
	r.gw.block.Store(true)
	waitFor(t, "the drop was not noticed", func() bool { return s.Status().State == "reconnecting" })
	r.gw.block.Store(false)
	waitFor(t, "not back", func() bool { return s.Status().State == "ready" })
	if r.helper.all.Load() == used {
		t.Fatal("the second handshake did not go through the helper")
	}
	if got := getViaSocks(t, socks, "back"); got != "hello /back" || s.Status().Path != "direct" {
		t.Fatalf("got %q, %+v", got, s.Status())
	}
	waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
}

func TestHelperErrors(t *testing.T) {
	r := newHandoffRig(t)
	fail := func(cfg string, boot string) Status {
		t.Helper()
		s, _ := r.start(t, "", func(c *Config) { c.Helper.Config, c.Helper.Boot = cfg, []string{boot} })
		waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
		return s.Status()
	}
	// a wrong password, and a server that is not there: the address stays out of the message
	if st := fail("socks5://u:wrong@"+r.helper.addr, r.boot.String()); st.Code != "HELPER_FAILED" || st.Why == nil || st.Why.Cause != causeConfAuth || st.Why.Said == "" {
		t.Fatalf("status %+v %+v", st, st.Why)
	}
	dead := freeTCPAddr(t)
	if st := fail("trojan://pw@"+dead+"?security=none", r.boot.String()); st.Code != "HELPER_FAILED" || strings.Contains(st.Error, "127.0.0.1:"+dead[10:]) || st.Why == nil || st.Why.Cause != causeConfRefused || strings.Contains(st.Why.Said, dead) {
		t.Fatalf("status %+v %+v", st, st.Why)
	}
	for _, c := range []Config{
		{Transport: "masque", Accounts: r.dir, TunFd: -1, Helper: &HelperCfg{Config: "not a config"}},
		{Transport: "masque", Accounts: r.dir, TunFd: -1, Helper: &HelperCfg{Config: "socks5://1.2.3.4:1", Mode: "x"}},
		{Transport: "wiw", Accounts: r.dir, TunFd: -1, Helper: &HelperCfg{Config: "socks5://1.2.3.4:1"}},
	} {
		raw, _ := jsonMarshal(c)
		if _, err := Start(raw); ErrCode(err) != "HELPER_BAD_CONFIG" {
			t.Fatalf("%+v: %v (%s)", c.Helper, err, ErrCode(err))
		}
	}
}

func TestHandoffUnderTwoLayers(t *testing.T) {
	r := newHandoffRig(t)
	// Gool: WireGuard behind the outer tunnel's far end
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	inner := webStack(t, "10.8.0.1")
	spub := wgServerOn(t, r.far, 2408, inner, cpriv.PublicKey().Bytes(), "10.8.0.2")
	a := &Account{Kind: "wg", ID: "test", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(cpriv.Bytes()),
		PeerPublic: base64.StdEncoding.EncodeToString(spub), V4: "10.8.0.2", EndpointV4: farIP}
	if err := a.Save(filepath.Join(r.dir, "wg.json")); err != nil {
		t.Fatal(err)
	}
	s, socks := r.start(t, "", func(c *Config) {
		c.Transport, c.VerifyURLs = "gool", []string{"http://10.8.0.1/cdn-cgi/trace"}
	})
	st := waitReady(t, s)
	if st.Path != "direct" || !strings.HasPrefix(st.Detail, "Gool") {
		t.Fatalf("status %+v", st)
	}
	if got := getFrom(t, socks, "10.8.0.1", "gool"); got != "hello /gool" {
		t.Fatalf("got %q", got)
	}
	waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
}

func TestStunCheckIsWellFormed(t *testing.T) {
	b := stunCheck(iceName(), true, randBytes(8))
	if len(b) != 96 || b[0] != 0 || b[1] != 1 || int(b[2])<<8|int(b[3]) != len(b)-20 {
		t.Fatalf("%d bytes: %x", len(b), b[:20])
	}
	if got, want := binary.BigEndian.Uint32(b[len(b)-4:]), crc32.ChecksumIEEE(b[:len(b)-8])^0x5354554e; got != want {
		t.Fatal("wrong fingerprint")
	}
}
