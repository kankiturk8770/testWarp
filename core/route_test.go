package core

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/proxy"
	"golang.org/x/sys/unix"
)

func TestRouteRules(t *testing.T) {
	r, bad := parseRules([]string{" Bank.IR ", ".tr", "*.shop.com", "full:one.com", "keyword:ads", "10.0.0.0/8", "1.2.3.4", "port:25", "port:3000-3010", "", "private",
		"port:0", "port:9-3", "http://x.com/", "a..b", "keyword:", "بانک.com"})
	if len(bad) != 6 {
		t.Fatalf("%d bad rules: %v", len(bad), bad)
	}
	for name, want := range map[string]bool{"bank.ir": true, "www.bank.ir": true, "mybank.ir": false, "ir": false, "a.b.tr": true, "tr": true, "shop.com": true,
		"one.com": true, "www.one.com": false, "sads.net": true, "example.com": false, "": false} {
		if r.name(name) != want {
			t.Errorf("name %q: %v", name, !want)
		}
	}
	for a, want := range map[string]bool{"10.1.2.3": true, "1.2.3.4": true, "1.2.3.5": false, "192.168.1.1": true, "fe80::1": true, "2606:4700::1111": false, "8.8.8.8": false} {
		if r.addr(netip.MustParseAddr(a)) != want {
			t.Errorf("address %s: %v", a, !want)
		}
	}
	for p, want := range map[uint16]bool{25: true, 26: false, 3000: true, 3010: true, 3011: false} {
		if r.port(p) != want {
			t.Errorf("port %d: %v", p, !want)
		}
	}
	// no rules, nothing made
	for _, c := range []*Routes{nil, {}, {Direct: []string{"a..b"}}} {
		if r, err := newRouter(context.Background(), c, nil, nil, false, nil); r != nil || err != nil {
			t.Fatalf("%+v: %v %v", c, r, err)
		}
	}
}

func FuzzRouteRules(f *testing.F) {
	for _, s := range []string{"ir", "full:x", "port:1-2", "::/0", "*."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, _ := parseRules([]string{s})
		r.name(s)
		_ = r.port(1)
	})
}

// phone is the other end of a session's TUN: a stack with the phone's address and ports.
type phone struct{ st *Stack }

func newPhone(t *testing.T) (*phone, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fds[1]), "phone")
	st, err := NewStack([]netip.Addr{netip.MustParseAddr(nearIP)}, 1280, []netip.Addr{RouteDNS})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.s.SetPortRange(32768, 60999); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close(); st.Close() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, err := st.ReadPacket(b)
			if err != nil {
				return
			}
			_, _ = f.Write(b[:n])
		}
	}()
	go func() {
		b := make([]byte, 2000)
		for {
			n, err := f.Read(b)
			if err != nil || n == 0 {
				return
			}
			_ = st.WritePacket(b[:n])
		}
	}()
	return &phone{st}, fds[0]
}

// get fetches a page from the phone; the request's end is sent before the page is read.
func (p *phone) get(t *testing.T, addr, path string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := p.st.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Fprintf(c, "GET /%s HTTP/1.0\r\nHost: x\r\n\r\n", path)
	_ = c.(closeWriter).CloseWrite()
	rsp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	b, err := io.ReadAll(rsp.Body)
	return string(b), err
}

// dnsServer answers A questions for one name on a port of this machine.
func dnsServer(t *testing.T, name string, a netip.Addr) (netip.AddrPort, *atomic.Int64) {
	t.Helper()
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	asked := new(atomic.Int64)
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, _ := p.Start(b[:n])
			q, err := p.Question()
			if err != nil {
				continue
			}
			asked.Add(1)
			ip, code := netip.Addr{}, dnsmessage.RCodeSuccess
			if q.Name.String() != name+"." {
				code = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				ip = a
			}
			_, _ = u.WriteTo(dnsReply(h, q, code, ip), from)
		}
	}()
	return u.LocalAddr().(*net.UDPAddr).AddrPort(), asked
}

func TestRoutesOfThePhone(t *testing.T) {
	ip := hostIP(t)
	// the own line: a web server, a UDP echo and a resolver
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	long := strings.Repeat("y", 300_000)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "own line "+r.URL.Path+long) }))
	web := uint16(ln.Addr().(*net.TCPAddr).Port)
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], from)
		}
	}()
	line, asked := dnsServer(t, "www.bank.ir", ip)

	far := farStack(t)
	answerDNS(t, far)
	addr, key := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	ph, fd := newPhone(t)
	raw, _ := jsonMarshal(Config{Transport: "masque", Accounts: dir, TunFd: fd, Peers: []string{addr.String()}, DNS: []string{farIP}, Remember: ptr(false),
		Routes: &Routes{Direct: []string{"ir", ip.String()}, Block: []string{"ads.com", "port:25", "10.77.0.0/16"}}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	s.tun.route.line = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:1"), line} // the first one is silent
	waitReady(t, s)

	lookup := func(name string) ([]netip.Addr, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		return ph.st.resolver.LookupNetIP(ctx, "ip", name+".") // whole: this machine's search list stays out
	}
	// the tunnel carries the rest, its DNS questions too
	if got, err := ph.get(t, farIP+":80", "tunnel"); err != nil || got != "hello /tunnel" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := lookup("cloudflare.com"); err == nil || !strings.Contains(err.Error(), "lame referral") {
		t.Fatalf("the tunnel's resolver has an empty answer for this: %v", err)
	}
	up := s.Status()

	// a direct name: an address of ours, and the real one behind it, whole pages
	got, err := lookup("WWW.bank.ir")
	if err != nil || len(got) != 1 || !routeNet.Contains(got[0].Unmap()) {
		t.Fatalf("%v %v", got, err)
	}
	for i := range 2 {
		page, err := ph.get(t, fmt.Sprintf("www.bank.ir:%d", web), fmt.Sprint("a", i))
		if err != nil || page != fmt.Sprint("own line /a", i, long) {
			t.Fatalf("%d bytes, %v\n%s", len(page), err, DrainLog())
		}
	}
	if n := asked.Load(); n > 2 { // A and AAAA, once
		t.Fatalf("the line's resolver was asked %d times", n)
	}
	// a direct address, TCP and UDP
	if page, err := ph.get(t, netip.AddrPortFrom(ip, web).String(), "b"); err != nil || page != "own line /b"+long {
		t.Fatalf("%d bytes, %v", len(page), err)
	}
	c, err := ph.st.DialContext(context.Background(), "udp", echo.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := range 3 {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 2000)
		msg := strings.Repeat(fmt.Sprint(i), 1200)
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Read(b); err != nil || string(b[:n]) != msg {
			t.Fatalf("%q %v", b[:n], err)
		}
	}
	// blocked: no such name, and refused at once
	if _, err := lookup("x.ads.com"); err == nil || !strings.Contains(err.Error(), "no such host") {
		t.Fatalf("%v", err)
	}
	for _, a := range []string{farIP + ":25", "10.77.1.1:80", "www.bank.ir:25", "198.18.9.9:80"} {
		start := time.Now()
		if _, err := ph.get(t, a, ""); err == nil || time.Since(start) > 2*time.Second {
			t.Fatalf("%s: %v after %v", a, err, time.Since(start))
		}
	}
	st := s.Status()
	if st.Blocked < 4 || st.Side < 600_000 || st.Down-up.Down > 20_000 {
		t.Fatalf("%+v", st)
	}
	s.Stop()
	if n := s.tun.route.flows.Load(); n != 0 {
		waitFor(t, "flows left open", func() bool { return s.tun.route.flows.Load() == 0 })
	}
}

// The same name has the same address every time, two names never share one.
func TestRouteAddresses(t *testing.T) {
	mk := func() *router {
		return &router{byName: map[string]netip.Addr{}, byAddr: map[netip.Addr]string{}}
	}
	a, b := mk(), mk()
	seen := map[netip.Addr]string{}
	for i := range 5000 {
		name := fmt.Sprint("n", i, ".ir")
		x := a.addrFor(name)
		if o, ok := seen[x]; ok || !routeNet.Contains(x) || x == RouteDNS {
			t.Fatalf("%s got %s, as %q", name, x, o)
		}
		seen[x] = name
		if a.nameOf(x) != name || a.addrFor(name) != x {
			t.Fatalf("%s is lost", name)
		}
	}
	if a.addrFor("bank.ir") != b.addrFor("bank.ir") {
		t.Fatal("another address the next time")
	}
}

func TestFirstOf(t *testing.T) {
	servers := []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:1"), netip.MustParseAddrPort("1.1.1.1:2"), netip.MustParseAddrPort("1.1.1.1:3")}
	got, err := firstOf(context.Background(), servers, 20*time.Millisecond, time.Second, func(ctx context.Context, s netip.AddrPort) (int, error) {
		switch s.Port() {
		case 1:
			<-ctx.Done() // silent
			return 0, ctx.Err()
		case 2:
			return 0, errors.New("no")
		}
		return 3, nil
	})
	if got != 3 || err != nil {
		t.Fatal(got, err)
	}
	if _, err := firstOf(context.Background(), servers, time.Millisecond, time.Second, func(context.Context, netip.AddrPort) (int, error) { return 0, errors.New("no") }); err == nil || err.Error() != "no" {
		t.Fatal(err)
	}
}

// The phone sends and hears nothing: the gateway is asked at once, not at the next round of checks. A
// tunnel that only has a silent place to talk to is left alone.
func TestSilenceIsNoticedSoon(t *testing.T) {
	old := silentLong
	silentLong = time.Second
	t.Cleanup(func() { silentLong = old })
	for _, dead := range []bool{false, true} {
		t.Run(map[bool]string{false: "a silent place", true: "a dead gateway"}[dead], func(t *testing.T) {
			addr, key := h3Server(t, farStack(t))
			way := newForgetful(t, addr)
			dir := t.TempDir()
			masqueAccount(t, dir, "masque.json", key)
			ph, fd := newPhone(t)
			raw, _ := jsonMarshal(Config{Transport: "masque", Accounts: dir, TunFd: fd, Peers: []string{way.addr.String()}, Health: 60})
			s, err := Start(raw)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Stop)
			waitReady(t, s)
			c, err := ph.st.DialContext(context.Background(), "udp", farIP+":9999")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if dead {
				way.forget()
			}
			ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
			defer stop()
			go func() {
				for waitCtx(ctx, 200*time.Millisecond) {
					_, _ = c.Write([]byte("anyone?"))
				}
			}()
			if !dead {
				time.Sleep(3 * time.Second)
				if st := s.Status(); st.Connects != 1 || st.State != "ready" {
					t.Fatalf("%+v\n%s", st, DrainLog())
				}
				return
			}
			start := time.Now()
			waitFor(t, "not back", func() bool { return s.Status().Connects > 1 && s.Status().State == "ready" })
			if d := time.Since(start); d > 9*time.Second {
				t.Fatalf("back after %v\n%s", d, DrainLog())
			}
		})
	}
}

// Names of the rules are answered before the DoH relay sees them, the rest are left to it.
func TestRouteBesideDoH(t *testing.T) {
	var got []byte
	block, _ := parseRules([]string{"ads.com"})
	direct, _ := parseRules([]string{"ir", "9.9.9.9"})
	r := &router{ctx: context.Background(), block: block, direct: direct, names: true, doh: true, write: func(p []byte) { got = p },
		byName: map[string]netip.Addr{}, byAddr: map[netip.Addr]string{}}
	for _, c := range []struct {
		name, server string
		typ          dnsmessage.Type
		take         bool
		code         dnsmessage.RCode
		answers      int
	}{
		{"bank.ir.", "198.18.0.1", dnsmessage.TypeA, true, 0, 1},
		{"bank.ir.", "1.1.1.1", dnsmessage.TypeA, true, 0, 1},
		{"bank.ir.", "1.1.1.1", dnsmessage.Type(65), true, 0, 0},
		{"bank.ir.", "1.1.1.1", dnsmessage.TypeMX, false, 0, 0},
		{"x.ads.com.", "1.1.1.1", dnsmessage.TypeMX, true, dnsmessage.RCodeNameError, 0},
		{"example.com.", "198.18.0.1", dnsmessage.TypeA, false, 0, 0},
		{"example.com.", "9.9.9.9", dnsmessage.TypeA, false, 0, 0},
	} {
		got = nil
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 77, RecursionDesired: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(c.name), Type: c.typ, Class: dnsmessage.ClassINET})
		q, _ := b.Finish()
		src, dst := netip.MustParseAddrPort(nearIP+":40000"), netip.AddrPortFrom(netip.MustParseAddr(c.server), 53)
		if r.take(udpPacket(src, dst, q)) != c.take {
			t.Fatalf("%+v: take is %v", c, !c.take)
		}
		if !c.take {
			continue
		}
		from, to, payload, ok := udpOf(got)
		var m dnsmessage.Message
		if !ok || from != dst || to != src || m.Unpack(payload) != nil || m.ID != 77 || !m.Response || m.RCode != c.code || len(m.Answers) != c.answers {
			t.Fatalf("%+v: %+v %v→%v", c, m, from, to)
		}
	}
	if r.blocked.Load() != 1 {
		t.Fatal(r.blocked.Load())
	}
}

// Another app on the phone cannot use the session's SOCKS port.
func TestSocksPassword(t *testing.T) {
	addr, key := h3Server(t, farStack(t))
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	raw, _ := jsonMarshal(Config{Transport: "masque", Accounts: dir, TunFd: -1, Peers: []string{addr.String()}, Socks: "127.0.0.1:0", SocksPass: "s3cret"})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	at := waitReady(t, s).Socks
	if at == "" || strings.HasSuffix(at, ":0") {
		t.Fatalf("socks at %q", at)
	}
	for user, want := range map[string]bool{"kanki:s3cret": true, "kanki:": false, "kanki:s3cre": false, "kank:is3cret": false, "": false} {
		name, pass, given := strings.Cut(user, ":")
		var auth *proxy.Auth
		if given {
			auth = &proxy.Auth{User: name, Password: pass}
		}
		d, err := proxy.SOCKS5("tcp", at, auth, &net.Dialer{Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.Dial("tcp", farIP+":80")
		if (err == nil) != want {
			t.Errorf("%q: %v", user, err)
		}
		if err == nil {
			c.Close()
		}
	}
}
