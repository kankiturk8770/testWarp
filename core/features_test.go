package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// Gool through a NAT64 gateway: the inner tunnel's endpoint is the gateway's IPv6 form of the
// WireGuard gateway's address, and a country nothing answers for is an error, never a quiet detour.
func TestGoolThroughNAT64(t *testing.T) {
	oldExits, oldCheck, oldWait := nat64Exits, nat64Check, nat64Wait
	defer func() { nat64Exits, nat64Check, nat64Wait = oldExits, oldCheck, oldWait }()
	good := netip.MustParsePrefix("2001:db8:64::/96")
	nat64Exits = map[string][]string{"nl": {good.String()}, "gb": {"2001:db8:bad::/96"}}
	nat64Check, nat64Wait = netip.MustParseAddrPort(farIP+":443"), 1500*time.Millisecond

	// the far end of the outer tunnel is the NAT64 gateway and the WireGuard gateway in one
	behind := embed64(good, netip.MustParseAddr(farIP))
	far, err := NewStack([]netip.Addr{netip.MustParseAddr(farIP), behind}, 1280, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { far.Close() })
	serveWeb(t, far, farIP)
	fa, proto := fullAddr(netip.AddrPortFrom(behind, 443))
	ln, err := gonet.ListenTCP(far.s, fa, proto)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	addr, key := h3Server(t, far)
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	spub := wgServerBind(t, &stackBind{st: far, v6: true}, 2408, webStack(t, "10.8.0.1"), cpriv.PublicKey().Bytes(), "10.8.0.2")
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	outer, _ := LoadAccount(filepath.Join(dir, "masque.json"))
	outer.V6 = "2001:db8:1::2"
	wg := &Account{Kind: "wg", ID: "test", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(cpriv.Bytes()),
		PeerPublic: base64.StdEncoding.EncodeToString(spub), V4: "10.8.0.2", EndpointV4: farIP}
	if outer.Save(filepath.Join(dir, "masque.json")) != nil || wg.Save(filepath.Join(dir, "wg.json")) != nil {
		t.Fatal("cannot save the accounts")
	}
	start := func(setting string) (*Session, string) {
		socks := freeTCPAddr(t)
		raw, _ := jsonMarshal(Config{Transport: "gool", Accounts: dir, TunFd: -1, Socks: socks, NAT64: setting,
			Peers: []string{addr.String()}, VerifyURLs: []string{"http://10.8.0.1/cdn-cgi/trace"}})
		s, err := Start(raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Stop)
		return s, socks
	}
	for _, setting := range []string{"NL", "auto"} {
		s, socks := start(setting)
		if st := waitReady(t, s); st.NAT64 != "NL" || st.Inner != farIP+":2408" {
			t.Fatalf("%s: status %+v", setting, st)
		}
		if got := getFrom(t, socks, "10.8.0.1", "nat64"); got != "hello /nat64" {
			t.Fatalf("%s: got %q", setting, got)
		}
		s.Stop()
	}
	s, _ := start("gb")
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	if st := s.Status(); st.Code != "NAT64_FAILED" || !strings.Contains(st.Error, "GB") {
		t.Fatalf("status %+v", st)
	}
	if l := DrainLog(); strings.Contains(l, "carries nothing") {
		t.Fatalf("the outer tunnel was fine:\n%s", l)
	}
	raw, _ := jsonMarshal(Config{Transport: "gool", Accounts: dir, TunFd: -1, NAT64: "zz"})
	if _, err := Start(raw); err == nil {
		t.Fatal("an unknown country was taken")
	}
}

// 0.23.0 on a phone: the NAT64 gateways got the blame four seconds after an outer tunnel came up through
// which, it may be, nothing went at all. Such a tunnel is left for the next gateway.
func TestNAT64OnAnOuterTunnelThatCarriesNothing(t *testing.T) {
	oldExits, oldCheck, oldWait := nat64Exits, nat64Check, nat64Wait
	defer func() { nat64Exits, nat64Check, nat64Wait = oldExits, oldCheck, oldWait }()
	good := netip.MustParsePrefix("2001:db8:64::/96")
	nat64Exits = map[string][]string{"us": {good.String()}}
	nat64Check, nat64Wait = netip.MustParseAddrPort(farIP+":443"), time.Second
	behind := embed64(good, netip.MustParseAddr(farIP))
	shareCert(t)
	empty, err := NewStack([]netip.Addr{netip.MustParseAddr(farIP)}, 1280, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { empty.Close() })
	mute, key := h3Server(t, empty)
	far, err := NewStack([]netip.Addr{netip.MustParseAddr(farIP), behind}, 1280, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { far.Close() })
	fa, proto := fullAddr(netip.AddrPortFrom(behind, 443))
	ln, err := gonet.ListenTCP(far.s, fa, proto)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	addr, _ := h3Server(t, far)
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	spub := wgServerBind(t, &stackBind{st: far, v6: true}, 2408, webStack(t, "10.8.0.1"), cpriv.PublicKey().Bytes(), "10.8.0.2")
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	outer, _ := LoadAccount(filepath.Join(dir, "masque.json"))
	outer.V6 = "2001:db8:1::2"
	wg := &Account{Kind: "wg", ID: "test", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(cpriv.Bytes()),
		PeerPublic: base64.StdEncoding.EncodeToString(spub), V4: "10.8.0.2", EndpointV4: farIP}
	if outer.Save(filepath.Join(dir, "masque.json")) != nil || wg.Save(filepath.Join(dir, "wg.json")) != nil {
		t.Fatal("cannot save the accounts")
	}
	raw, _ := jsonMarshal(Config{Transport: "gool", Accounts: dir, TunFd: -1, NAT64: "us", Remember: ptr(false),
		Peers: []string{mute.String(), addr.String()}, VerifyURLs: []string{"http://10.8.0.1/cdn-cgi/trace"}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	if st := waitReady(t, s); st.NAT64 != "US" || st.Gateway != addr.String() {
		t.Fatalf("status %+v", st)
	}
}

func TestClampMSS(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, pad := range []int{0, 1} { // the option on an even and an odd offset
			opts := append(make([]byte, 0, 8), []byte{1, 1, 1}[:pad]...)
			opts = append(opts, 2, 4, 0x05, 0x50, 0, 0, 0, 0)[:8]
			iph := 20
			if v6 {
				iph = 40
			}
			p := make([]byte, iph+28)
			var sum uint16
			if v6 {
				header.IPv6(p).Encode(&header.IPv6Fields{PayloadLength: 28, TransportProtocol: 6, HopLimit: 9,
					SrcAddr: tcpip.AddrFrom16(netip.MustParseAddr("fd00::1").As16()), DstAddr: tcpip.AddrFrom16(netip.MustParseAddr("fd00::2").As16())})
				sum = header.PseudoHeaderChecksum(6, header.IPv6(p).SourceAddress(), header.IPv6(p).DestinationAddress(), 28)
			} else {
				header.IPv4(p).Encode(&header.IPv4Fields{TotalLength: uint16(len(p)), TTL: 9, Protocol: 6, SrcAddr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), DstAddr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2})})
				sum = header.PseudoHeaderChecksum(6, header.IPv4(p).SourceAddress(), header.IPv4(p).DestinationAddress(), 28)
			}
			tcp := header.TCP(p[iph:])
			tcp.Encode(&header.TCPFields{SrcPort: 1, DstPort: 2, DataOffset: 28, Flags: header.TCPFlagSyn, WindowSize: 9})
			copy(p[iph+20:], opts)
			tcp.SetChecksum(^checksum.Checksum(tcp, sum))
			clampMSS(p, 1200)
			want := 1200 - iph - 20
			if got := int(binary.BigEndian.Uint16(p[iph+20+pad+2:])); got != want {
				t.Fatalf("v6 %v pad %d: mss %d, want %d", v6, pad, got, want)
			}
			if checksum.Checksum(tcp, sum) != 0xffff {
				t.Fatalf("v6 %v pad %d: the checksum is wrong", v6, pad)
			}
			// a smaller one stays
			before := append([]byte(nil), p...)
			clampMSS(p, 1400)
			if string(before) != string(p) {
				t.Fatal("a small MSS was changed")
			}
		}
	}
	for n := 0; n < 80; n++ { // nothing is read past a short packet
		for _, first := range []byte{0x45, 0x60, 0x4f, 0} {
			p := make([]byte, n)
			for i := range p {
				p[i] = 0xff
			}
			if n > 9 {
				p[0], p[6], p[9] = first, 6, 6
			}
			clampMSS(p, 1200)
		}
	}
}

// A scan a connect waits for ends soon after enough gateways answered, and says it was cut.
func TestScanStopsWhenEnoughAnswered(t *testing.T) {
	addr, key := h3Server(t, farStack(t))
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	targets := []string{addr.String()}
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for i := 0; i < 6; i++ {
		targets = append(targets, fmt.Sprintf("127.0.0.%d:%d", i+2, silent.LocalAddr().(*net.UDPAddr).Port))
	}
	run := func(enough int) (ScanResult, time.Duration) {
		start := time.Now()
		r, err := Scan(context.Background(), ScanReq{Kind: "h3", Accounts: dir, Targets: targets, Only: true, Quiet: true, WaitMs: 3000, Enough: enough, Rate: 40})
		if err != nil {
			t.Fatal(err)
		}
		return r, time.Since(start)
	}
	if r, took := run(1); len(r.Hits) != 1 || !r.Cut || took > 2500*time.Millisecond {
		t.Fatalf("%+v in %s", r, took)
	}
	if r, _ := run(0); len(r.Hits) != 1 || r.Cut {
		t.Fatalf("%+v", r)
	}
}

// Behind one address some machines answer 400: the same gateway is asked again.
func TestHTTP2GatewayIsAskedAgain(t *testing.T) {
	shareCert(t)
	good, key, _ := h2Server(t, farStack(t))
	cert, _ := serverCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	serveTCP(t, ln, func(c net.Conn) {
		if n.Add(1) > 2 {
			pipeTo(c, good.String())
			return
		}
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		if tc.Handshake() != nil {
			return
		}
		(&http2.Server{}).ServeConn(tc, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) })})
	})
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", key)
	socks := freeTCPAddr(t)
	raw, _ := jsonMarshal(Config{Transport: "masque", H2: true, Accounts: dir, TunFd: -1, Socks: socks, Peers: []string{ln.Addr().String()}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	waitReady(t, s)
	if n.Load() != 3 {
		t.Fatalf("%d connections, want 3", n.Load())
	}
	if got := getViaSocks(t, socks, "again"); got != "hello /again" {
		t.Fatalf("got %q", got)
	}
}

func TestFlowPick(t *testing.T) {
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", "")
	s := &Session{cfg: Config{Transport: "masque", Accounts: dir, MasqueAccount: "masque.json", Remember: ptr(true)}}
	f := s.newFlowPick(&Account{}, MasqueOpts{})
	names := map[string]bool{}
	var other MasqueOpts
	for i := 0; i < 32; i++ {
		o := f.next(MasqueOpts{})
		if i%4 != 3 {
			if o.SNI != "" || o.Opener != "stun" {
				t.Fatalf("attempt %d looks %q %q", i, o.SNI, o.Opener)
			}
			continue
		}
		if o.SNI == "" || o.SNI == defaultSNI || o.Opener != "off" || !o.Trial {
			t.Fatalf("attempt %d looks %q %q", i, o.SNI, o.Opener)
		}
		names[o.SNI], other = true, o
	}
	if len(names) != len(sniPool)-1 {
		t.Fatalf("only %d names tried", len(names))
	}
	// the look that passed leads next time; the usual one forgets it
	f.won(other)
	if g := s.newFlowPick(&Account{}, MasqueOpts{}); g.next(MasqueOpts{}).SNI != other.SNI || g.next(MasqueOpts{}).Opener != "off" {
		t.Fatal("the look that passed was not remembered")
	} else {
		g.won(MasqueOpts{Opener: "stun"})
	}
	if len(loadMemory(dir).Flows) != 0 {
		t.Fatal("the usual look needs no memory")
	}
	// what the user chose is never changed; a tunnel cut at once moves on to another look
	f = s.newFlowPick(&Account{}, MasqueOpts{SNI: "x.example", Opener: "off"})
	for i := 0; i < 8; i++ {
		if o := f.next(MasqueOpts{SNI: "x.example", Opener: "off"}); o.SNI != "x.example" || o.Opener != "off" || o.Trial {
			t.Fatalf("the user's own look became %+v", o)
		}
	}
	f = s.newFlowPick(&Account{}, MasqueOpts{})
	f.next(MasqueOpts{})
	f.lost()
	if o := f.next(MasqueOpts{}); o.SNI == "" {
		t.Fatal("the same look again after a quick cut")
	}
}

func TestDNSAnswerCutShortIsAskedOverTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Skip("the port is taken for UDP")
	}
	defer u.Close()
	answer := func(q []byte, cut bool) []byte {
		var m dnsmessage.Message
		_ = m.Unpack(q)
		m.Response, m.Truncated = true, cut
		out, _ := m.Pack()
		return out
	}
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = u.WriteTo(answer(b[:n], true), from)
		}
	}()
	serveTCP(t, ln, func(c net.Conn) {
		var n [2]byte
		_, _ = io.ReadFull(c, n[:])
		q := make([]byte, binary.BigEndian.Uint16(n[:]))
		_, _ = io.ReadFull(c, q)
		a := answer(q, false)
		_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
	})
	q, _ := dnsQuery("example.com.", dnsmessage.TypeHTTPS)
	a, err := udpAsker(ln.Addr().String())(context.Background(), q)
	if err != nil || a[2]&2 != 0 {
		t.Fatalf("%x, %v", a, err)
	}
}

// Zero Trust: only a server with a real certificate for the team's name gets the service token.
func TestAccessCertificateIsChecked(t *testing.T) {
	cert, _ := serverCert(t)
	got := atomic.Bool{}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	serveTCP(t, ln, func(c net.Conn) {
		if n, _ := c.Read(make([]byte, 10)); n > 0 {
			got.Store(true)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// everything on the network leads to the false server
	ctx = WithNet(ctx, Outbound{Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}}, APIOpts{})
	_, err = TeamTokenFromService(ctx, "some-team", "id", "secret")
	var ta *TeamAuthError
	if !errors.As(err, &ta) || ta.Code != CodeTeamUnreachable || !strings.Contains(ta.Detail, "certificate") {
		t.Fatalf("got %v", err)
	}
	if got.Load() {
		t.Fatal("the service token went to a server without a valid certificate")
	}
}

func TestTokenIsTheParameterItself(t *testing.T) {
	for in, want := range map[string]string{
		"com.cloudflare.warp://t/auth?org_token=o.r.g&token=a.b.c":          "a.b.c",
		"com.cloudflare.warp://t/auth?token=a.b.c&org_token=o.r.g":          "a.b.c",
		"https://t/warp?token=short&x=1&token=a.b.c#end":                    "a.b.c",
		`<a href="com.cloudflare.warp://t/auth?x=1&amp;token=a.b.c">go</a>`: "a.b.c",
		"?org_token=o.r.g": "",
		"token=..":         "",
	} {
		if got := tokenFromLocation(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A cookie Access takes back is neither sent again nor used as the token.
func TestAccessCookieTakenBack(t *testing.T) {
	old := accessDo
	defer func() { accessDo = old }()
	hop := 0
	accessDo = func(_ context.Context, _ string, req *http.Request) (*http.Response, []byte, error) {
		hop++
		rsp := &http.Response{StatusCode: 302, Status: "302 Found", Header: http.Header{}}
		switch hop {
		case 1:
			rsp.Header.Add("Set-Cookie", "CF_Authorization=a.b.c; Path=/")
			rsp.Header.Set("Location", "/two")
		case 2:
			if !strings.Contains(req.Header.Get("Cookie"), "a.b.c") {
				t.Error("the cookie was not sent back")
			}
			rsp.Header.Add("Set-Cookie", "CF_Authorization=gone; Max-Age=0; Path=/")
			rsp.Header.Set("Location", "/three")
		default:
			if req.Header.Get("Cookie") != "" {
				t.Errorf("sent %q", req.Header.Get("Cookie"))
			}
			rsp.StatusCode = 200
		}
		return rsp, nil, nil
	}
	if tok, err := TeamTokenFromService(context.Background(), "t", "id", "s"); err == nil {
		t.Fatalf("an ended session gave the token %q", tok)
	}
}

// The report the user copies names neither the config's server nor its sni, whatever failed.
func TestHelperErrorsHideTheServer(t *testing.T) {
	h := &Helper{Kind: "vless", Net: "ws", Sec: "tls", Host: "my.server.example", SNI: "front.example", HostHdr: "cdn.example"}
	cert := &x509.Certificate{DNSNames: []string{"real-name.example"}}
	for _, err := range []error{
		fmt.Errorf("tls: %w", x509.HostnameError{Certificate: cert, Host: "front.example"}),
		&net.DNSError{Err: "no such host", Name: "my.server.example"},
		&net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 443}, Err: errors.New("i/o timeout")},
		errors.New("odd answer of cdn.example for front.example at my.server.example"),
	} {
		msg := helperErr(h, err).Error()
		for _, secret := range []string{"my.server", "front.example", "cdn.example", "real-name", "203.0.113.9"} {
			if strings.Contains(msg, secret) {
				t.Errorf("%q shows %s", msg, secret)
			}
		}
	}
}
