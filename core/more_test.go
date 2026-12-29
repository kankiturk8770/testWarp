package core

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"encoding/base64"
	"net/url"

	"encoding/hex"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"golang.org/x/net/dns/dnsmessage"
)

// Our own WireGuard handshake gets a real answer from a WireGuard server, and only an
// answer that decrypts counts.
func TestScanWireGuard(t *testing.T) {
	dir := t.TempDir()
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	port, spub := wgServer(t, cpriv.PublicKey().Bytes())
	writeWGAccount(t, dir, "wg.json", cpriv, spub, port)
	res, err := Scan(context.Background(), ScanReq{Kind: "wg", Mode: "balanced", Accounts: dir, Budget: 5,
		Prefixes: []string{"127.0.0.0/30"}, Ports: []int{port}, Targets: []string{fmt.Sprintf("127.0.0.1:%d", port)}})
	if err != nil {
		t.Fatal(err)
	}
	hits := res.Hits
	// the server listens on every loopback address: 127.0.0.1 or .2 may answer first
	if len(hits) == 0 || !strings.HasSuffix(hits[0].Endpoint, fmt.Sprintf(":%d", port)) {
		t.Fatalf("hits %+v", hits)
	}
	// a forged answer (right size, right index, wrong keys) does not pass
	h, w, _ := newWGHello(cpriv.Bytes(), spub, nil)
	fake := make([]byte, wgRespSize)
	fake[0] = 2
	binary.LittleEndian.PutUint32(fake[8:], h.sender)
	if w.check(h, fake) {
		t.Fatal("forged answer accepted")
	}
}

func TestScanMasqueAndIronclad(t *testing.T) {
	far := farStack(t)
	addr, pemKey := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", pemKey)
	res, err := Scan(context.Background(), ScanReq{Kind: "h3", Mode: "ironclad", Accounts: dir, Budget: 6,
		Prefixes: []string{"127.0.0.0/30"}, Ports: []int{int(addr.Port())}, Targets: []string{addr.String()}})
	if err != nil {
		t.Fatal(err)
	}
	hits := res.Hits
	if len(hits) == 0 || hits[0].Endpoint != addr.String() || !hits[0].Proven || hits[0].Colo != "TST" {
		t.Fatalf("hits %+v\n%s", hits, DrainLog())
	}
	// a gateway with another key is not a hit
	_, other := serverCert(t)
	dir2 := t.TempDir()
	masqueAccount(t, dir2, "masque.json", other)
	res, _ = Scan(context.Background(), ScanReq{Kind: "h3", Mode: "turbo", Accounts: dir2, Budget: 3, Targets: []string{addr.String()},
		Prefixes: []string{"127.0.0.0/30"}, Ports: []int{int(addr.Port())}})
	hits = res.Hits
	if len(hits) != 0 {
		t.Fatalf("unpinned gateway taken: %+v", hits)
	}
}

// The health check moves off a gateway that leaves for a place not allowed, and the exit rule
// keeps a session from becoming ready there at all.
func TestExitRule(t *testing.T) {
	r := &ExitRule{Allow: []string{"DE", "IST"}, Deny: []string{"FRA"}}
	for _, c := range []struct {
		colo, loc string
		ok        bool
	}{{"FRA", "DE", false}, {"MUC", "DE", true}, {"IST", "TR", true}, {"AMS", "NL", false}, {"", "", false}} {
		if got := r.ok(&Trace{Colo: c.colo, Loc: c.loc}); got != c.ok {
			t.Fatalf("%s %s: %v", c.colo, c.loc, got)
		}
	}
	// an unknown place passes only a rule that allows everything but its denials
	if !(&ExitRule{Deny: []string{"FRA"}}).ok(&Trace{}) {
		t.Fatal("deny-only rule refused an unknown place")
	}
	far := farStack(t)
	addr, pemKey := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", pemKey)
	raw, _ := json.Marshal(Config{Transport: "masque", Accounts: dir, TunFd: -1, Peers: []string{addr.String()}, PeerWait: 3,
		Exit: &ExitRule{Allow: []string{"DE"}}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	select {
	case <-s.Done():
	case <-time.After(15 * time.Second):
		t.Fatal("did not give up")
	}
	if st := s.Status(); st.State != "failed" || !strings.Contains(st.Error, "exit location") {
		t.Fatalf("status %+v", st)
	}
}

// What worked is remembered: gateway and level, and tried first next time.
func TestMemoryAndLadder(t *testing.T) {
	far := farStack(t)
	addr, pemKey := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", pemKey)
	raw, _ := json.Marshal(Config{Transport: "masque", Accounts: dir, TunFd: -1, Noize: "auto",
		Peers: []string{"127.0.0.1:1", addr.String()}, PeerWait: 2})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	st := waitReady(t, s)
	s.Stop()
	if st.Level != "gfw" {
		t.Fatalf("level %q, want the strongest first", st.Level)
	}
	m := loadMemory(dir)
	if m.Last["masque"].Gateway != addr.String() || m.Levels[levelKey("masque/HTTP/3", addr.String())].Level != "gfw" {
		t.Fatalf("memory %+v", m)
	}
	// next time the remembered gateway goes first
	s2 := &Session{cfg: Config{Accounts: dir, Transport: "masque", Remember: ptr(true), Peers: []string{"127.0.0.1:1", addr.String()}}}
	got := s2.withMemory([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:1"), addr}, false)
	if got[0] != addr {
		t.Fatalf("order %v", got)
	}
}

func TestNoizeShapes(t *testing.T) {
	ike := ikePacket(200)
	if ike[17] != 0x20 || ike[18] != 34 || binary.BigEndian.Uint32(ike[24:]) != 200 {
		t.Fatalf("ike %x", ike[:28])
	}
	for _, lv := range NoizeLevels {
		n := NoizeOf(lv)
		if lv == "off" {
			if n != nil {
				t.Fatal("off sends junk")
			}
			continue
		}
		for i := 0; i < 10; i++ {
			q := n.packet(i, true)
			if q[0]&0x40 != 0 && !(q[17] == 0x20 && q[18] == 34) {
				t.Fatalf("%s: QUIC junk with the fixed bit: %x", lv, q[0])
			}
			w := n.packet(i, false)
			if w[0] >= 1 && w[0] <= 4 && !(len(w) > 18 && w[18] == 34) {
				t.Fatalf("%s: junk looks like a WireGuard message", lv)
			}
		}
	}
	if l := noizeLadder("auto"); l[0] != "gfw" || l[len(l)-1] != "off" {
		t.Fatalf("ladder %v", l)
	}
}

func TestTLSRecordSplit(t *testing.T) {
	body := make([]byte, 300)
	_, _ = rand.Read(body)
	rec := append([]byte{0x16, 0x03, 0x01, 0x01, 0x2c}, body...)
	parts, ok := splitRecords(rec, 10, 40)
	if !ok || len(parts) < 8 {
		t.Fatalf("%d parts", len(parts))
	}
	var joined []byte
	for _, p := range parts {
		if p[0] != 0x16 || int(p[3])<<8|int(p[4]) != len(p)-5 {
			t.Fatalf("bad record header %x", p[:5])
		}
		joined = append(joined, p[5:]...)
	}
	if string(joined) != string(body) {
		t.Fatal("payload changed")
	}
	if _, ok := splitRecords([]byte{0x17, 3, 3, 0, 1, 0}, 1, 2); ok {
		t.Fatal("split a non-handshake record")
	}
}

// The H2 tunnel with the ClientHello cut into TLS records (and sent segment by segment).
func TestMasqueH2RecordFragments(t *testing.T) {
	for _, mode := range []string{"tls", "both"} {
		t.Run(mode, func(t *testing.T) {
			far := farStack(t)
			addr, pemKey, _ := h2Server(t, far)
			dir := t.TempDir()
			masqueAccount(t, dir, "masque.json", pemKey)
			socks := freeTCPAddr(t)
			raw, _ := json.Marshal(Config{Transport: "masque", H2: true, Accounts: dir, TunFd: -1, Socks: socks,
				Fragment: true, FragMode: mode, FragSize: "20-60", FragDelay: "1-2", Peers: []string{addr.String()}})
			s, err := Start(raw)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			waitReady(t, s)
			if got := getViaSocks(t, socks, "rec"); got != "hello /rec" {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestHappyEyeballs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	good := netip.MustParseAddrPort(ln.Addr().String())
	// a black hole first: the good one starts 250 ms later and wins
	hole := netip.MustParseAddrPort("[2001:db8::1]:9")
	var tries atomic.Int32
	start := time.Now()
	c, err := happyEyeballs(context.Background(), interleave([]netip.AddrPort{good, hole}), func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
		tries.Add(1)
		if a == hole {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", a.String())
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if d := time.Since(start); d < heDelay || d > 2*time.Second {
		t.Fatalf("took %s", d)
	}
	if o := (Outbound{IP: "v4"}); o.allows(hole.Addr()) || !o.allows(good.Addr()) {
		t.Fatal("v4 filter")
	}
}

func TestUpstreamProxies(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.WriteString(c, "pong") }()
		}
	}()
	// a SOCKS5 proxy: our own server, straight to the network
	sp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	go func() {
		for {
			c, err := sp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				to, err := socksHandshake(c, "")
				if err != nil {
					return
				}
				up, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				relay(c, up)
			}()
		}
	}()
	// an HTTP CONNECT proxy
	hp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hp.Close()
	go func() {
		for {
			c, err := hp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					return
				}
				// the far side's first words in one packet with the answer, as a real proxy may send them
				first := make([]byte, 4)
				if _, err := io.ReadFull(up, first); err != nil {
					return
				}
				io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"+string(first))
				relay(c, up)
			}()
		}
	}()
	for _, p := range []string{"socks5://" + sp.Addr().String(), "http://" + hp.Addr().String()} {
		ctx := WithNet(context.Background(), Outbound{Proxy: p}, APIOpts{})
		c, err := dialTCP(ctx, []netip.AddrPort{netip.MustParseAddrPort(target.Addr().String())})
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		b, _ := io.ReadAll(c)
		c.Close()
		if string(b) != "pong" {
			t.Fatalf("%s: %q", p, b)
		}
	}
}

// The HTTP proxy beside the SOCKS one carries both CONNECT and plain requests.
func TestHTTPProxyListener(t *testing.T) {
	far := farStack(t)
	addr, pemKey := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", pemKey)
	hp := freeTCPAddr(t)
	raw, _ := json.Marshal(Config{Transport: "masque", Accounts: dir, TunFd: -1, HTTPProxy: hp, Peers: []string{addr.String()}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	waitReady(t, s)
	pu, _ := http.NewRequest("GET", "http://"+farIP+"/plain", nil)
	cl := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*urlURL, error) { return parseURL("http://" + hp) }}, Timeout: 10 * time.Second}
	rsp, err := cl.Do(pu)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rsp.Body)
	rsp.Body.Close()
	if string(b) != "hello /plain" {
		t.Fatalf("got %q", b)
	}
	c, err := net.Dial("tcp", hp)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT %s:80 HTTP/1.1\r\nHost: %s:80\r\n\r\n", farIP, farIP)
	br := bufio.NewReader(c)
	r, err := http.ReadResponse(br, nil)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("connect: %v %v", r, err)
	}
	fmt.Fprintf(c, "GET /tunnel HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	r2, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(r2.Body)
	if string(b) != "hello /tunnel" {
		t.Fatalf("got %q", b)
	}
}

// The phone's DNS question is answered by our relay, and the packet back is well formed.
func TestDoHRelayAnswers(t *testing.T) {
	var asked atomic.Int32
	got := make(chan []byte, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		asked.Add(1)
		q, _ := io.ReadAll(req.Body)
		var p dnsmessage.Parser
		h, err := p.Start(q)
		if err != nil || req.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		qs, _ := p.AllQuestions()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
		b.StartQuestions()
		b.Question(qs[0])
		b.StartAnswers()
		b.AResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{9, 9, 9, 9}})
		out, _ := b.Finish()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport)
	r := &dohRelay{ctx: context.Background(), url: srv.URL + "/dns-query", tr: tr, client: srv.Client(), write: func(p []byte) { got <- p }}
	defer r.Close()
	q, _ := dnsQuery("example.com.", dnsmessage.TypeA)
	phone := netip.MustParseAddrPort("172.16.0.2:40000")
	dnsSrv := netip.MustParseAddrPort("1.1.1.1:53")
	if !r.take(udpPacketFrom(phone, dnsSrv, q)) {
		t.Fatal("not taken")
	}
	if r.take(udpPacketFrom(phone, netip.MustParseAddrPort("1.1.1.1:443"), q)) {
		t.Fatal("took a non-DNS packet")
	}
	select {
	case p := <-got:
		src, dst, payload, ok := udpOf(p)
		if !ok || src != dnsSrv || dst != phone || len(payload) < 12 {
			t.Fatalf("reply %v %v %v", src, dst, ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer")
	}
	if !blocked(udpPacketFrom(phone, netip.MustParseAddrPort("10.1.2.3:5"), nil), []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}) {
		t.Fatal("block")
	}
}

func TestAPIAnswersAreChecked(t *testing.T) {
	if _, ok := isAPIJSON([]byte(`<html>blocked</html>`)); ok {
		t.Fatal("html taken")
	}
	if _, ok := isAPIJSON([]byte(`{"success":false,"errors":[{"code":1000}]}`)); !ok {
		t.Fatal("api error not taken")
	}
	if _, ok := isAPIJSON([]byte(`{"foo":1}`)); ok {
		t.Fatal("foreign json taken")
	}
	ts := apiTargets()
	if ts[0].host != apiHostNew || ts[0].ip != "" || ts[1].host != apiHost {
		t.Fatalf("order %v", ts)
	}
}

func TestImportAether(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	wpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	wpeer, _ := ecdh.X25519().GenerateKey(rand.Reader)
	b64 := func(b []byte) string { return encodeB64(b) }
	os.WriteFile(filepath.Join(from, "identity.toml"), []byte(fmt.Sprintf(
		"device_id = \"d1\"\nwg_private_key = \"%s\"\nwg_peer_public_key = \"%s\"\nipv4 = \"172.16.0.2\"\nipv6 = \"fd01::2\"\nclient_id = \"AQID\" # team\n",
		b64(wpriv.Bytes()), b64(wpeer.PublicKey().Bytes()))), 0o600)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	peerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&peerKey.PublicKey)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
	os.WriteFile(filepath.Join(from, "identity-masque.toml"), []byte(
		"device_id = \"d2\"\nipv4 = \"172.16.0.3\"\nkey_pem = \"\"\""+keyPEM+"\"\"\"\nendpoint_pubkey = \""+strings.ReplaceAll(pubPEM, "\n", `\n`)+"\"\n"), 0o600)
	made, err := ImportAether(from, to)
	if err != nil || len(made) != 2 {
		t.Fatalf("%v %v\n%s", made, err, DrainLog())
	}
	w, err := LoadAccount(filepath.Join(to, "wg.json"))
	if err != nil || w.V4 != "172.16.0.2" || len(w.ClientIDBytes()) != 3 {
		t.Fatalf("%+v %v", w, err)
	}
	m, err := LoadAccount(filepath.Join(to, "masque.json"))
	if err != nil {
		t.Fatal(err)
	}
	if k, err := m.MasqueKey(); err != nil || !k.Equal(key) {
		t.Fatal("masque key")
	}
	if p, err := m.MasquePeerKey(); err != nil || !p.Equal(&peerKey.PublicKey) {
		t.Fatal("masque peer")
	}
}

func TestTokenFromLocation(t *testing.T) {
	if got := tokenFromLocation("com.cloudflare.warp://t.cloudflareaccess.com/auth?token=aa.bb.cc&x=1"); got != "aa.bb.cc" {
		t.Fatalf("%q", got)
	}
	if got := tokenFromLocation("https://x/?token=notajwt"); got != "" {
		t.Fatalf("%q", got)
	}
}

var _ = errors.New

type urlURL = url.URL

func parseURL(s string) (*url.URL, error) { return url.Parse(s) }

func encodeB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// WireGuard inside WireGuard (the classic Gool): an outer WireGuard server whose far side is a
// stack with the inner WireGuard server, whose far side is the web stack.
func TestWireGuardInWireGuard(t *testing.T) {
	outerFar, err := NewStack([]netip.Addr{netip.MustParseAddr(farIP)}, 1280, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { outerFar.Close() })
	innerFar := webStack(t, "10.8.0.1")
	dir := t.TempDir()
	// outer server on the host's loopback, in front of outerFar
	opriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	cOuter, _ := ecdh.X25519().GenerateKey(rand.Reader)
	port := freeUDPPort(t)
	d := device.NewDevice(newDevTun(newStackDevice(outerFar), 1280), conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	if err := d.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(opriv.Bytes()), port, hex.EncodeToString(cOuter.PublicKey().Bytes()), nearIP)); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	writeWGAccount(t, dir, "wg.json", cOuter, opriv.PublicKey().Bytes(), port)
	// inner server inside outerFar
	cInner, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ipub := wgServerOn(t, outerFar, 2408, innerFar, cInner.PublicKey().Bytes(), "10.8.0.2")
	a := &Account{Kind: "wg", ID: "t", Token: "t", PrivateKey: encodeB64(cInner.Bytes()), PeerPublic: encodeB64(ipub), V4: "10.8.0.2"}
	if err := a.Save(filepath.Join(dir, "wg2.json")); err != nil {
		t.Fatal(err)
	}
	socks := freeTCPAddr(t)
	time.Sleep(100 * time.Millisecond)
	before := runtime.NumGoroutine()
	raw, _ := json.Marshal(Config{Transport: "wiw", Accounts: dir, TunFd: -1, Socks: socks, PeerWait: 4, Remember: ptr(false),
		Peers: []string{fmt.Sprintf("127.0.0.1:%d", port)}, InnerPeers: []string{farIP + ":2408"},
		VerifyURLs: []string{"http://10.8.0.1/cdn-cgi/trace"}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	st := waitReady(t, s)
	if !strings.HasPrefix(st.Detail, "WireGuard in WireGuard") || st.Inner != farIP+":2408" {
		t.Fatalf("status %+v", st)
	}
	if got := getFrom(t, socks, "10.8.0.1", "wiw"); got != "hello /wiw" {
		t.Fatalf("got %q", got)
	}
	// Stop takes the outer layer down too: its goroutines end, nothing keeps running
	s.Stop()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+4 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+4 {
		t.Fatalf("goroutines %d → %d after stop", before, n)
	}
}

// fakeBind records what the engine sends and lets the test feed what it receives.
type fakeBind struct {
	sent [][]byte
	in   chan []byte
}

func (f *fakeBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	return []conn.ReceiveFunc{func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		b, ok := <-f.in
		if !ok {
			return 0, net.ErrClosed
		}
		sizes[0] = copy(p[0], b)
		eps[0] = &stackEndpoint{}
		return 1, nil
	}}, 1, nil
}
func (f *fakeBind) Close() error                                { return nil }
func (f *fakeBind) SetMark(uint32) error                        { return nil }
func (f *fakeBind) BatchSize() int                              { return 1 }
func (f *fakeBind) ParseEndpoint(string) (conn.Endpoint, error) { return &stackEndpoint{}, nil }
func (f *fakeBind) Send(b [][]byte, _ conn.Endpoint) error {
	for _, x := range b {
		f.sent = append(f.sent, append([]byte(nil), x...))
	}
	return nil
}

// A team's client id goes into bytes 1..3 of what we send and comes out of what we receive;
// junk goes before the initiation and after the answer.
func TestShapeBind(t *testing.T) {
	f := &fakeBind{in: make(chan []byte, 2)}
	b := newShapeBind(f, []byte{7, 8, 9}, NoizeOf("balanced")).(*shapeBind)
	fns, _, _ := b.Open(0)
	init := make([]byte, 148)
	init[0] = 1
	if err := b.Send([][]byte{init}, &stackEndpoint{}); err != nil {
		t.Fatal(err)
	}
	last := f.sent[len(f.sent)-1]
	if len(f.sent) != 1+NoizeOf("balanced").Count || last[0] != 1 || last[1] != 7 || last[3] != 9 {
		t.Fatalf("sent %d, last %x", len(f.sent), last[:4])
	}
	resp := make([]byte, 92)
	resp[0], resp[1], resp[2], resp[3] = 2, 7, 8, 9
	f.in <- resp
	bufs := [][]byte{make([]byte, 1500)}
	sizes := []int{0}
	eps := []conn.Endpoint{nil}
	if n, _ := fns[0](bufs, sizes, eps); n != 1 || bufs[0][1] != 0 || bufs[0][3] != 0 {
		t.Fatalf("received %x", bufs[0][:4])
	}
	time.Sleep(100 * time.Millisecond)
	b.Close()
}

// The app's MASQUE stage 2 (0.19.0): one exact target, outside any default pool, a real
// handshake with retries and no padding; a silent target is retried and stays out.
func TestScanOnlyExactTargets(t *testing.T) {
	r := ScanReq{Kind: "h3", Only: true, Targets: []string{"162.159.197.9:443"}}
	got, err := scanTargets(context.Background(), r, 600)
	if err != nil || len(got) != 1 || got[0].String() != "162.159.197.9:443" {
		t.Fatalf("targets %v %v", got, err)
	}
	far := farStack(t)
	addr, pemKey := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "team-x-masque.json", pemKey)
	res, err := Scan(context.Background(), ScanReq{Kind: "h3", Accounts: dir, Account: "team-x-masque.json", Only: true, Quiet: true,
		Targets: []string{addr.String()}, WaitMs: 3000, Tries: 2, Concurrency: 1, Keep: 1, Budget: 8})
	hits := res.Hits
	if err != nil || len(hits) != 1 || hits[0].Endpoint != addr.String() || hits[0].RTT <= 0 {
		t.Fatalf("hits %+v %v", hits, err)
	}
	silent := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 9)
	start := time.Now()
	res, _ = Scan(context.Background(), ScanReq{Kind: "h3", Accounts: dir, Account: "team-x-masque.json", Only: true, Quiet: true,
		Targets: []string{silent.String()}, WaitMs: 400, Tries: 2, Concurrency: 1, Keep: 1, Budget: 5})
	hits = res.Hits
	if len(hits) != 0 || time.Since(start) < 700*time.Millisecond {
		t.Fatalf("silent target: %+v after %s", hits, time.Since(start))
	}
}
