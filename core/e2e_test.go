package core

import (
	"bufio"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// The far end of a test tunnel: a stack at 10.9.0.1 with a web server that answers "hello <path>".
const (
	farIP  = "10.9.0.1"
	nearIP = "10.9.0.2"
)

func farStack(t *testing.T) *Stack { return webStack(t, farIP) }

// webStack is a stack at ip with a web server on port 80.
func webStack(t *testing.T, ip string, more ...netip.Addr) *Stack {
	t.Helper()
	st, err := NewStack(append([]netip.Addr{netip.MustParseAddr(ip)}, more...), 1280, nil)
	if err != nil {
		t.Fatal(err)
	}
	serveWeb(t, st, ip)
	t.Cleanup(func() { st.Close() })
	return st
}

// serveWeb runs the test's web server on ip:80 of a stack.
func serveWeb(t *testing.T, st *Stack, ip string) { serveSite(t, st, ip, "TST") }

// serveSite is the same at a Cloudflare site of its own.
func serveSite(t *testing.T, st *Stack, ip, colo string) {
	t.Helper()
	fa, proto := fullAddr(netip.MustParseAddrPort(ip + ":80"))
	ln, err := gonet.ListenTCP(st.s, fa, proto)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdn-cgi/trace" {
			// as long as the TLS answer that comes before Cloudflare's real page: whole packets
			fmt.Fprintf(w, "fl=1\nip=%s\ncolo=%s\nloc=XX\nwarp=on\npad=%s\n", strings.Split(r.RemoteAddr, ":")[0], colo, strings.Repeat("p", 4000))
			return
		}
		fmt.Fprintf(w, "hello %s", r.URL.Path)
	}))
	t.Cleanup(func() { ln.Close() })
}

// getViaSocks fetches http://10.9.0.1/<path> through the session's SOCKS listener.
func getViaSocks(t *testing.T, socks, path string) string { return getFrom(t, socks, farIP, path) }

func getFrom(t *testing.T, socks, ip, path string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", socks, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte{5, 1, 0})
	var r [2]byte
	if _, err := io.ReadFull(c, r[:]); err != nil || r[1] != 0 {
		t.Fatalf("socks greeting: %v %v", r, err)
	}
	a := netip.MustParseAddr(ip).As4()
	c.Write([]byte{5, 1, 0, 1, a[0], a[1], a[2], a[3], 0, 80})
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		t.Fatalf("socks connect: %v %v", rep, err)
	}
	fmt.Fprintf(c, "GET /%s HTTP/1.0\r\nHost: x\r\n\r\n", path)
	rsp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rsp.Body)
	return string(b)
}

func freeUDPPort(t *testing.T) int {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	return u.LocalAddr().(*net.UDPAddr).Port
}

func freeTCPAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func waitReady(t *testing.T, s *Session) Status {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		st := s.Status()
		if st.State == "ready" {
			return st
		}
		if st.State == "failed" {
			t.Fatalf("session failed: %s\n%s", st.Error, DrainLog())
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("not ready: %+v\n%s", s.Status(), DrainLog())
	return Status{}
}

// ---------------------------------------------------------------- WireGuard

// wgServer runs a WireGuard (Amnezia-capable) server in front of the far stack.
func wgServer(t *testing.T, clientPub []byte) (port int, pub []byte) {
	t.Helper()
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	port = freeUDPPort(t)
	dev := newStackDevice(farStack(t))
	d := device.NewDevice(newDevTun(dev, 1280), conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(priv.Bytes()), port, hex.EncodeToString(clientPub), nearIP)
	if err := d.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return port, priv.PublicKey().Bytes()
}

func writeWGAccount(t *testing.T, dir, name string, priv *ecdh.PrivateKey, serverPub []byte, port int) {
	a := &Account{Kind: "wg", ID: "test", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PeerPublic: base64.StdEncoding.EncodeToString(serverPub), V4: nearIP, EndpointV4: "127.0.0.1"}
	if err := a.Save(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func TestWireGuardEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name string
		awg  *AWG
		want string
	}{
		{"plain", nil, "WireGuard plain"},
		{"amnezia", &AWG{Jc: 4, Jmin: 40, Jmax: 70, I: []string{"<b 0x0d0a0d0a><t><r 48>", "<b 0x504f5354><t><r 60>", "<b 0x474554><r 50>", "<r 80>"}}, "Amnezia · full disguise"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
			port, spub := wgServer(t, cpriv.PublicKey().Bytes())
			writeWGAccount(t, dir, "wg.json", cpriv, spub, port)
			socks := freeTCPAddr(t)
			cfg := Config{Transport: "wg", Accounts: dir, TunFd: -1, Socks: socks, AWG: tc.awg,
				Peers: []string{"127.0.0.1:1", fmt.Sprintf("127.0.0.1:%d", port)}, PeerWait: 2}
			raw, _ := jsonMarshal(cfg)
			s, err := Start(raw)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			st := waitReady(t, s)
			if st.Detail != tc.want || !strings.HasSuffix(st.Gateway, fmt.Sprint(port)) {
				t.Fatalf("status %+v", st)
			}
			for i := 0; i < 3; i++ {
				if got := getViaSocks(t, socks, fmt.Sprint("wg", i)); got != fmt.Sprint("hello /wg", i) {
					t.Fatalf("got %q", got)
				}
			}
		})
	}
}

// ---------------------------------------------------------------- MASQUE

type masqueServer struct {
	acc  *Account // the client's, pinned to this server's key
	addr netip.AddrPort
}

// farRoutes: the newest CONNECT-IP session of each far stack, the one its packets go to (as at the
// gateway, where a device's new tunnel takes the place of its old one).
var farRoutes sync.Map

// serveIP moves packets between one CONNECT-IP session and the far stack.
func serveIP(ip *connectip.Conn, far *Stack, dead *atomic.Bool) {
	v, running := farRoutes.LoadOrStore(far, new(atomic.Pointer[connectip.Conn]))
	route := v.(*atomic.Pointer[connectip.Conn])
	route.Store(ip)
	deadConns.Store(ip, dead)
	defer deadConns.Delete(ip)
	if !running {
		go func() {
			buf := make([]byte, 2000)
			for {
				n, err := far.ReadPacket(buf)
				if err != nil {
					return
				}
				if drop := farBack.Load(); drop != nil && (*drop)(buf[:n]) {
					continue
				}
				to := route.Load()
				if d, ok := deadConns.Load(to); ok && d.(*atomic.Bool).Load() {
					continue
				}
				_, _ = to.WritePacket(buf[:n])
			}
		}()
	}
	for {
		p, err := ip.ReadPacketZeroCopy(true)
		if err != nil {
			return
		}
		if drop := farDrops.Load(); dead.Load() || (drop != nil && (*drop)(p)) {
			continue
		}
		_ = far.WritePacket(p)
	}
}

// h2Routes is farRoutes for the HTTP/2 gateways.
var h2Routes sync.Map

// newest gives the packets of far to this tunnel until a newer one comes. One reader for all of them: a
// reader for each took a packet of the next tunnel along when its own had ended.
func newest(far *Stack, to func([]byte)) {
	v, running := h2Routes.LoadOrStore(far, new(atomic.Pointer[func([]byte)]))
	route := v.(*atomic.Pointer[func([]byte)])
	route.Store(&to)
	if running {
		return
	}
	go func() {
		buf := make([]byte, 2000)
		for {
			n, err := far.ReadPacket(buf)
			if err != nil {
				return
			}
			(*route.Load())(buf[:n])
		}
	}()
}

// deadConns: of each CONNECT-IP session, whether its device lost its way back (sharedWay).
var deadConns sync.Map

// sharedWay, when of is set, is the strictest a gateway could be with a device that has two tunnels: they
// share one way back, and the end of either takes it from the other. (Cloudflare was suspected of it in
// 0.23.0; 0.23.1 on a phone did not bear that out.)
var sharedWay struct {
	sync.Mutex
	of map[string]map[*atomic.Bool]bool
}

// openTunnels are the tunnels the test gateways hold, by the device's public key.
var openTunnels = struct {
	sync.Mutex
	n map[string]int
}{n: map[string]int{}}

// tunnelsOf is how many tunnels a device has at the test gateways.
func tunnelsOf(t *testing.T, file string) int {
	t.Helper()
	acc, err := LoadAccount(file)
	if err != nil {
		t.Fatal(err)
	}
	key, err := acc.MasqueKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	openTunnels.Lock()
	defer openTunnels.Unlock()
	return openTunnels.n[string(pub)]
}

func shareTheWayBack(t *testing.T) {
	sharedWay.Lock()
	sharedWay.of = map[string]map[*atomic.Bool]bool{}
	sharedWay.Unlock()
	t.Cleanup(func() { sharedWay.Lock(); sharedWay.of = nil; sharedWay.Unlock() })
}

// opened counts a tunnel of a test gateway in; end counts it out.
func opened(certs []*x509.Certificate) (dead *atomic.Bool, end func()) {
	pub, _ := x509.MarshalPKIXPublicKey(certs[0].PublicKey)
	k := string(pub)
	dead = new(atomic.Bool)
	openTunnels.Lock()
	openTunnels.n[k]++
	openTunnels.Unlock()
	sharedWay.Lock()
	if sharedWay.of != nil {
		if sharedWay.of[k] == nil {
			sharedWay.of[k] = map[*atomic.Bool]bool{}
		}
		sharedWay.of[k][dead] = true
	}
	sharedWay.Unlock()
	return dead, func() {
		openTunnels.Lock()
		openTunnels.n[k]--
		openTunnels.Unlock()
		sharedWay.Lock()
		defer sharedWay.Unlock()
		if sharedWay.of != nil {
			for d := range sharedWay.of[k] {
				d.Store(true)
			}
			delete(sharedWay.of, k)
		}
	}
}

// oneTunnel holds the devices (by the public key of their certificate) that may have one tunnel at a
// time, with what ends the one they have, as Cloudflare does with a Zero Trust team's.
var oneTunnel struct {
	sync.Mutex
	of map[string]func()
}

// newTunnel is told of every tunnel a test gateway is asked for, before it answers.
func newTunnel(certs []*x509.Certificate, end func()) {
	pub, _ := x509.MarshalPKIXPublicKey(certs[0].PublicKey)
	oneTunnel.Lock()
	defer oneTunnel.Unlock()
	old, single := oneTunnel.of[string(pub)]
	if !single {
		return
	}
	if old != nil {
		old()
	}
	oneTunnel.of[string(pub)] = end
}

// farDrops, when set, says which packets the HTTP/3 gateways take and never deliver.
var farDrops atomic.Pointer[func(p []byte) bool]

// farBack is asked about every packet on its way to the client: true loses it.
var farBack atomic.Pointer[func([]byte) bool]

// oneCert, when set, is the certificate every test gateway shows (Cloudflare's all have one key).
var oneCert *struct {
	c   tls.Certificate
	key string
}

func shareCert(t *testing.T) {
	c, key := serverCert(t)
	oneCert = &struct {
		c   tls.Certificate
		key string
	}{c, key}
	t.Cleanup(func() { oneCert = nil })
}

func serverCert(t *testing.T) (tls.Certificate, string) {
	if oneCert != nil {
		return oneCert.c, oneCert.key
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
}

func masqueAccount(t *testing.T, dir, name, peerPEM string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	a := &Account{Kind: "masque", ID: "test", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(der),
		PeerPublic: peerPEM, V4: nearIP}
	if err := a.Save(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

// h3Server answers CONNECT-IP over HTTP/3 the way the gateway does (protocol cf-connect-ip).
func h3Server(t *testing.T, far *Stack) (netip.AddrPort, string) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return h3ServerOn(t, udp, far)
}

func h3ServerOn(t *testing.T, udp net.PacketConn, far *Stack) (netip.AddrPort, string) {
	cert, pemKey := serverCert(t)
	tmpl := uritemplate.MustNew(masqueURI)
	p := connectip.Proxy{}
	srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}),
		// like the real gateway, whose tunnel carries 1280-byte packets whole
		QUICConfig:      &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350, Versions: []quic.Version{quic.Version1, quic.Version2}},
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, err := connectip.ParseRequest(r, tmpl, masqueProto)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var now atomic.Pointer[connectip.Conn]
			newTunnel(r.TLS.PeerCertificates, func() {
				if ip := now.Load(); ip != nil {
					_ = ip.Close()
				}
			})
			ip, err := p.Proxy(w, req)
			if err != nil {
				return
			}
			now.Store(ip)
			dead, end := opened(r.TLS.PeerCertificates)
			defer end()
			serveIP(ip, far, dead)
		}),
	}
	go srv.Serve(udp)
	t.Cleanup(func() { srv.Close(); udp.Close() })
	return udp.LocalAddr().(*net.UDPAddr).AddrPort(), pemKey
}

// wgServerOn runs a WireGuard server whose UDP is a port of the stack `on` and whose
// tunnel ends in `far`.
func wgServerOn(t *testing.T, on *Stack, port uint16, far *Stack, clientPub []byte, clientIP string) []byte {
	return wgServerBind(t, &stackBind{st: on}, port, far, clientPub, clientIP)
}

func wgServerBind(t *testing.T, on conn.Bind, port uint16, far *Stack, clientPub []byte, clientIP string) []byte {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	wgServerKey(t, priv, on, port, far, clientPub, clientIP)
	return priv.PublicKey().Bytes()
}

func wgServerKey(t *testing.T, priv *ecdh.PrivateKey, on conn.Bind, port uint16, far *Stack, clientPub []byte, clientIP string) {
	t.Helper()
	d := device.NewDevice(newDevTun(newStackDevice(far), 1280), on, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(priv.Bytes()), port, hex.EncodeToString(clientPub), clientIP)
	if err := d.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
}

// h2Server answers the gateway's HTTP/2 form: CONNECT with cf-connect-proto, each packet a
// DATAGRAM capsule (type 0) in the bodies, the bare IP packet without a context id.
func h2Server(t *testing.T, far *Stack) (netip.AddrPort, string, *int) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	key, conns := h2ServerOn(t, raw, far)
	return raw.Addr().(*net.TCPAddr).AddrPort(), key, conns
}

func h2ServerOn(t *testing.T, raw net.Listener, far *Stack) (string, *int) {
	cert, pemKey := serverCert(t)
	ln := tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}, ClientAuth: tls.RequireAnyClientCert})
	conns := new(int)
	h2s := &http2.Server{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			*conns++
			if err := c.(*tls.Conn).Handshake(); err != nil {
				c.Close()
				continue
			}
			go h2s.ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect || r.Header.Get("Cf-Connect-Proto") != masqueProto {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				newTunnel(c.(*tls.Conn).ConnectionState().PeerCertificates, func() { _ = c.Close() })
				dead, end := opened(c.(*tls.Conn).ConnectionState().PeerCertificates)
				defer end()
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				var mu sync.Mutex
				ended := false
				defer func() { mu.Lock(); ended = true; mu.Unlock() }()
				newest(far, func(payload []byte) {
					if dead.Load() {
						return
					}
					capsule := quicvarint.Append(nil, 0)
					capsule = quicvarint.Append(capsule, uint64(len(payload)))
					mu.Lock()
					defer mu.Unlock()
					if ended {
						return
					}
					if _, err := w.Write(append(capsule, payload...)); err == nil {
						w.(http.Flusher).Flush()
					}
				})
				br := bufio.NewReader(r.Body)
				for {
					typ, err := quicvarint.Read(br)
					if err != nil {
						return
					}
					n, err := quicvarint.Read(br)
					if err != nil {
						return
					}
					b := make([]byte, n)
					if _, err := io.ReadFull(br, b); err != nil {
						return
					}
					if typ == 0 && len(b) > 0 && !dead.Load() {
						_ = far.WritePacket(b)
					}
				}
			})})
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return pemKey, conns
}

func TestMasqueH3EndToEnd(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		t.Run(fmt.Sprint("v2=", v2), func(t *testing.T) {
			far := farStack(t)
			addr, pemKey := h3Server(t, far)
			dir := t.TempDir()
			masqueAccount(t, dir, "masque.json", pemKey)
			socks := freeTCPAddr(t)
			raw, _ := jsonMarshal(Config{Transport: "masque", Accounts: dir, TunFd: -1, Socks: socks, QUICv2: v2,
				Noize: "firewall", Peers: []string{addr.String()}})
			s, err := Start(raw)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			st := waitReady(t, s)
			if st.Detail != "MASQUE HTTP/3" || st.Colo != "TST" || st.Loc != "XX" {
				t.Fatalf("status %+v", st)
			}
			if got := getViaSocks(t, socks, "h3"); got != "hello /h3" {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestMasqueH2EndToEndFragmented(t *testing.T) {
	far := farStack(t)
	addr, pemKey, conns := h2Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", pemKey)
	socks := freeTCPAddr(t)
	raw, _ := jsonMarshal(Config{Transport: "masque", H2: true, Accounts: dir, TunFd: -1, Socks: socks,
		Fragment: true, FragSize: "5-20", FragDelay: "1-3", Peers: []string{addr.String()}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	st := waitReady(t, s)
	if st.Detail != "MASQUE HTTP/2" {
		t.Fatalf("status %+v", st)
	}
	for i := 0; i < 3; i++ {
		if got := getViaSocks(t, socks, fmt.Sprint("h2-", i)); got != fmt.Sprint("hello /h2-", i) {
			t.Fatalf("got %q", got)
		}
	}
	if *conns != 1 {
		t.Fatalf("%d TLS connections, want 1", *conns)
	}
}

func TestMasqueRefusesAnUnpinnedGateway(t *testing.T) {
	far := farStack(t)
	addr, _ := h3Server(t, far)
	_, otherKey := serverCert(t)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", otherKey)
	raw, _ := jsonMarshal(Config{Transport: "masque", Accounts: dir, TunFd: -1, Peers: []string{addr.String()}, PeerWait: 3})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	select {
	case <-s.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("did not give up")
	}
	if st := s.Status(); st.State != "failed" || !strings.Contains(st.Error, "not a Cloudflare gateway") {
		t.Fatalf("status %+v", st)
	}
}

// Two layers. The outer MASQUE gateway's far side is a stack at 10.9.0.1; on it listens the
// inner server (WireGuard for gool, MASQUE for mim) whose far side is a web stack at 10.8.0.1.
// The phone's account (the inner one) is 10.8.0.2.
func TestTwoLayers(t *testing.T) {
	for _, mode := range []string{"gool", "mim"} {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprint(mode, " h2=", h2), func(t *testing.T) {
				outerFar, err := NewStack([]netip.Addr{netip.MustParseAddr(farIP)}, 1280, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { outerFar.Close() })
				innerFar := webStack(t, "10.8.0.1")
				dir := t.TempDir()
				var outerAddr netip.AddrPort
				var outerKey string
				if h2 {
					outerAddr, outerKey, _ = h2Server(t, outerFar)
				} else {
					outerAddr, outerKey = h3Server(t, outerFar)
				}
				masqueAccount(t, dir, "masque.json", outerKey)
				cfg := Config{Transport: mode, H2: h2, Accounts: dir, TunFd: -1, Peers: []string{outerAddr.String()}, PeerWait: 4}
				if mode == "gool" {
					cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
					spub := wgServerOn(t, outerFar, 2408, innerFar, cpriv.PublicKey().Bytes(), "10.8.0.2")
					a := &Account{Kind: "wg", ID: "t", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(cpriv.Bytes()),
						PeerPublic: base64.StdEncoding.EncodeToString(spub), V4: "10.8.0.2"}
					if err := a.Save(filepath.Join(dir, "wg.json")); err != nil {
						t.Fatal(err)
					}
					cfg.InnerPeers = []string{farIP + ":2408"}
				} else {
					pc, err := outerFar.ListenUDPPort(443)
					if err != nil {
						t.Fatal(err)
					}
					_, innerKey := h3ServerOn(t, pc, innerFar)
					key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					der, _ := x509.MarshalECPrivateKey(key)
					a := &Account{Kind: "masque", ID: "t", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(der), PeerPublic: innerKey, V4: "10.8.0.2"}
					if err := a.Save(filepath.Join(dir, "masque2.json")); err != nil {
						t.Fatal(err)
					}
					cfg.InnerPeers = []string{farIP + ":443"}
				}
				cfg.Socks = freeTCPAddr(t)
				cfg.VerifyURLs = []string{"http://10.8.0.1/cdn-cgi/trace"}
				cfg.Remember = ptr(false)
				raw, _ := json.Marshal(cfg)
				s, err := Start(raw)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Stop()
				st := waitReady(t, s)
				if st.Inner != farIP+":"+map[string]string{"gool": "2408", "mim": "443"}[mode] || st.Gateway != outerAddr.String() {
					t.Fatalf("status %+v", st)
				}
				t.Logf("%s", st.Detail)
				for i := 0; i < 2; i++ {
					if got := getFrom(t, cfg.Socks, "10.8.0.1", fmt.Sprint(mode, i)); got != fmt.Sprint("hello /", mode, i) {
						t.Fatalf("got %q", got)
					}
				}
			})
		}
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func TestMain(m *testing.M) {
	// the check through each tunnel goes to the test's far web server
	defaultVerifyURLs = []string{"http://" + farIP + "/cdn-cgi/trace"}
	code := m.Run()
	if code != 0 {
		fmt.Fprintln(os.Stderr, DrainLog())
	}
	os.Exit(code)
}
