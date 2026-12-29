package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestHelpersAgainstXray runs every helper protocol and transport against a real Xray server, so our
// own clients are known to speak what the users' servers speak. It needs the binary (never part of
// this repository): KANKI_XRAY=/path/to/xray go test -run TestHelpersAgainstXray .
func TestHelpersAgainstXray(t *testing.T) {
	bin := os.Getenv("KANKI_XRAY")
	if bin == "" {
		t.Skip("KANKI_XRAY is not set")
	}
	dir := t.TempDir()
	cert, key := pemFiles(t, dir)
	// the well-known site REALITY borrows, and the place asked for through the helpers
	site := tlsSite(t, cert, key)
	target := echoServer(t)
	packets := udpEchoServer(t)

	uuid := "b831381d-6324-4d53-ad4f-8cda48b30811"
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rpriv, rpub := base64.RawURLEncoding.EncodeToString(priv.Bytes()), base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	k16, k32 := base64.StdEncoding.EncodeToString(randBytes(16)), base64.StdEncoding.EncodeToString(randBytes(32))
	u16 := base64.StdEncoding.EncodeToString(randBytes(16))
	tlsSet := map[string]any{"certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}}
	h3TLS := map[string]any{"alpn": []string{"h3"}, "certificates": tlsSet["certificates"]}
	h2TLS := map[string]any{"alpn": []string{"h2"}, "certificates": tlsSet["certificates"]}
	reality := map[string]any{"dest": site, "serverNames": []string{"site.test"}, "privateKey": rpriv, "shortIds": []string{"0123abcd"}}
	vless := func(flow string) map[string]any {
		return map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": uuid, "flow": flow}}}
	}
	vmess := map[string]any{"clients": []any{map[string]any{"id": uuid}}}
	trojan := map[string]any{"clients": []any{map[string]any{"password": "p@ss/w+rd"}}}
	st := func(network, sec string, extra map[string]any) map[string]any {
		m := map[string]any{"network": network, "security": sec}
		switch sec {
		case "tls":
			m["tlsSettings"] = tlsSet
			if network == "grpc" || network == "xhttp" {
				m["tlsSettings"] = h2TLS
			}
		case "reality":
			m["realitySettings"] = reality
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	ws := map[string]any{"wsSettings": map[string]any{"path": "/ws"}}
	hu := map[string]any{"httpupgradeSettings": map[string]any{"path": "/hu"}}
	gr := map[string]any{"grpcSettings": map[string]any{"serviceName": "svc"}}
	xh := map[string]any{"xhttpSettings": map[string]any{"path": "/xh"}}
	hd := map[string]any{"tcpSettings": map[string]any{"header": map[string]any{"type": "http"}}}
	rq := "&security=reality&sni=site.test&fp=chrome&sid=0123abcd&pbk=" + rpub

	type tc struct {
		name, proto string
		set         any
		stream      map[string]any
		link        func(port int) string
	}
	vl := func(q string) func(int) string {
		return func(p int) string {
			return fmt.Sprintf("vless://%s@127.0.0.1:%d?encryption=none&%s#تست", uuid, p, q)
		}
	}
	vm := func(m map[string]any) func(int) string {
		return func(p int) string {
			m["v"], m["ps"], m["add"], m["port"], m["id"], m["aid"] = "2", "تست", "127.0.0.1", p, uuid, "0"
			b, _ := json.Marshal(m)
			return "vmess://" + base64.StdEncoding.EncodeToString(b)
		}
	}
	tr := func(q string) func(int) string {
		return func(p int) string {
			return fmt.Sprintf("trojan://%s@127.0.0.1:%d?allowInsecure=1&sni=site.test&%s", url.PathEscape("p@ss/w+rd"), p, q)
		}
	}
	ss := func(method, pass string) func(int) string {
		return func(p int) string {
			return fmt.Sprintf("ss://%s@127.0.0.1:%d#x", base64.RawURLEncoding.EncodeToString([]byte(method+":"+pass)), p)
		}
	}
	cases := []tc{
		{"socks", "socks", map[string]any{"udp": true, "ip": "127.0.0.1", "auth": "password", "accounts": []any{map[string]any{"user": "u", "pass": "p"}}}, nil, func(p int) string { return fmt.Sprintf("socks5://u:p@127.0.0.1:%d", p) }},
		{"http", "http", map[string]any{"accounts": []any{map[string]any{"user": "u", "pass": "p"}}}, nil, func(p int) string { return fmt.Sprintf("http://u:p@127.0.0.1:%d", p) }},
		{"vless tcp", "vless", vless(""), st("tcp", "none", nil), vl("type=tcp&security=none")},
		{"vless tcp header", "vless", vless(""), st("tcp", "none", hd), vl("type=tcp&headerType=http&host=a.com")},
		{"vless ws", "vless", vless(""), st("ws", "none", ws), vl("type=ws&path=%2Fws%3Fed%3D2048")},
		{"vless ws tls", "vless", vless(""), st("ws", "tls", ws), vl("type=ws&path=%2Fws&security=tls&allowInsecure=1&sni=site.test")},
		{"vless httpupgrade tls", "vless", vless(""), st("httpupgrade", "tls", hu), vl("type=httpupgrade&path=%2Fhu&security=tls&allowInsecure=1")},
		{"vless grpc tls", "vless", vless(""), st("grpc", "tls", gr), vl("type=grpc&serviceName=svc&security=tls&allowInsecure=1")},
		{"vless vision tls", "vless", vless(visionFlow), st("tcp", "tls", nil), vl("type=tcp&security=tls&allowInsecure=1&flow=" + visionFlow)},
		{"vless vision reality", "vless", vless(visionFlow), st("tcp", "reality", nil), vl("type=tcp&flow=" + visionFlow + rq)},
		{"vless vision reality firefox", "vless", vless(visionFlow), st("tcp", "reality", nil), vl("type=tcp&flow=" + visionFlow + "&security=reality&sni=site.test&fp=firefox&sid=0123abcd&pbk=" + rpub)},
		{"vless reality", "vless", vless(""), st("tcp", "reality", nil), vl("type=tcp" + rq)},
		{"vless reality grpc", "vless", vless(""), st("grpc", "reality", gr), vl("type=grpc&serviceName=svc" + rq)},
		{"vless reality xhttp", "vless", vless(""), st("xhttp", "reality", xh), vl("type=xhttp&path=%2Fxh" + rq)},
		{"vless tls xhttp packet-up", "vless", vless(""), st("xhttp", "tls", xh), vl("type=xhttp&path=%2Fxh&security=tls&allowInsecure=1&mode=auto")},
		{"vless tls xhttp stream-up", "vless", vless(""), st("xhttp", "tls", xh), vl("type=xhttp&path=%2Fxh&security=tls&allowInsecure=1&mode=stream-up")},
		{"vmess tcp", "vmess", vmess, st("tcp", "none", nil), vm(map[string]any{"net": "tcp", "scy": "auto"})},
		{"vmess chacha ws tls", "vmess", vmess, st("ws", "tls", ws), vm(map[string]any{"net": "ws", "path": "/ws", "tls": "tls", "scy": "chacha20-poly1305", "allowInsecure": 1})},
		{"trojan tls", "trojan", trojan, st("tcp", "tls", nil), tr("type=tcp")},
		{"trojan ws tls", "trojan", trojan, st("ws", "tls", ws), tr("type=ws&path=/ws")},
		{"ss aes-256", "shadowsocks", map[string]any{"network": "tcp,udp", "method": "aes-256-gcm", "password": "pw"}, nil, ss("aes-256-gcm", "pw")},
		{"ss chacha", "shadowsocks", map[string]any{"network": "tcp,udp", "method": "chacha20-ietf-poly1305", "password": "pw"}, nil, ss("chacha20-ietf-poly1305", "pw")},
		{"ss 2022 128", "shadowsocks", map[string]any{"network": "tcp,udp", "method": "2022-blake3-aes-128-gcm", "password": k16}, nil, ss("2022-blake3-aes-128-gcm", k16)},
		{"ss 2022 256", "shadowsocks", map[string]any{"network": "tcp,udp", "method": "2022-blake3-aes-256-gcm", "password": k32}, nil, ss("2022-blake3-aes-256-gcm", k32)},
		{"ss 2022 users", "shadowsocks", map[string]any{"network": "tcp,udp", "method": "2022-blake3-aes-128-gcm", "password": k16, "clients": []any{map[string]any{"password": u16}}}, nil, ss("2022-blake3-aes-128-gcm", k16+":"+u16)},
	}
	hy := func(q string) func(int) string {
		return func(p int) string {
			return fmt.Sprintf("hy2://secret@127.0.0.1:%d/?sni=site.test&insecure=1%s#hy", p, q)
		}
	}
	hySet := map[string]any{"version": 2, "clients": []any{map[string]any{"auth": "secret"}}}
	hyStream := func(extra map[string]any) map[string]any {
		m := map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": h3TLS, "hysteriaSettings": map[string]any{"version": 2}}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	cases = append(cases, tc{"hysteria2", "hysteria", hySet, hyStream(nil), hy("")},
		tc{"hysteria2 salamander", "hysteria", hySet, hyStream(map[string]any{"finalmask": map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": "obfspass"}}}}}), hy("&obfs=salamander&obfs-password=obfspass")})
	var ins []any
	used := map[int]bool{}
	ports := map[string]int{}
	for _, c := range cases {
		p := freeTCPPort(t, used)
		used[p] = true
		ports[c.name] = p
		in := map[string]any{"listen": "127.0.0.1", "port": p, "protocol": c.proto, "settings": c.set}
		if c.stream != nil {
			in["streamSettings"] = c.stream
		}
		ins = append(ins, in)
	}
	cfg, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "debug"}, "inbounds": ins, "outbounds": []any{map[string]any{"protocol": "freedom"}}})
	cf := filepath.Join(dir, "x.json")
	if err := os.WriteFile(cf, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, _ := os.Create(filepath.Join(dir, "x.log"))
	cmd := exec.Command(bin, "run", "-c", cf)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(1500 * time.Millisecond)

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, err := ParseHelper(c.link(ports[c.name]))
			if err != nil {
				t.Fatal(err)
			}
			tryHelper(t, h, target)
			if c.proto == "http" {
				l, _ := openHelper(context.Background(), h)
				if _, err := l.DialUDP(context.Background(), packets); !errors.Is(err, errNoUDP) || CodeOf(err.Error()) != "HELPER_NO_UDP" {
					t.Fatal(err)
				}
				return
			}
			tryHelperUDP(t, h, packets)
			for _, k := range []string{"vless vision reality", "vless reality xhttp", "vmess chacha ws tls", "trojan tls", "ss 2022 128", "hysteria2"} {
				if c.name == k {
					wireGuardThrough(t, c.link(ports[c.name]), packets)
				}
			}
		})
	}
	if t.Failed() {
		b, _ := os.ReadFile(logFile.Name())
		t.Logf("%s", b[max(0, len(b)-6000):])
	}
}

// tryHelper sends data both ways through a helper to an HTTPS echo: a TLS handshake first (what
// vision looks for), then bodies of several sizes.
func tryHelper(t *testing.T, h *Helper, target string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	l, err := openHelper(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := l.Dial(ctx, "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	dl, _ := ctx.Deadline()
	_ = c.SetDeadline(dl)
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := tc.HandshakeContext(ctx); err != nil {
		t.Fatal("inner tls: ", err)
	}
	for _, n := range []int{1, 900, 20_000, 300_000} {
		out := randBytes(n)
		go func() { _, _ = tc.Write(out) }()
		in := make([]byte, n)
		if _, err := io.ReadFull(tc, in); err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if string(in) != string(out) {
			t.Fatalf("%d bytes came back wrong", n)
		}
	}
	if l.open() != 1 {
		t.Fatalf("%d connections open, want 1", l.open())
	}
	l.Close()
	if _, err := tc.Write([]byte("x")); err == nil {
		if _, err := tc.Read(make([]byte, 1)); err == nil {
			t.Fatal("the connection lives on after the helper was closed")
		}
	}
	if _, err := l.Dial(ctx, "tcp", target); err == nil {
		t.Fatal("a closed helper still dials")
	}
}

// wireGuardThrough is a whole session of Amnezia's through a config: apart from it after the handshake, and
// all of it inside.
func wireGuardThrough(t *testing.T, link string, packets netip.AddrPort) {
	t.Helper()
	oldAsk, oldRest := udpAsk, configRest
	udpAsk, configRest = []netip.AddrPort{packets}, 600*time.Millisecond
	defer func() { udpAsk, configRest = oldAsk, oldRest }()
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	port, pub := wgServer(t, priv.PublicKey().Bytes())
	dir := t.TempDir()
	writeWGAccount(t, dir, "wg.json", priv, pub, port)
	for _, mode := range []string{"handshake", "all"} {
		socks := freeTCPAddr(t)
		raw, _ := jsonMarshal(Config{Transport: "wg", Accounts: dir, TunFd: -1, Socks: socks, Peers: []string{fmt.Sprintf("127.0.0.1:%d", port)},
			AWG: &AWG{Jc: 3, Jmin: 20, Jmax: 40, I: []string{"<r 60>"}}, VerifyURLs: []string{"http://" + farIP + "/cdn-cgi/trace"},
			Helper: &HelperCfg{Config: link, Mode: mode}})
		start := time.Now()
		s, err := Start(raw)
		if err != nil {
			t.Fatal(err)
		}
		st := waitReady(t, s)
		took := time.Since(start)
		if want := map[string]string{"handshake": "direct", "all": "helper"}[mode]; st.Path != want || st.Detail != "Amnezia · full disguise" {
			t.Fatalf("%s: %+v\n%s", mode, st, DrainLog())
		}
		if mode == "handshake" {
			waitFor(t, "the config stays on", func() bool { return !s.Status().HelperOn })
		}
		pageComes(t, socks)
		t.Logf("%s: ready after %d ms", mode, took.Milliseconds())
		s.Stop()
	}
}

// udpEchoServer answers each packet with itself.
func udpEchoServer(t *testing.T) netip.AddrPort {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	_ = u.SetReadBuffer(1 << 20)
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := u.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			_, _ = u.WriteToUDPAddrPort(b[:n], from)
		}
	}()
	return u.LocalAddr().(*net.UDPAddr).AddrPort()
}

// tryHelperUDP sends packets of every size WireGuard makes to an echo: each comes back by itself, whole,
// also when many are on their way at once. Where it is UDP all the way a few may be lost.
func tryHelperUDP(t *testing.T, h *Helper, target netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	l, err := openHelper(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	most := 1300
	if l.hy != nil {
		// a Hysteria server takes 1200 bytes at a time, and this Xray keeps the first piece of a split packet in
		// the buffer it reads the next one into (TestHysteriaSplitsPackets is about the pieces)
		most = hy2Room + 32
	}
	c, err := l.DialUDP(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	reader := echoed(t, c, most)
	l.Close()
	select {
	case <-reader:
	case <-time.After(3 * time.Second):
		t.Fatal("the helper was closed, and whoever reads from it still waits")
	}
}

// echoed sends packets of up to most bytes over c, which must give each back, or nearly. It leaves a reader
// behind, which ends with c.
func echoed(t *testing.T, c net.Conn, most int) (reader chan struct{}) {
	t.Helper()
	const count = 600
	size := func(i int) int { return 32 + i*(most-32)/count }
	came := make(chan struct{}, count)
	bad := make(chan string, count)
	reader = make(chan struct{})
	go func() {
		defer close(reader)
		b := make([]byte, 2200)
		for {
			n, err := c.Read(b)
			if err != nil {
				return
			}
			if k := int(binary.BigEndian.Uint32(b)); k >= count || n != size(k) || b[n-1] != byte(k+n-1) {
				bad <- fmt.Sprintf("a packet came back wrong: number %d, %d bytes", k, n)
			}
			came <- struct{}{}
		}
	}()
	got := 0
	take := func(wait time.Duration) bool {
		select {
		case <-came:
			got++
			return true
		case <-time.After(wait):
			return false
		}
	}
	for i := range count {
		b := make([]byte, size(i))
		for j := 4; j < len(b); j++ {
			b[j] = byte(i + j)
		}
		binary.BigEndian.PutUint32(b, uint32(i))
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		if i >= 20 { // so many on their way at once
			take(20 * time.Millisecond)
		}
	}
	for got < count && take(300*time.Millisecond) {
	}
	select {
	case s := <-bad:
		t.Fatal(s)
	default:
	}
	if got < count*9/10 {
		t.Fatalf("%d of %d packets came back", got, count)
	}
	return reader
}

// TestHysteriaSplitsPackets: what does not fit a QUIC datagram goes in pieces, and pieces are put together.
func TestHysteriaSplitsPackets(t *testing.T) {
	shareCert(t)
	cert, _ := serverCert(t)
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	conf := &quic.Config{EnableDatagrams: true, DisablePathMTUDiscovery: true}
	ln, err := quic.Listen(u, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"x"}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); u.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { // every piece goes back as it came
		q, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		for {
			b, err := q.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			_ = q.SendDatagram(b)
		}
	}()
	q, err := quic.DialAddr(ctx, u.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer q.CloseWithError(0, "")
	c, err := (&hy2Client{q: q, udpOK: true}).packets(netip.MustParseAddrPort("162.159.192.1:2408"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoed(t, c, 2100)
}

// freeTCPPort is one below the range the system hands out itself: until Xray listens on it, no other
// test running at the same time is given it.
func freeTCPPort(t *testing.T, used map[int]bool) int {
	for try := 0; try < 200; try++ {
		p := 20000 + int(binary.BigEndian.Uint16(randBytes(2)))%12000
		if used[p] {
			continue
		}
		if l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p))); err == nil {
			l.Close()
			return p
		}
	}
	t.Fatal("no free port")
	return 0
}

// echoServer is a TLS 1.3 echo on loopback.
func echoServer(t *testing.T) string {
	cert, _ := serverCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func tlsSite(t *testing.T, cert, key string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = http.ServeTLS(ln, http.NotFoundHandler(), cert, key) }()
	return ln.Addr().String()
}
