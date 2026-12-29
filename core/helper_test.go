package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pemFiles writes a self-signed certificate and its key.
func pemFiles(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	c, _ := serverCert(t)
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o600) != nil ||
		os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600) != nil {
		t.Fatal("cannot write the certificate")
	}
	return cert, key
}

const (
	testUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
	testKey  = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
)

// Every form a user may paste.
func TestParseHelper(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, c := range []struct {
		name, in string
		want     func(h *Helper) bool
	}{
		{"socks5", "socks5://user:p%40ss@1.2.3.4:1080#Ankara", func(h *Helper) bool {
			return h.Kind == "socks5" && h.Host == "1.2.3.4" && h.Port == 1080 && h.User == "user" && h.Pass == "p@ss" && h.Name == "Ankara"
		}},
		{"telegram socks", "https://t.me/socks?server=tr.example.com&port=443&user=a&pass=b", func(h *Helper) bool {
			return h.Kind == "socks5" && h.Host == "tr.example.com" && h.Port == 443 && h.User == "a" && h.Pass == "b"
		}},
		{"plain", "1.2.3.4:1080:me:secret", func(h *Helper) bool {
			return h.Kind == "socks5" && h.Host == "1.2.3.4" && h.Port == 1080 && h.User == "me" && h.Pass == "secret"
		}},
		{"http", "http://u:p@proxy.example.com:8080", func(h *Helper) bool { return h.Kind == "http" && h.Port == 8080 && h.User == "u" }},
		{"vless reality", "vless://" + testUUID + "@5.6.7.8:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=" + strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(testKey), "=") + "&sid=0123ab&type=tcp#%F0%9F%87%B9%F0%9F%87%B7%20Turkey", func(h *Helper) bool {
			return h.Kind == "vless" && h.Flow == visionFlow && h.Sec == "reality" && h.SNI == "www.example.com" && h.SID == "0123ab" && strings.HasSuffix(h.Name, "Turkey")
		}},
		{"vless ws", "vless://" + testUUID + "@cdn.example.com:443?type=ws&security=tls&path=%2Fa%3Fed%3D2048&host=h.example.com", func(h *Helper) bool {
			return h.Net == "ws" && h.Sec == "tls" && h.HostHdr == "h.example.com" && strings.HasPrefix(h.Path, "/a")
		}},
		{"trojan", "trojan://secret@tr.example.com:443?sni=a.example.com#x", func(h *Helper) bool {
			return h.Kind == "trojan" && h.Pass == "secret" && h.Sec == "tls" && h.SNI == "a.example.com"
		}},
		{"ss new", "ss://" + b64("aes-256-gcm:pw") + "@1.2.3.4:8388#n", func(h *Helper) bool {
			return h.Kind == "ss" && h.Method == "aes-256-gcm" && h.Pass == "pw" && h.Port == 8388
		}},
		{"ss old", "ss://" + b64("chacha20-ietf-poly1305:pw@1.2.3.4:8388"), func(h *Helper) bool {
			return h.Kind == "ss" && h.Method == "chacha20-ietf-poly1305" && h.Host == "1.2.3.4"
		}},
		{"vmess", "vmess://" + b64(`{"v":"2","ps":"DE","add":"de.example.com","port":"443","id":"`+testUUID+`","aid":"0","scy":"auto","net":"ws","path":"/p","host":"h","tls":"tls","sni":"s"}`), func(h *Helper) bool {
			return h.Kind == "vmess" && h.Port == 443 && h.Net == "ws" && h.Path == "/p" && h.Sec == "tls" && h.SNI == "s" && h.Name == "DE"
		}},
		{"hysteria2", "hy2://pw@1.2.3.4:8443/?insecure=1&obfs=salamander&obfs-password=x&sni=s", func(h *Helper) bool {
			return h.Kind == "hysteria2" && h.Pass == "pw" && h.Insecure && h.Obfs == "salamander" && h.ObfsPass == "x"
		}},
		{"wireguard conf", "[Interface]\nPrivateKey = " + testKey + "\nAddress = 10.0.0.2/32, fd00::2/128\nDNS = 1.1.1.1\nMTU = 1380\nJc = 4\nJmin = 40\nJmax = 70\n\n[Peer]\nPublicKey = " + testKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = tr.example.com:51820\n", func(h *Helper) bool {
			return h.Kind == "wireguard" && h.Host == "tr.example.com" && h.Port == 51820 && len(h.WG.Addrs) == 2 && h.WG.MTU == 1380 && strings.Contains(strings.Join(h.WG.Extra, ";"), "jc=4")
		}},
		{"xray json", `{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"tr.example.com","port":443,"users":[{"id":"` + testUUID + `","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"s.example.com","publicKey":"` + strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(testKey), "=") + `","shortId":"ab","fingerprint":"firefox"}}}]}`, func(h *Helper) bool {
			return h.Kind == "vless" && h.Host == "tr.example.com" && h.Sec == "reality" && h.SNI == "s.example.com" && h.FP == "firefox"
		}},
	} {
		h, err := ParseHelper("\n " + c.in + " \n")
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !c.want(h) {
			t.Errorf("%s: read as %+v", c.name, h)
		}
		// what the log shows gives nothing of the server away
		for _, secret := range []string{h.Host, h.Pass, h.ID, h.Name} {
			if len(secret) > 2 && strings.Contains(h.Label(), secret) {
				t.Errorf("%s: label %q", c.name, h.Label())
			}
		}
	}
	for _, bad := range []string{"", "hello", "vless://", "vless://x@1.2.3.4:443", "vmess://!!!", "vmess://e30=", "ss://zz", "trojan://@h:1",
		"socks5://1.2.3.4:99999", "[Interface]\nPrivateKey = x", "{}", `{"outbounds":[]}`, "ftp://a:1", "1.2.3.4", "tuic://a:b@h:1",
		"vless://" + testUUID + "@h:443?security=reality", "hy2://pw@", strings.Repeat("a", 1<<16)} {
		if h, err := ParseHelper(bad); err == nil {
			t.Errorf("%.40q was read as %+v", bad, h)
		} else if CodeOf(err.Error()) != "HELPER_BAD_CONFIG" {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
}

func FuzzParseHelper(f *testing.F) {
	f.Add("vless://" + testUUID + "@h:443?type=ws")
	f.Add("[Interface]\nPrivateKey = " + testKey)
	f.Add(`{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{}]}}]}`)
	f.Fuzz(func(_ *testing.T, s string) { _, _ = ParseHelper(s) })
}

// serveOnce answers connections on ln with one of the small servers below.
func serveTCP(t *testing.T, ln net.Listener, f func(net.Conn)) {
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); f(c) }()
		}
	}()
}

func pipeTo(c net.Conn, addr string) {
	to, err := net.Dial("tcp", addr)
	if err != nil {
		return
	}
	defer to.Close()
	go func() { _, _ = io.Copy(to, c); to.Close() }()
	_, _ = io.Copy(c, to)
}

// Trojan over TLS and VLESS over plain TCP against servers written from their specifications (every
// protocol runs against a real server in helper_xray_test.go).
func TestHelperProtocols(t *testing.T) {
	target := echoServer(t)
	cert, _ := serverCert(t)
	readAddr := func(c net.Conn, portFirst bool) string {
		b := make([]byte, 7)
		if _, err := io.ReadFull(c, b); err != nil {
			return ""
		}
		ip, port := b[1:5], b[5:7]
		if portFirst {
			port, ip = b[0:2], b[3:7]
		}
		return fmt.Sprintf("%s:%d", net.IP(ip), int(port[0])<<8|int(port[1]))
	}
	tln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	serveTCP(t, tln, func(c net.Conn) {
		b := make([]byte, 56+2+1)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		sum := sha256.Sum224([]byte("secret"))
		if string(b[:56]) != hex.EncodeToString(sum[:]) || b[58] != 1 {
			return
		}
		to := readAddr(c, false)
		_, _ = io.ReadFull(c, b[:2])
		pipeTo(c, to)
	})
	vln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := uuidBytes(testUUID)
	serveTCP(t, vln, func(c net.Conn) {
		b := make([]byte, 1+16+1+1)
		if _, err := io.ReadFull(c, b); err != nil || b[0] != 0 || string(b[1:17]) != string(id) || b[17] != 0 || b[18] != 1 {
			return
		}
		to := readAddr(c, true)
		_, _ = c.Write([]byte{0, 0})
		pipeTo(c, to)
	})
	for _, link := range []string{
		"trojan://secret@" + tln.Addr().String() + "?allowInsecure=1&sni=site.test",
		"vless://" + testUUID + "@" + vln.Addr().String() + "?type=tcp",
	} {
		h, err := ParseHelper(link)
		if err != nil {
			t.Fatal(err)
		}
		tryHelper(t, h, target)
	}
	// a certificate nobody signed is refused unless the config says so
	h, _ := ParseHelper("trojan://secret@" + tln.Addr().String() + "?sni=site.test")
	l, err := openHelper(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.Dial(context.Background(), "tcp", target); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("a self-signed server was trusted: %v", err)
	}
}

// The test of a config says where its server is and whether the handshake could move to this line.
func TestCheckHelper(t *testing.T) {
	r := newHandoffRig(t)
	site := func(colo, loc string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, "ip=192.0.2.9\ncolo=%s\nloc=%s\nwarp=off\n", colo, loc)
			}))
		}()
		return "http://" + ln.Addr().String() + "/"
	}
	oldLine, oldCheck, oldGW := defaultVerifyURLs, checkURLs, checkGateways
	defer func() { defaultVerifyURLs, checkURLs, checkGateways = oldLine, oldCheck, oldGW }()
	defaultVerifyURLs, checkURLs, checkGateways = []string{site("FRA", "IR")}, []string{site("FRA", "DE")}, []netip.AddrPort{r.boot}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	oldAsk, oldWait := udpAsk, udpAskWait
	defer func() { udpAsk, udpAskWait = oldAsk, oldWait }()
	udpAsk, udpAskWait = []netip.AddrPort{udpEchoServer(t)}, 500*time.Millisecond
	cfg, file := "socks5://u:p@"+r.helper.addr+"#Berlin", filepath.Join(r.dir, "masque.json")
	rep, err := CheckHelper(ctx, cfg, file, true)
	if err != nil {
		t.Fatal(err)
	}
	if want := (HelperReport{Kind: "socks5", Name: "Berlin", IP: "192.0.2.9", Loc: "DE", Colo: "FRA", RTT: rep.RTT, Gateway: true, UDP: true, LineColo: "FRA", LineLoc: "IR", Same: true}); *rep != want {
		t.Fatalf("got %+v", rep)
	}
	defaultVerifyURLs = []string{site("IST", "TR")}
	if rep, err = CheckHelper(ctx, cfg, file, true); err != nil || rep.Same || rep.LineColo != "IST" {
		t.Fatalf("got %+v, %v", rep, err)
	}
	r.helper.mute.Store(true) // everything else is as good as before
	if rep, err = CheckHelper(ctx, cfg, file, true); err != nil || rep.UDP || !rep.Gateway {
		t.Fatalf("got %+v, %v", rep, err)
	}
	// only read, never tried
	if rep, err = CheckHelper(ctx, "vless://"+testUUID+"@192.0.2.1:443#x", "", false); err != nil || rep.Kind != "vless" || rep.Name != "x" {
		t.Fatalf("got %+v, %v", rep, err)
	}
	if _, err = CheckHelper(ctx, "socks5://u:no@"+r.helper.addr, file, true); ErrCode(err) != "HELPER_FAILED" {
		t.Fatalf("got %v", err)
	}
}
