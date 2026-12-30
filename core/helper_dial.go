package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// helperLink is a helper in use. Everything it opened is its own: Close switches all of it off, so
// after a handoff nothing of the user's server stays in the path.
type helperLink struct {
	h    *Helper
	mu   sync.Mutex
	live map[io.Closer]struct{}
	shut bool

	wg *wgHelper // a WireGuard helper's tunnel
	hy *hy2Client
	// its server answered at least once
	opened atomic.Bool
}

// openHelper makes a helper ready to dial. A WireGuard or Hysteria2 one connects here; the others
// connect once per dial.
func openHelper(ctx context.Context, h *Helper) (*helperLink, error) {
	l := &helperLink{h: h, live: map[io.Closer]struct{}{}}
	var err error
	switch h.Kind {
	case "wireguard":
		l.wg, err = openWGHelper(helperBase(ctx), h)
	case "hysteria2":
		l.hy, err = openHy2(helperBase(ctx), h)
	}
	if err != nil {
		return nil, helperErr(h, err)
	}
	l.opened.Store(l.wg != nil || l.hy != nil)
	return l, nil
}

// helperBase is ctx without the helper in it: how the helper itself is reached.
func helperBase(ctx context.Context) context.Context {
	n := netOf(ctx)
	n.out.Dial = nil
	return WithNet(ctx, n.out, n.api)
}

// Dial connects to addr (ip:port or host:port) from the helper's machine.
func (l *helperLink) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	c, err := l.dial(helperBase(ctx), addr)
	if err != nil {
		return nil, helperErr(l.h, err)
	}
	l.opened.Store(true)
	return l.keep(c)
}

func (l *helperLink) dial(ctx context.Context, addr string) (net.Conn, error) {
	switch {
	case l.wg != nil:
		return l.wg.st.DialContext(ctx, "tcp", addr)
	case l.hy != nil:
		return l.hy.dial(ctx, addr)
	}
	return l.stream(ctx, addr, false)
}

// stream is a TCP connection to the server with the config's layers on it, for a connection to addr or
// (udp) the packets of addr.
func (l *helperLink) stream(ctx context.Context, addr string, udp bool) (net.Conn, error) {
	h := l.h
	raw, err := dialHelperHost(ctx, h.Host, uint16(h.Port))
	if err != nil {
		return nil, err
	}
	// a caller that gives up ends the handshake at once
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	under := raw
	if f := apiOptsOf(ctx).Frag; f != nil && (h.Sec != "" || h.Net == "ws" || h.Net == "httpupgrade") {
		// the anti-filter cut of the first packet guards the helper's own ClientHello too
		under = newFragConn(ctx, raw, *f)
	}
	c, err := h.over(ctx, under, addr, udp)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return &overConn{Conn: c, raw: raw}, nil
}

// overConn is the last layer on a connection to the helper. Its close says goodbye layer by layer,
// but not for longer than closeGrace: then the TCP connection under them all is cut.
type overConn struct {
	net.Conn
	raw net.Conn
}

func (c *overConn) Close() error {
	defer time.AfterFunc(closeGrace, func() { _ = c.raw.SetDeadline(time.Unix(1, 0)); _ = c.raw.Close() }).Stop()
	return c.Conn.Close()
}

// keep remembers c so Close can end it.
func (l *helperLink) keep(c net.Conn) (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.shut {
		_ = c.Close()
		return nil, net.ErrClosed
	}
	k := &keptConn{Conn: c, l: l}
	l.live[k] = struct{}{}
	return k, nil
}

type keptConn struct {
	net.Conn
	l *helperLink
}

func (k *keptConn) Close() error {
	k.l.mu.Lock()
	delete(k.l.live, k)
	k.l.mu.Unlock()
	return k.Conn.Close()
}

// Close ends everything that goes through the helper.
func (l *helperLink) Close() {
	l.mu.Lock()
	l.shut = true
	var all []io.Closer
	for c := range l.live {
		all = append(all, c)
	}
	l.mu.Unlock()
	var wg sync.WaitGroup
	for _, c := range all {
		wg.Go(func() { _ = c.Close() })
	}
	wg.Wait()
	if l.wg != nil {
		l.wg.Close()
	}
	if l.hy != nil {
		l.hy.Close()
	}
}

// open says how many connections still go through the helper (tests).
func (l *helperLink) open() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.live)
}

// helperErr is an error of the way to the helper or through it, without its address in it: the
// report the user copies must not give their server away.
func helperErr(h *Helper, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		msg = oe.Op + ": " + oe.Err.Error()
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		msg = "its name did not resolve: " + de.Err
	}
	var he x509.HostnameError
	if errors.As(err, &he) {
		msg = "its certificate is for another name (wrong sni?)"
	}
	for _, name := range []string{h.Host, h.SNI, h.HostHdr} {
		if name != "" {
			msg = strings.ReplaceAll(msg, name, "<server>")
		}
	}
	return &helperError{msg: fmt.Sprintf("helper %s: %s", h.Label(), clip(msg, 160)), err: err}
}

// over lays the config's layers on a fresh TCP connection to the server: TLS, the transport, then
// the proxy protocol asking for addr.
func (h *Helper) over(ctx context.Context, raw net.Conn, addr string, udp bool) (net.Conn, error) {
	c := raw
	var rec *recordConn
	if h.Flow == visionFlow && !udp {
		// vision may leave TLS in the middle of the connection: nothing may be read ahead
		rec = &recordConn{Conn: raw}
		c = rec
	}
	alpn := ""
	var err error
	switch h.Sec {
	case "tls":
		c, alpn, err = h.tls(ctx, c)
	case "reality":
		c, alpn, err = h.reality(ctx, c)
	}
	if err != nil {
		return nil, err
	}
	switch h.Net {
	case "ws", "httpupgrade":
		c, err = h.upgrade(c)
	case "http":
		c = &headerConn{Conn: c, head: h.httpHeader()}
	case "grpc":
		c, err = h.grpc(ctx, c)
	case "xhttp":
		// a REALITY server names no protocol; it is HTTP/2 all the same
		if h.Sec == "tls" && alpn != "h2" {
			return nil, errors.New("the server did not take HTTP/2 for xhttp")
		}
		c, err = h.xhttp(ctx, c)
	}
	if err != nil {
		return nil, err
	}
	if udp && h.Kind != "socks5" {
		// packets that come while others are going out leave together
		c = coalesced(c, udpWaits)
	}
	switch h.Kind {
	case "socks5", "http", "https":
		u := &url.URL{}
		if h.User != "" || h.Pass != "" {
			u.User = url.UserPassword(h.User, h.Pass)
		}
		if h.Kind == "socks5" && udp {
			return socksPackets(ctx, c, u, h, addr)
		}
		if h.Kind == "socks5" {
			err = socksConnect(c, u, addr)
		} else {
			err = httpConnect(c, u, addr)
		}
		return c, err
	case "trojan":
		return trojanConn(c, h.Pass, addr, udp)
	case "vless":
		return vlessConn(c, rec, h, addr, udp)
	case "vmess":
		return vmessConn(c, h, addr, udp)
	case "ss":
		return ssConn(c, h, addr)
	}
	return nil, fmt.Errorf("kind %q is not supported", h.Kind)
}

// ------------------------------------------------------------------ TLS to the helper

// serverName is the name shown to the server: the config's, else its host header, else its address.
func (h *Helper) serverName() string {
	for _, s := range []string{h.SNI, h.HostHdr, h.Host} {
		if s = strings.TrimSpace(strings.SplitN(s, ",", 2)[0]); s != "" {
			return s
		}
	}
	return h.Host
}

func (h *Helper) nextProtos() []string {
	switch h.Net {
	case "ws", "httpupgrade", "http":
		return []string{"http/1.1"}
	case "grpc", "xhttp":
		return []string{"h2"}
	}
	switch {
	case h.Kind == "https":
		return []string{"http/1.1"}
	case len(h.ALPN) > 0:
		return h.ALPN
	}
	return []string{"h2", "http/1.1"}
}

func (h *Helper) print() *TLSPrint {
	fp := strings.ToLower(h.FP)
	if strings.HasPrefix(fp, "random") {
		fp = "chrome" // a random hello may leave out what a transport needs (h2)
	}
	return &TLSPrint{Profile: fp}
}

// verifyHelperRoots: the CAs a helper's certificate is checked against (nil: the system's); tests.
var verifyHelperRoots *x509.CertPool

func (h *Helper) tls(ctx context.Context, c net.Conn) (net.Conn, string, error) {
	cfg := &tls.Config{ServerName: h.serverName(), NextProtos: h.nextProtos(), MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: h.Insecure, RootCAs: verifyHelperRoots}
	if h.Pin != "" {
		pinned(cfg, h.Pin)
	}
	tc, alpn, err := tlsClient(ctx, c, cfg, h.print(), nil)
	if err != nil {
		return nil, "", fmt.Errorf("tls: %w", err)
	}
	return tc, alpn, nil
}

// pinned makes cfg trust the one certificate whose SHA-256 is pin (hex, with or without colons).
func pinned(cfg *tls.Config, pin string) {
	want := strings.ToLower(strings.NewReplacer(":", "", "-", "").Replace(pin))
	cfg.InsecureSkipVerify = true
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("the server sent no certificate")
		}
		if sum := sha256.Sum256(raw[0]); hex.EncodeToString(sum[:]) != want {
			return errors.New("the server's certificate is not the pinned one")
		}
		return nil
	}
}

// ------------------------------------------------------------------ finding the helper

// dialHelperHost connects to the user's server. Its name is looked up on the phone's network, and
// by DoH when that fails or answers with an address no server has (a poisoned answer).
func dialHelperHost(ctx context.Context, host string, port uint16) (net.Conn, error) {
	host = strings.Trim(host, "[]")
	if _, err := netip.ParseAddr(host); err == nil || outboundOf(ctx).Proxy != "" {
		return dialHostTCP(ctx, host, port)
	}
	ips, err := lookupHelper(ctx, host)
	if err != nil {
		return nil, err
	}
	var addrs []netip.AddrPort
	for _, ip := range ips {
		addrs = append(addrs, netip.AddrPortFrom(ip, port))
	}
	return dialTCP(ctx, addrs)
}

func lookupHelper(ctx context.Context, host string) ([]netip.Addr, error) {
	lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	ips, err := net.DefaultResolver.LookupNetIP(lctx, "ip", host)
	cancel()
	var good []netip.Addr
	for _, ip := range ips {
		if ip = ip.Unmap(); !poisoned(ip) {
			good = append(good, ip)
		}
	}
	if len(good) > 0 {
		return good, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	for _, server := range []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://9.9.9.9/dns-query"} {
		q, qerr := dnsQuery(strings.TrimSuffix(host, ".")+".", dnsmessage.TypeA)
		if qerr != nil {
			return nil, qerr
		}
		dctx, dcancel := context.WithTimeout(ctx, 4*time.Second)
		ans, derr := dohAsker(server, nil)(dctx, q)
		dcancel()
		if derr != nil {
			continue
		}
		for _, ip := range addrsFromAnswer(ans) {
			if !poisoned(ip) {
				good = append(good, ip)
			}
		}
		if len(good) > 0 {
			return good, nil
		}
	}
	if err == nil {
		err = errors.New("the name of the server only resolves to a blocked address")
	}
	return nil, err
}

// poisoned says whether a resolver's answer is a filter's: unspecified, loopback, or the 10.10.34.x
// page Iranian resolvers send blocked names to. Other private addresses may be the user's own LAN.
func poisoned(ip netip.Addr) bool {
	return ip.IsUnspecified() || netip.MustParsePrefix("10.10.34.0/24").Contains(ip)
}

func addrsFromAnswer(ans []byte) []netip.Addr {
	var m dnsmessage.Message
	if m.Unpack(ans) != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range m.Answers {
		switch r := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(r.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(r.AAAA))
		}
	}
	return out
}

// ------------------------------------------------------------------ addresses and headers

// proxyAddr is addr in the forms the protocols write it: SOCKS5's (type 1/3/4, address, port; also
// Shadowsocks and Trojan) or, portFirst, V2Ray's (port, type 1/2/3, address).
func proxyAddr(addr string, portFirst bool) ([]byte, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("bad port %q", ps)
	}
	name, v6 := byte(3), byte(4)
	if portFirst {
		name, v6 = 2, 3
	}
	var a []byte
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a = append([]byte{1}, ip.AsSlice()...)
		} else {
			a = append([]byte{v6}, ip.AsSlice()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("host name longer than 255 bytes")
		}
		a = append([]byte{name, byte(len(host))}, host...)
	}
	p := binary.BigEndian.AppendUint16(nil, uint16(port))
	if portFirst {
		return append(p, a...), nil
	}
	return append(a, p...), nil
}

// leadConn writes lead in front of the first bytes written (or alone, when the first thing asked
// of it is a read), so a proxy's header and the first payload leave in one piece.
type leadConn struct {
	net.Conn
	mu   sync.Mutex
	lead []byte
}

func (c *leadConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lead == nil {
		return c.Conn.Write(p)
	}
	b := append(c.lead, p...)
	c.lead = nil
	if _, err := c.Conn.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *leadConn) flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lead == nil {
		return nil
	}
	b := c.lead
	c.lead = nil
	_, err := c.Conn.Write(b)
	return err
}

func (c *leadConn) Read(p []byte) (int, error) {
	if err := c.flush(); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

// trojanConn: the password's SHA-224 in hex, CRLF, CONNECT and the address, CRLF, then the payload.
func trojanConn(c net.Conn, pass, addr string, udp bool) (net.Conn, error) {
	a, err := proxyAddr(addr, false)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum224([]byte(pass))
	var b bytes.Buffer
	b.WriteString(hex.EncodeToString(sum[:]))
	b.WriteString("\r\n")
	b.WriteByte(map[bool]byte{false: 1, true: 3}[udp])
	b.Write(a)
	b.WriteString("\r\n")
	c = &leadConn{Conn: c, lead: b.Bytes()}
	if udp {
		return &trojanPackets{Conn: c, addr: a, r: bufio.NewReaderSize(c, 64<<10)}, nil
	}
	return c, nil
}

// headerConn is V2Ray's «tcp with an HTTP header»: the first write follows a made-up HTTP/1.1
// request, the first read an HTTP answer's header.
type headerConn struct {
	net.Conn
	head []byte
	once sync.Once
	rest []byte
	err  error
	read bool
}

func (h *Helper) hostHeader() string {
	if s := strings.TrimSpace(strings.SplitN(h.HostHdr, ",", 2)[0]); s != "" {
		return s
	}
	if h.SNI != "" {
		return h.SNI
	}
	if h.Port == 80 || h.Port == 443 {
		return h.Host
	}
	return net.JoinHostPort(h.Host, strconv.Itoa(h.Port))
}

// webPath is the config's path, starting with / and without V2Ray's own ed= parameter.
func (h *Helper) webPath() string {
	p := strings.TrimSpace(strings.SplitN(h.Path, ",", 2)[0])
	path, query, _ := strings.Cut(p, "?")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var keep []string
	for _, kv := range strings.Split(query, "&") {
		if kv != "" && !strings.HasPrefix(kv, "ed=") {
			keep = append(keep, kv)
		}
	}
	if len(keep) > 0 {
		path += "?" + strings.Join(keep, "&")
	}
	return path
}

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

func (h *Helper) httpHeader() []byte {
	return []byte("GET " + h.webPath() + " HTTP/1.1\r\nHost: " + h.hostHeader() + "\r\nUser-Agent: " + browserUA +
		"\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\nPragma: no-cache\r\n\r\n")
}

func (c *headerConn) Write(p []byte) (int, error) {
	done := false
	var err error
	c.once.Do(func() {
		done = true
		_, err = c.Conn.Write(append(c.head, p...))
	})
	if done {
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *headerConn) Read(p []byte) (int, error) {
	if !c.read {
		c.read = true
		var got []byte
		buf := make([]byte, 2048)
		for {
			n, err := c.Conn.Read(buf)
			got = append(got, buf[:n]...)
			if i := bytes.Index(got, []byte("\r\n\r\n")); i >= 0 {
				c.rest = got[i+4:]
				break
			}
			if err != nil || len(got) > 16<<10 {
				if err == nil {
					err = errors.New("no end of the HTTP header")
				}
				c.err = err
				break
			}
		}
	}
	if c.err != nil {
		return 0, c.err
	}
	if len(c.rest) > 0 {
		n := copy(p, c.rest)
		c.rest = c.rest[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// ------------------------------------------------------------------ WebSocket and HTTP upgrade

// upgrade asks for the WebSocket (RFC 6455) or, for httpupgrade, the bare connection after the 101.
func (h *Helper) upgrade(c net.Conn) (net.Conn, error) {
	key := base64.StdEncoding.EncodeToString(randBytes(16))
	req := "GET " + h.webPath() + " HTTP/1.1\r\nHost: " + h.hostHeader() + "\r\nUser-Agent: " + browserUA +
		"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
	if h.Net == "ws" {
		req += "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		return nil, err
	}
	// the answer's header, byte by byte: what follows it belongs to the tunnel
	var head []byte
	one := make([]byte, 1)
	for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		if len(head) > 16<<10 {
			return nil, errors.New("websocket: no end of the answer's header")
		}
		if _, err := io.ReadFull(c, one); err != nil {
			return nil, fmt.Errorf("websocket: %w", err)
		}
		head = append(head, one[0])
	}
	status, _, _ := strings.Cut(string(head), "\r\n")
	if f := strings.Fields(status); len(f) < 2 || f[1] != "101" {
		return nil, fmt.Errorf("websocket: the server answered «%s»", clip(status, 60))
	}
	if h.Net == "httpupgrade" {
		return c, nil
	}
	return &wsConn{Conn: c}, nil
}

// wsConn carries a byte stream in binary WebSocket messages.
type wsConn struct {
	net.Conn
	wmu  sync.Mutex
	left uint64 // of the message frame being read
	mask []byte
	pos  int
}

func (c *wsConn) frame(op byte, p []byte) error {
	b := make([]byte, 0, len(p)+14)
	b = append(b, 0x80|op)
	switch n := len(p); {
	case n < 126:
		b = append(b, 0x80|byte(n))
	case n < 1<<16:
		b = append(b, 0x80|126)
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	default:
		b = append(b, 0x80|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	mask := randBytes(4)
	b = append(b, mask...)
	at := len(b)
	b = append(b, p...)
	for i := range p {
		b[at+i] ^= mask[i&3]
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.Conn.Write(b)
	return err
}

func (c *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.frame(2, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) Read(p []byte) (int, error) {
	for c.left == 0 {
		var h [2]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			var x [2]byte
			if _, err := io.ReadFull(c.Conn, x[:]); err != nil {
				return 0, err
			}
			n = uint64(binary.BigEndian.Uint16(x[:]))
		case 127:
			var x [8]byte
			if _, err := io.ReadFull(c.Conn, x[:]); err != nil {
				return 0, err
			}
			n = binary.BigEndian.Uint64(x[:])
		}
		c.mask, c.pos = nil, 0
		if h[1]&0x80 != 0 {
			c.mask = make([]byte, 4)
			if _, err := io.ReadFull(c.Conn, c.mask); err != nil {
				return 0, err
			}
		}
		switch op := h[0] & 0x0f; op {
		case 0, 1, 2:
			c.left = n
		default: // control frames: at most 125 bytes
			if n > 125 {
				return 0, errors.New("websocket: bad control frame")
			}
			b := make([]byte, n)
			if _, err := io.ReadFull(c.Conn, b); err != nil {
				return 0, err
			}
			if op == 8 {
				return 0, io.EOF
			}
			if op == 9 {
				for i := range b {
					if c.mask != nil {
						b[i] ^= c.mask[i&3]
					}
				}
				if err := c.frame(10, b); err != nil {
					return 0, err
				}
			}
		}
	}
	if uint64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	if c.mask != nil {
		for i := 0; i < n; i++ {
			p[i] ^= c.mask[(c.pos+i)&3]
		}
	}
	c.pos += n
	c.left -= uint64(n)
	return n, err
}

// plainHeaders are the headers of a browser's own request.
func plainHeaders(h http.Header) {
	h.Set("User-Agent", browserUA)
	h.Set("Accept", "*/*")
	h.Set("Accept-Language", "en-US,en;q=0.9")
}
