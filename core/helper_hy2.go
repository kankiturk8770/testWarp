package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"
)

// hy2Client is a Hysteria2 server: one QUIC connection signed in by an HTTP/3 request, then a
// stream per TCP connection asked for.
type hy2Client struct {
	udp net.PacketConn
	tr  *quic.Transport
	q   *quic.Conn
}

func openHy2(ctx context.Context, h *Helper) (*hy2Client, error) {
	if outboundOf(ctx).Proxy != "" {
		return nil, errors.New("hysteria2 is UDP and cannot go through the upstream proxy")
	}
	ips := []netip.Addr{}
	if ip, err := netip.ParseAddr(strings.Trim(h.Host, "[]")); err == nil {
		ips = append(ips, ip.Unmap())
	} else if ips, err = lookupHelper(ctx, h.Host); err != nil {
		return nil, err
	}
	var to netip.AddrPort
	for _, ip := range ips {
		if outboundOf(ctx).allows(ip) && (!to.IsValid() || (ip.Is4() && !to.Addr().Is4())) {
			to = netip.AddrPortFrom(ip, uint16(h.Port))
		}
	}
	if !to.IsValid() {
		return nil, errors.New("no address of the allowed family")
	}
	network := "udp4"
	if to.Addr().Is6() {
		network = "udp6"
	}
	u, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	_ = u.SetReadBuffer(udpBuffer())
	_ = u.SetWriteBuffer(udpBuffer())
	c := &hy2Client{udp: u}
	if h.Obfs == "salamander" {
		c.udp = &salamander{PacketConn: u, key: []byte(h.ObfsPass)}
	}
	c.tr = &quic.Transport{Conn: c.udp}
	cfg := &tls.Config{ServerName: h.serverName(), NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13,
		InsecureSkipVerify: h.Insecure, RootCAs: verifyHelperRoots}
	if h.Pin != "" {
		pinned(cfg, h.Pin)
	}
	c.q, err = c.tr.Dial(ctx, net.UDPAddrFromAddrPort(to), cfg, &quic.Config{
		MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second, EnableDatagrams: true,
		InitialStreamReceiveWindow: 2 << 20, InitialConnectionReceiveWindow: 5 << 20})
	if err != nil {
		c.Close()
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
	if err != nil {
		c.Close()
		return nil, err
	}
	req.Header.Set("Hysteria-Auth", h.Pass)
	req.Header.Set("Hysteria-CC-RX", "0")
	req.Header.Set("Hysteria-Padding", padText(between(256, 1024)))
	rsp, err := (&http3.Transport{}).NewClientConn(c.q).RoundTrip(req)
	if err != nil {
		c.Close()
		return nil, err
	}
	_ = rsp.Body.Close()
	if rsp.StatusCode != 233 {
		c.Close()
		return nil, fmt.Errorf("hysteria2: the server refused the password (http %s)", strconv.Itoa(rsp.StatusCode))
	}
	return c, nil
}

func padText(n int) string {
	const set = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := randBytes(n)
	for i := range b {
		b[i] = set[int(b[i])%len(set)]
	}
	return string(b)
}

func (c *hy2Client) Close() {
	if c.q != nil {
		_ = c.q.CloseWithError(0x100, "")
	}
	_ = c.tr.Close()
	_ = c.udp.Close()
}

func (c *hy2Client) dial(ctx context.Context, addr string) (net.Conn, error) {
	st, err := c.q.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	pad := padText(between(64, 512))
	b := quicvarint.Append(nil, 0x401)
	b = quicvarint.Append(b, uint64(len(addr)))
	b = append(b, addr...)
	b = quicvarint.Append(b, uint64(len(pad)))
	b = append(b, pad...)
	s := &hy2Stream{Stream: st, q: c.q}
	if dl, ok := ctx.Deadline(); ok {
		_ = s.SetDeadline(dl)
	}
	// a caller that gives up ends the wait at once
	defer context.AfterFunc(ctx, func() { _ = s.SetDeadline(time.Unix(1, 0)) })()
	if _, err := s.Write(b); err != nil {
		_ = s.Close()
		return nil, err
	}
	r := quicvarint.NewReader(st)
	status, err := r.ReadByte()
	var msg []byte
	for i := 0; i < 2 && err == nil; i++ { // the message, then padding
		var n uint64
		if n, err = quicvarint.Read(r); err == nil {
			if n > 8192 {
				err = errors.New("hysteria2: a bad answer")
				break
			}
			p := make([]byte, n)
			if _, err = io.ReadFull(r, p); i == 0 {
				msg = p
			}
		}
	}
	if err == nil && status != 0 {
		err = fmt.Errorf("hysteria2: the server could not connect: %s", clip(string(msg), 80))
	}
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	_ = s.SetDeadline(time.Time{})
	return s, nil
}

type hy2Stream struct {
	*quic.Stream
	q *quic.Conn
}

func (s *hy2Stream) LocalAddr() net.Addr  { return s.q.LocalAddr() }
func (s *hy2Stream) RemoteAddr() net.Addr { return s.q.RemoteAddr() }
func (s *hy2Stream) Close() error {
	s.CancelRead(0)
	return s.Stream.Close()
}

// salamander is Hysteria2's obfuscation: 8 random bytes, then the packet XORed with
// BLAKE2b-256(password, those bytes).
type salamander struct {
	net.PacketConn
	key  []byte
	mu   sync.Mutex
	rbuf []byte
}

func (s *salamander) xor(salt, dst, src []byte) {
	k := blake2b.Sum256(append(append([]byte(nil), s.key...), salt...))
	for i := range src {
		dst[i] = src[i] ^ k[i%len(k)]
	}
}

func (s *salamander) WriteTo(p []byte, to net.Addr) (int, error) {
	b := make([]byte, 8+len(p))
	copy(b, randBytes(8))
	s.xor(b[:8], b[8:], p)
	if _, err := s.PacketConn.WriteTo(b, to); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *salamander) ReadFrom(p []byte) (int, net.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rbuf == nil {
		s.rbuf = make([]byte, 2048)
	}
	for {
		n, from, err := s.PacketConn.ReadFrom(s.rbuf)
		if err != nil {
			return 0, from, err
		}
		if n <= 8 || n-8 > len(p) {
			continue
		}
		s.xor(s.rbuf[:8], p, s.rbuf[8:n])
		return n - 8, from, nil
	}
}
