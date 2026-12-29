package core

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

// UDP through the user's config: AWG and WG go to Cloudflare's gateways through it as they are, and so
// does MASQUE over HTTP/3 when all of it goes that way. The gateway sees them come from the config's
// machine, in its country, for as long as they last.
//
// Each kind of server has its own way for UDP. A stream (VLESS, VMess, Trojan) carries the packets of one
// address with their length in front; Shadowsocks, SOCKS5, Hysteria 2 and WireGuard carry packets as
// packets. An HTTP proxy has none.

// errNoUDP: the config carries no UDP, by its kind or because its server drops it.
var errNoUDP = errors.New("this config carries no UDP")

// DialUDP opens a way for UDP packets to and from one address, from the helper's machine. On what it
// returns one Write is one packet, and so is one Read.
func (l *helperLink) DialUDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	c, err := l.dialUDP(helperBase(ctx), to)
	if err != nil {
		return nil, helperErr(l.h, err)
	}
	return l.keep(c)
}

func (l *helperLink) dialUDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	switch {
	case l.wg != nil:
		u, err := l.wg.st.ListenUDP(to.Addr().Is6())
		if err != nil {
			return nil, err
		}
		return &packetsTo{PacketConn: u, to: net.UDPAddrFromAddrPort(to)}, nil
	case l.hy != nil:
		return l.hy.packets(to)
	}
	switch l.h.Kind {
	case "http", "https":
		return nil, errNoUDP
	case "ss":
		return ssPackets(ctx, l.h, to)
	}
	return l.stream(ctx, to.String(), true)
}

// udpWaits is how much may wait for the connection to the config: a tenth of a second at 10 Mbit/s. What
// does not fit waits in the phone, where the newest packets can still be dropped.
const udpWaits = 128 << 10

// packetsTo is the packets of a socket that go to, and come from, one address.
type packetsTo struct {
	net.PacketConn
	to *net.UDPAddr
}

func (c *packetsTo) Write(p []byte) (int, error) { return c.WriteTo(p, c.to) }
func (c *packetsTo) RemoteAddr() net.Addr        { return c.to }
func (c *packetsTo) Read(p []byte) (int, error) {
	for {
		n, from, err := c.ReadFrom(p)
		if err != nil {
			return 0, err
		}
		if u, ok := from.(*net.UDPAddr); ok && u.Port == c.to.Port && u.IP.Equal(c.to.IP) {
			return n, nil
		}
	}
}

// packetPool holds what one packet and its header are written with.
var packetPool = sync.Pool{New: func() any { b := make([]byte, 0, 4096); return &b }}

// writeFramed writes head and p in one piece.
func writeFramed(c io.Writer, head func([]byte) []byte, p []byte) (int, error) {
	b := packetPool.Get().(*[]byte)
	defer packetPool.Put(b)
	*b = append(head((*b)[:0]), p...)
	if _, err := c.Write(*b); err != nil {
		return 0, err
	}
	return len(p), nil
}

// readFramed reads a packet of n bytes; what p has no room for is dropped with the rest of it.
func readFramed(r *bufio.Reader, p []byte, n int) (int, error) {
	m := min(n, len(p))
	if _, err := io.ReadFull(r, p[:m]); err != nil {
		return 0, err
	}
	if n > m {
		if _, err := r.Discard(n - m); err != nil {
			return 0, err
		}
	}
	return m, nil
}

// lenPackets is VLESS's UDP: each packet with its length (two bytes) in front.
type lenPackets struct {
	net.Conn
	r *bufio.Reader
}

func newLenPackets(c net.Conn) *lenPackets {
	return &lenPackets{Conn: c, r: bufio.NewReaderSize(c, 64<<10)}
}

func (c *lenPackets) Write(p []byte) (int, error) {
	return writeFramed(c.Conn, func(b []byte) []byte { return binary.BigEndian.AppendUint16(b, uint16(len(p))) }, p)
}

func (c *lenPackets) Read(p []byte) (int, error) {
	var l [2]byte
	if _, err := io.ReadFull(c.r, l[:]); err != nil {
		return 0, err
	}
	return readFramed(c.r, p, int(binary.BigEndian.Uint16(l[:])))
}

// trojanPackets is Trojan's: each packet with its address, its length and a line's end in front.
type trojanPackets struct {
	net.Conn
	addr []byte
	r    *bufio.Reader
}

func (c *trojanPackets) Write(p []byte) (int, error) {
	return writeFramed(c.Conn, func(b []byte) []byte {
		return append(binary.BigEndian.AppendUint16(append(b, c.addr...), uint16(len(p))), '\r', '\n')
	}, p)
}

func (c *trojanPackets) Read(p []byte) (int, error) {
	if err := skipProxyAddr(c.r); err != nil {
		return 0, err
	}
	var l [4]byte
	if _, err := io.ReadFull(c.r, l[:]); err != nil {
		return 0, err
	}
	if l[2] != '\r' || l[3] != '\n' {
		return 0, errors.New("trojan: a bad packet")
	}
	return readFramed(c.r, p, int(binary.BigEndian.Uint16(l[:])))
}

// skipProxyAddr reads an address as proxyAddr writes it, port last.
func skipProxyAddr(r *bufio.Reader) error {
	t, err := r.ReadByte()
	if err != nil {
		return err
	}
	n := 0
	switch t {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		b, err := r.ReadByte()
		if err != nil {
			return err
		}
		n = int(b)
	default:
		return fmt.Errorf("an address of type %d", t)
	}
	_, err = r.Discard(n + 2)
	return err
}

// afterProxyAddr is what follows such an address in b.
func afterProxyAddr(b []byte) ([]byte, bool) {
	n := 0
	switch {
	case len(b) < 2:
		return nil, false
	case b[0] == 1:
		n = 1 + 4 + 2
	case b[0] == 4:
		n = 1 + 16 + 2
	case b[0] == 3:
		n = 2 + int(b[1]) + 2
	default:
		return nil, false
	}
	if len(b) < n {
		return nil, false
	}
	return b[n:], true
}

// ------------------------------------------------------------------ servers with a UDP port

// helperUDP is a UDP socket connected to a port of the helper's machine.
func helperUDP(ctx context.Context, host string, port uint16) (*net.UDPConn, error) {
	if outboundOf(ctx).Proxy != "" {
		return nil, fmt.Errorf("%w: it cannot go through the upstream proxy", errNoUDP)
	}
	to, err := helperAddr(ctx, host, port)
	if err != nil {
		return nil, err
	}
	u, err := net.DialUDP(udpNetwork(to.Addr()), nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		return nil, err
	}
	_ = u.SetReadBuffer(udpBuffer())
	_ = u.SetWriteBuffer(udpBuffer())
	return u, nil
}

func udpNetwork(ip netip.Addr) string {
	if ip.Is6() {
		return "udp6"
	}
	return "udp4"
}

// helperAddr is an address of the helper's machine: IPv4 when it has one and the user allows it.
func helperAddr(ctx context.Context, host string, port uint16) (to netip.AddrPort, err error) {
	var ips []netip.Addr
	if ip, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else if ips, err = lookupHelper(ctx, host); err != nil {
		return to, err
	}
	for _, ip := range ips {
		if outboundOf(ctx).allows(ip) && (!to.IsValid() || (ip.Is4() && !to.Addr().Is4())) {
			to = netip.AddrPortFrom(ip, port)
		}
	}
	if !to.IsValid() {
		return to, errors.New("no address of the allowed family")
	}
	return to, nil
}

// ssPackets is Shadowsocks over UDP: every packet sealed by itself.
func ssPackets(ctx context.Context, h *Helper, to netip.AddrPort) (net.Conn, error) {
	s, err := newSS(h, to.String())
	if err != nil {
		return nil, err
	}
	u, err := helperUDP(ctx, h.Host, uint16(h.Port))
	if err != nil {
		return nil, err
	}
	if !s.m.is22 {
		return &ssUDP{UDPConn: u, s: s}, nil
	}
	return newSS22(u, s)
}

// ssUDP is the AEAD ciphers' (SIP004): a salt, then the address and the packet under its key.
type ssUDP struct {
	*net.UDPConn
	s *ssStream
}

func (c *ssUDP) seal(salt []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha1.New, c.s.key, salt, "ss-subkey", c.s.m.key)
	if err != nil {
		return nil, err
	}
	return c.s.m.aead(k)
}

func (c *ssUDP) Write(p []byte) (int, error) {
	salt := randBytes(c.s.m.key)
	a, err := c.seal(salt)
	if err != nil {
		return 0, err
	}
	b := make([]byte, 0, len(salt)+len(c.s.addr)+len(p)+a.Overhead())
	b = append(b, salt...)
	plain := append(append(make([]byte, 0, len(c.s.addr)+len(p)), c.s.addr...), p...)
	if _, err := c.UDPConn.Write(a.Seal(b, make([]byte, a.NonceSize()), plain, nil)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *ssUDP) Read(p []byte) (int, error) {
	b := make([]byte, 4096)
	for {
		n, err := c.UDPConn.Read(b)
		if err != nil {
			return 0, err
		}
		if n <= c.s.m.key {
			continue
		}
		a, err := c.seal(b[:c.s.m.key])
		if err != nil {
			return 0, err
		}
		plain, err := a.Open(nil, make([]byte, a.NonceSize()), b[c.s.m.key:n], nil)
		if err != nil {
			continue
		}
		if q, ok := afterProxyAddr(plain); ok {
			return copy(p, q), nil
		}
	}
}

// ss22UDP is the 2022 edition's (SIP022): a session and a packet number, then the body. With AES the
// numbers go in a block of their own and the body has the session's key; with ChaCha all of it is sealed
// with the user's key and a long random nonce.
type ss22UDP struct {
	*net.UDPConn
	s      *ssStream
	id     []byte
	head   cipher.Block // of our packets' numbers: the first key's
	back   cipher.Block // of the server's: the user's own
	ids    []func(numbers []byte) []byte
	body   cipher.AEAD // ours; with ChaCha the server's too
	mu     sync.Mutex
	n      uint64
	from   [8]byte // the server's session, and its key
	theirs cipher.AEAD
}

func newSS22(u *net.UDPConn, s *ssStream) (*ss22UDP, error) {
	c := &ss22UDP{UDPConn: u, s: s, id: randBytes(8)}
	var err error
	if !s.m.block {
		c.body, err = chacha20poly1305.NewX(s.key)
		return c, err
	}
	first := s.key
	if len(s.ids) > 0 {
		first = s.ids[0]
	}
	if c.head, err = aes.NewCipher(first); err != nil {
		return nil, err
	}
	if c.back, err = aes.NewCipher(s.key); err != nil {
		return nil, err
	}
	for i, k := range s.ids {
		next := s.key
		if i+1 < len(s.ids) {
			next = s.ids[i+1]
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		sum := blake3.Sum512(next)
		c.ids = append(c.ids, func(numbers []byte) []byte {
			id := make([]byte, 16)
			for j := range id {
				id[j] = sum[j] ^ numbers[j]
			}
			b.Encrypt(id, id)
			return id
		})
	}
	c.body, err = c.session(c.id)
	return c, err
}

// session is the key of one side's packets.
func (c *ss22UDP) session(id []byte) (cipher.AEAD, error) {
	k := make([]byte, c.s.m.key)
	blake3.DeriveKey(k, "shadowsocks 2022 session subkey", append(append([]byte(nil), c.s.key...), id...))
	return c.s.m.aead(k)
}

func (c *ss22UDP) Write(p []byte) (int, error) {
	c.mu.Lock()
	numbers := binary.BigEndian.AppendUint64(append([]byte(nil), c.id...), c.n)
	c.n++
	c.mu.Unlock()
	plain := make([]byte, 0, 64+len(c.s.addr)+len(p))
	if !c.s.m.block {
		plain = append(plain, numbers...)
	}
	plain = binary.BigEndian.AppendUint64(append(plain, 0), uint64(time.Now().Unix()))
	plain = append(plain, 0, 0) // no padding
	plain = append(append(plain, c.s.addr...), p...)
	var out []byte
	if c.s.m.block {
		out = make([]byte, 16, 32+16*len(c.ids)+len(plain)+16)
		c.head.Encrypt(out, numbers)
		for _, id := range c.ids {
			out = append(out, id(numbers)...)
		}
		out = c.body.Seal(out, numbers[4:16], plain, nil)
	} else {
		nonce := randBytes(c.body.NonceSize())
		out = c.body.Seal(nonce, nonce, plain, nil)
	}
	if _, err := c.UDPConn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *ss22UDP) Read(p []byte) (int, error) {
	b := make([]byte, 4096)
	for {
		n, err := c.UDPConn.Read(b)
		if err != nil {
			return 0, err
		}
		if q, ok := c.open(b[:n]); ok {
			return copy(p, q), nil
		}
	}
}

// open is the packet in one of the server's: its kind, the time, our session, padding, the address.
func (c *ss22UDP) open(b []byte) ([]byte, bool) {
	var plain []byte
	var err error
	if c.s.m.block {
		if len(b) < 32 {
			return nil, false
		}
		numbers := make([]byte, 16)
		c.back.Decrypt(numbers, b[:16])
		if c.theirs == nil || [8]byte(numbers) != c.from {
			a, err := c.session(numbers[:8])
			if err != nil {
				return nil, false
			}
			if plain, err = a.Open(nil, numbers[4:], b[16:], nil); err != nil {
				return nil, false
			}
			c.theirs, c.from = a, [8]byte(numbers)
		} else if plain, err = c.theirs.Open(nil, numbers[4:], b[16:], nil); err != nil {
			return nil, false
		}
	} else {
		x := c.body.NonceSize()
		if len(b) < x {
			return nil, false
		}
		if plain, err = c.body.Open(nil, b[:x], b[x:], nil); err != nil || len(plain) < 16 {
			return nil, false
		}
		plain = plain[16:]
	}
	if len(plain) < 19 || plain[0] != 1 || string(plain[9:17]) != string(c.id) {
		return nil, false
	}
	pad := int(binary.BigEndian.Uint16(plain[17:]))
	if len(plain) < 19+pad {
		return nil, false
	}
	return afterProxyAddr(plain[19+pad:])
}

// socksPackets asks a SOCKS5 server, on the connection c to it, for its UDP port (RFC 1928, 7), and is the
// packets that go there; it lasts as long as c.
func socksPackets(ctx context.Context, c net.Conn, u *url.URL, h *Helper, addr string) (net.Conn, error) {
	bound, err := socksCommand(c, u, 3, "0.0.0.0:0")
	if err != nil {
		if errors.Is(err, errSocksCommand) {
			err = fmt.Errorf("%w: %w", errNoUDP, err)
		}
		return nil, err
	}
	host := h.Host
	// a server that names no address, or one of its own network, means the machine asked
	if ip := bound.Addr(); ip.IsValid() && !ip.IsUnspecified() && !ip.IsPrivate() && !ip.IsLoopback() {
		host = ip.String()
	}
	a, err := proxyAddr(addr, false)
	if err != nil {
		return nil, err
	}
	udp, err := helperUDP(ctx, host, bound.Port())
	if err != nil {
		return nil, err
	}
	s := &socksUDP{UDPConn: udp, ctl: c, head: append([]byte{0, 0, 0}, a...)}
	go func() {
		_, _ = c.Read(make([]byte, 1))
		_ = udp.Close()
	}()
	return s, nil
}

type socksUDP struct {
	*net.UDPConn
	ctl  net.Conn
	head []byte
}

func (c *socksUDP) Write(p []byte) (int, error) {
	return writeFramed(c.UDPConn, func(b []byte) []byte { return append(b, c.head...) }, p)
}

func (c *socksUDP) Read(p []byte) (int, error) {
	b := make([]byte, 4096)
	for {
		n, err := c.UDPConn.Read(b)
		if err != nil {
			return 0, err
		}
		if n < 4 || b[2] != 0 { // a piece of a packet: none of ours are cut
			continue
		}
		if q, ok := afterProxyAddr(b[3:n]); ok {
			return copy(p, q), nil
		}
	}
}

func (c *socksUDP) Close() error {
	_ = c.UDPConn.Close()
	return c.ctl.Close()
}

// ------------------------------------------------------------------ Hysteria 2

// hy2Packets is one UDP session of a Hysteria 2 server: QUIC datagrams with the session's and the packet's
// number, and which piece of the packet it is.
type hy2Packets struct {
	c      *hy2Client
	id     uint32
	addr   string
	in     chan []byte
	gone   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	n      uint16
	piece  uint16 // the packet whose pieces are being put together
	pieces [][]byte
}

// hy2Room is the largest packet a WireGuard tunnel sends that a Hysteria server gets in one piece: it takes
// datagrams of 1200 bytes, less the headers of both, and WireGuard fills up to a multiple of 16.
const hy2Room = (1200 - 3 - 8 - 1 - len("255.255.255.255:65535") - 32) &^ 15

func (c *hy2Client) packets(to netip.AddrPort) (net.Conn, error) {
	if !c.udpOK {
		return nil, errNoUDP
	}
	p := &hy2Packets{c: c, id: binary.BigEndian.Uint32(randBytes(4)), addr: to.String(), in: make(chan []byte, 256), gone: make(chan struct{})}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open == nil {
		c.open = map[uint32]*hy2Packets{}
		go c.receive()
	}
	c.open[p.id] = p
	return p, nil
}

// receive hands each datagram to its session, until the connection ends.
func (c *hy2Client) receive() {
	for {
		b, err := c.q.ReceiveDatagram(context.Background())
		if err != nil {
			c.mu.Lock()
			for _, p := range c.open {
				p.end()
			}
			c.mu.Unlock()
			return
		}
		if len(b) < 8 {
			continue
		}
		c.mu.Lock()
		p := c.open[binary.BigEndian.Uint32(b)]
		c.mu.Unlock()
		if p == nil {
			continue
		}
		n, l, err := quicvarint.Parse(b[8:])
		if err != nil || uint64(len(b)-8-l) < n {
			continue
		}
		if q := p.whole(binary.BigEndian.Uint16(b[4:]), b[6], b[7], b[8+l+int(n):]); q != nil {
			select {
			case p.in <- q:
			default: // nobody reads them fast enough: lost, as UDP is
			}
		}
	}
}

// whole is the packet once all count pieces of it are there. Only receive calls it.
func (p *hy2Packets) whole(n uint16, i, count byte, b []byte) []byte {
	if count <= 1 {
		return b
	}
	if i >= count {
		return nil
	}
	if p.piece != n || len(p.pieces) != int(count) {
		p.piece, p.pieces = n, make([][]byte, count)
	}
	p.pieces[i] = b
	var out []byte
	for _, q := range p.pieces {
		if q == nil {
			return nil
		}
		out = append(out, q...)
	}
	p.pieces = nil
	return out
}

func (p *hy2Packets) Write(b []byte) (int, error) {
	p.mu.Lock()
	p.n++
	n := p.n
	p.mu.Unlock()
	datagram := func(i, count byte, b []byte) []byte {
		d := binary.BigEndian.AppendUint32(make([]byte, 0, 16+len(p.addr)+len(b)), p.id)
		d = append(binary.BigEndian.AppendUint16(d, n), i, count)
		return append(append(quicvarint.Append(d, uint64(len(p.addr))), p.addr...), b...)
	}
	err := p.c.q.SendDatagram(datagram(0, 1, b))
	var large *quic.DatagramTooLargeError
	if errors.As(err, &large) {
		room := int(large.MaxDatagramPayloadSize) - 10 - len(p.addr)
		if room < 100 {
			return 0, err
		}
		count := (len(b) + room - 1) / room
		for i := range count {
			if err = p.c.q.SendDatagram(datagram(byte(i), byte(count), b[i*room:min(len(b), (i+1)*room)])); err != nil {
				break
			}
		}
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *hy2Packets) Read(b []byte) (int, error) {
	select {
	case q := <-p.in:
		return copy(b, q), nil
	case <-p.gone:
		return 0, net.ErrClosed
	}
}

func (p *hy2Packets) end() { p.once.Do(func() { close(p.gone) }) }

func (p *hy2Packets) Close() error {
	p.c.mu.Lock()
	delete(p.c.open, p.id)
	p.c.mu.Unlock()
	p.end()
	return nil
}

func (p *hy2Packets) LocalAddr() net.Addr              { return p.c.q.LocalAddr() }
func (p *hy2Packets) RemoteAddr() net.Addr             { return p.c.q.RemoteAddr() }
func (p *hy2Packets) SetDeadline(time.Time) error      { return nil }
func (p *hy2Packets) SetReadDeadline(time.Time) error  { return nil }
func (p *hy2Packets) SetWriteDeadline(time.Time) error { return nil }
