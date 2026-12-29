package core

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const visionFlow = "xtls-rprx-vision"

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// vlessConn asks a VLESS server for addr: version 0, the user's id, the flow (a protobuf string in
// the addons), CONNECT or UDP and the address, in front of the first payload. UDP goes without the flow:
// that is for a TLS connection inside, and servers refuse it there.
func vlessConn(c net.Conn, rec *recordConn, h *Helper, addr string, udp bool) (net.Conn, error) {
	id, err := uuidBytes(h.ID)
	if err != nil {
		return nil, err
	}
	a, err := proxyAddr(addr, true)
	if err != nil {
		return nil, err
	}
	var addons []byte
	if h.Flow != "" && !udp {
		addons = append([]byte{0x0a, byte(len(h.Flow))}, h.Flow...)
	}
	head := append([]byte{0}, id...)
	head = append(head, byte(len(addons)))
	head = append(head, addons...)
	head = append(append(head, map[bool]byte{false: 1, true: 2}[udp]), a...)
	v := &vlessStream{Conn: &leadConn{Conn: c, lead: head}}
	if udp {
		return newLenPackets(v), nil
	}
	if h.Flow == "" {
		return v, nil
	}
	return &visionConn{Conn: v, raw: rec, id: id}, nil
}

// vlessStream takes the answer's header (version, addons) off the first read.
type vlessStream struct {
	net.Conn
	once sync.Once
	err  error
	rest []byte
}

func (c *vlessStream) Read(p []byte) (int, error) {
	c.once.Do(func() {
		// read whole TLS records: vision must know where the last one ended
		buf := make([]byte, 17<<10)
		var got []byte
		for len(got) < 2 || len(got) < 2+int(got[1]) {
			n, err := c.Conn.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				c.err = err
				return
			}
		}
		if got[0] != 0 {
			c.err = fmt.Errorf("vless: the server answered version %d", got[0])
			return
		}
		c.rest = got[2+int(got[1]):]
	})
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

// ------------------------------------------------------------------ vision
//
// The «vision» flow pads the first messages each way so their sizes do not look like a TLS handshake
// inside TLS. Each padded piece is command, content length, padding length, content, padding; the
// first piece of a direction starts with the user's id. Command 0: more pieces follow; 1: the rest
// is plain; 2: the sender leaves the outer TLS and writes straight to the TCP connection.

type visionConn struct {
	net.Conn             // the vless stream inside the outer TLS
	raw      *recordConn // the TCP connection under it
	id       []byte

	wmu   sync.Mutex
	wrote int

	buf    []byte
	state  int
	cmd    byte
	left   int // content still to hand over
	pad    int // padding still to drop
	direct bool
}

const (
	visionStart = iota
	visionPiece
	visionBody
	visionPlain
)

// How many of our first messages are padded.
const visionPieces = 4

func (c *visionConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for off := 0; off < len(p); {
		if c.wrote >= visionPieces {
			n, err := c.Conn.Write(p[off:])
			return off + n, err
		}
		n := min(len(p)-off, 7000)
		c.wrote++
		cmd := byte(0)
		if c.wrote == visionPieces {
			cmd = 1
		}
		var b []byte
		if c.wrote == 1 {
			b = append(b, c.id...)
		}
		pad := between(0, 255)
		if n < 900 {
			pad = between(900-n, 1400-n)
		}
		b = append(b, cmd, byte(n>>8), byte(n), byte(pad>>8), byte(pad))
		b = append(b, p[off:off+n]...)
		b = append(b, randBytes(pad)...)
		if _, err := c.Conn.Write(b); err != nil {
			return off, err
		}
		off += n
	}
	return len(p), nil
}

// fill reads one more TLS record's plaintext.
func (c *visionConn) fill() error {
	b := make([]byte, 17<<10)
	n, err := c.Conn.Read(b)
	c.buf = append(c.buf, b[:n]...)
	if n > 0 {
		return nil
	}
	return err
}

func (c *visionConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		switch c.state {
		case visionStart:
			for len(c.buf) < 21 && bytes.HasPrefix(c.id, c.buf[:min(16, len(c.buf))]) {
				if err := c.fill(); err != nil {
					if len(c.buf) == 0 {
						return 0, err
					}
					break
				}
			}
			if len(c.buf) >= 21 && bytes.Equal(c.buf[:16], c.id) {
				c.buf = c.buf[16:]
				c.state = visionPiece
			} else {
				c.state = visionPlain
			}
		case visionPiece:
			for len(c.buf) < 5 {
				if err := c.fill(); err != nil {
					return 0, err
				}
			}
			c.cmd = c.buf[0]
			c.left = int(binary.BigEndian.Uint16(c.buf[1:]))
			c.pad = int(binary.BigEndian.Uint16(c.buf[3:]))
			c.buf = c.buf[5:]
			c.state = visionBody
		case visionBody:
			if c.left == 0 && c.pad == 0 {
				switch c.cmd {
				case 0:
					c.state = visionPiece
				case 2:
					c.state, c.direct = visionPlain, true
				default:
					c.state = visionPlain
				}
				continue
			}
			if len(c.buf) == 0 {
				if err := c.fill(); err != nil {
					return 0, err
				}
				continue
			}
			if c.left > 0 {
				n := copy(p, c.buf[:min(len(c.buf), c.left)])
				c.buf, c.left = c.buf[n:], c.left-n
				return n, nil
			}
			n := min(len(c.buf), c.pad)
			c.buf, c.pad = c.buf[n:], c.pad-n
		case visionPlain:
			if len(c.buf) > 0 {
				n := copy(p, c.buf)
				c.buf = c.buf[n:]
				return n, nil
			}
			if c.direct {
				return c.raw.direct(p)
			}
			return c.Conn.Read(p)
		}
	}
}

// recordConn hands the TLS above it at most one record at a time, so TLS never holds bytes of what
// comes after the record it is reading: when vision leaves TLS, the next byte of the TCP connection
// is the first one that is not TLS.
type recordConn struct {
	net.Conn
	hdr  [5]byte
	off  int // of hdr handed over; 0 with left 0: at a record's start
	left int // of the record's body
}

func (c *recordConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.off == 0 && c.left == 0 {
		if _, err := io.ReadFull(c.Conn, c.hdr[:]); err != nil {
			return 0, err
		}
		c.left = int(binary.BigEndian.Uint16(c.hdr[3:]))
		n := copy(p, c.hdr[:])
		c.off = n % 5
		return n, nil
	}
	if c.off > 0 {
		n := copy(p, c.hdr[c.off:])
		c.off = (c.off + n) % 5
		return n, nil
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

// direct reads past the TLS: only at a record's end.
func (c *recordConn) direct(p []byte) (int, error) {
	if c.off != 0 || c.left != 0 {
		return 0, errors.New("vision: the server left TLS in the middle of a record")
	}
	return c.Conn.Read(p)
}

// ------------------------------------------------------------------ REALITY

// reality is the client side of REALITY: a TLS 1.3 hello that looks like a browser's to a well-known
// site. Its session id is sealed with a key only the server can also make (X25519 of our key share
// and the server's public key), and the server's certificate carries a MAC under that key; without
// it the answer came from the real site, and the connection is refused.
func (h *Helper) reality(ctx context.Context, c net.Conn) (net.Conn, string, error) {
	pub, err := b64Any(h.PBK)
	if err != nil {
		return nil, "", err
	}
	server, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, "", err
	}
	sid, err := hex.DecodeString(h.SID)
	if err != nil || len(sid) > 8 {
		return nil, "", errors.New("reality: bad short id")
	}
	var key []byte
	verified := false
	cfg := &utls.Config{
		ServerName:             h.serverName(),
		InsecureSkipVerify:     true, // the MAC below is the check
		SessionTicketsDisabled: true,
		MinVersion:             tls.VersionTLS12,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("reality: no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if k, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				m := hmac.New(sha512.New, key)
				m.Write(k)
				if hmac.Equal(m.Sum(nil), cert.Signature) {
					verified = true
					return nil
				}
			}
			return errors.New("reality: the answer came from the real site, not from the server (wrong pbk, sid, sni or phone clock)")
		},
	}
	id, parrot := h.print().helloID()
	if !parrot {
		id = utls.HelloChrome_133
	}
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		return nil, "", err
	}
	if err := shapeSpec(&spec, h.nextProtos(), nil, false); err != nil {
		return nil, "", err
	}
	u := utls.UClient(c, cfg, utls.HelloCustom)
	if err := u.ApplyPreset(&spec); err != nil {
		return nil, "", err
	}
	if err := u.BuildHandshakeState(); err != nil {
		return nil, "", err
	}
	hello := u.HandshakeState.Hello
	keys := u.HandshakeState.State13.KeyShareKeys
	if keys == nil || (keys.Ecdhe == nil && keys.MlkemEcdhe == nil) {
		return nil, "", fmt.Errorf("reality: the %s hello has no X25519 key share", id.Client)
	}
	mine := keys.Ecdhe
	if mine == nil || mine.Curve() != ecdh.X25519() {
		mine = keys.MlkemEcdhe
	}
	if mine == nil {
		return nil, "", errors.New("reality: no X25519 key share")
	}
	shared, err := mine.ECDH(server)
	if err != nil {
		return nil, "", err
	}
	if key, err = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32); err != nil {
		return nil, "", err
	}
	// the session id sits after the handshake header (4), version (2), random (32) and its length (1)
	const at = 39
	if len(hello.SessionId) != 32 || len(hello.Raw) < at+32 {
		return nil, "", errors.New("reality: the hello has no 32-byte session id")
	}
	plain := make([]byte, 16)
	copy(plain, []byte{26, 3, 27, 0}) // the client version it says
	binary.BigEndian.PutUint32(plain[4:], uint32(time.Now().Unix()))
	copy(plain[8:], sid)
	for i := 0; i < 32; i++ {
		hello.Raw[at+i] = 0
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	sealed := gcm.Seal(nil, hello.Random[20:32], plain, hello.Raw)
	hello.SessionId = sealed
	copy(hello.Raw[at:], sealed)
	if err := u.HandshakeContext(ctx); err != nil {
		return nil, "", fmt.Errorf("reality: %w", err)
	}
	if !verified {
		return nil, "", errors.New("reality: the server did not prove itself")
	}
	return u, u.ConnectionState().NegotiatedProtocol, nil
}
