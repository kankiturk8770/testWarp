package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

// Shadowsocks over TCP (over UDP: helper_udp.go): the AEAD ciphers (SIP004) and the 2022 edition (SIP022).

type ssMethod struct {
	key   int
	aead  func([]byte) (cipher.AEAD, error)
	is22  bool
	block bool // the 2022 aes ciphers take identity headers (several users on one port)
}

func newGCM(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func ssCipher(name string) *ssMethod {
	switch strings.ToLower(strings.ReplaceAll(name, "_", "-")) {
	case "aes-128-gcm", "aead-aes-128-gcm":
		return &ssMethod{key: 16, aead: newGCM}
	case "aes-192-gcm":
		return &ssMethod{key: 24, aead: newGCM}
	case "aes-256-gcm", "aead-aes-256-gcm":
		return &ssMethod{key: 32, aead: newGCM}
	case "chacha20-ietf-poly1305", "chacha20-poly1305", "aead-chacha20-poly1305":
		return &ssMethod{key: 32, aead: chacha20poly1305.New}
	case "xchacha20-ietf-poly1305", "xchacha20-poly1305":
		return &ssMethod{key: 32, aead: chacha20poly1305.NewX}
	case "2022-blake3-aes-128-gcm":
		return &ssMethod{key: 16, aead: newGCM, is22: true, block: true}
	case "2022-blake3-aes-256-gcm":
		return &ssMethod{key: 32, aead: newGCM, is22: true, block: true}
	case "2022-blake3-chacha20-poly1305":
		return &ssMethod{key: 32, aead: chacha20poly1305.New, is22: true}
	}
	return nil
}

// ssPassKey is OpenSSL's EVP_BytesToKey with MD5, what the AEAD ciphers make their key with.
func ssPassKey(pass string, n int) []byte {
	var out, prev []byte
	for len(out) < n {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(pass))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

type ssStream struct {
	net.Conn
	m    *ssMethod
	key  []byte   // the user's own key
	ids  [][]byte // 2022: the keys above it, the server's first
	addr []byte

	wmu  sync.Mutex
	enc  *ssSeal
	salt []byte
	dec  *ssSeal
	rest []byte
}

// ssSeal is one direction's cipher with its counting nonce.
type ssSeal struct {
	a     cipher.AEAD
	nonce []byte
}

func (s *ssSeal) next() []byte {
	n := append([]byte(nil), s.nonce...)
	for i := range s.nonce {
		s.nonce[i]++
		if s.nonce[i] != 0 {
			break
		}
	}
	return n
}
func (s *ssSeal) seal(dst, p []byte) []byte { return s.a.Seal(dst, s.next(), p, nil) }
func (s *ssSeal) open(p []byte) ([]byte, error) {
	out, err := s.a.Open(p[:0], s.next(), p, nil)
	if err != nil {
		return nil, errors.New("shadowsocks: the answer does not decrypt (wrong password or cipher)")
	}
	return out, nil
}

const ssMaxPiece = 0x3fff

func ssConn(c net.Conn, h *Helper, addr string) (net.Conn, error) {
	s, err := newSS(h, addr)
	if err != nil {
		return nil, err
	}
	s.Conn = c
	return s, nil
}

// newSS is the config's cipher and keys, for addr.
func newSS(h *Helper, addr string) (*ssStream, error) {
	m := ssCipher(h.Method)
	if m == nil {
		return nil, fmt.Errorf("shadowsocks cipher %q is not supported", h.Method)
	}
	a, err := proxyAddr(addr, false)
	if err != nil {
		return nil, err
	}
	s := &ssStream{m: m, addr: a}
	if !m.is22 {
		s.key = ssPassKey(h.Pass, m.key)
		return s, nil
	}
	for _, p := range strings.Split(h.Pass, ":") {
		k, err := b64Any(p)
		if err != nil || len(k) != m.key {
			return nil, fmt.Errorf("shadowsocks 2022: the password must be base64 of %d bytes", m.key)
		}
		s.ids = append(s.ids, k)
	}
	s.key, s.ids = s.ids[len(s.ids)-1], s.ids[:len(s.ids)-1]
	if len(s.ids) > 0 && !m.block {
		return nil, errors.New("shadowsocks 2022: this cipher has one password only")
	}
	return s, nil
}

func (s *ssStream) sealer(salt []byte) (*ssSeal, error) {
	var k []byte
	var err error
	if s.m.is22 {
		k = make([]byte, s.m.key)
		blake3.DeriveKey(k, "shadowsocks 2022 session subkey", append(append([]byte(nil), s.key...), salt...))
	} else if k, err = hkdf.Key(sha1.New, s.key, salt, "ss-subkey", s.m.key); err != nil {
		return nil, err
	}
	a, err := s.m.aead(k)
	if err != nil {
		return nil, err
	}
	return &ssSeal{a: a, nonce: make([]byte, a.NonceSize())}, nil
}

func (s *ssStream) piece(dst, p []byte) []byte {
	dst = s.enc.seal(dst, binary.BigEndian.AppendUint16(nil, uint16(len(p))))
	return s.enc.seal(dst, p)
}

func (s *ssStream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	var out []byte
	off := 0
	if s.enc == nil {
		s.salt = randBytes(s.m.key)
		var err error
		if s.enc, err = s.sealer(s.salt); err != nil {
			return 0, err
		}
		out = append(out, s.salt...)
		off = min(len(p), 8000)
		if s.m.is22 {
			// each key above the user's names the next one, sealed for the server
			for i, k := range s.ids {
				next := s.key
				if i+1 < len(s.ids) {
					next = s.ids[i+1]
				}
				sub := make([]byte, s.m.key)
				blake3.DeriveKey(sub, "shadowsocks 2022 identity subkey", append(append([]byte(nil), k...), s.salt...))
				b, err := aes.NewCipher(sub)
				if err != nil {
					return 0, err
				}
				sum := blake3.Sum512(next)
				id := make([]byte, 16)
				b.Encrypt(id, sum[:16])
				out = append(out, id...)
			}
			pad := 0
			if off == 0 {
				pad = between(1, 900)
			}
			v := append([]byte(nil), s.addr...)
			v = binary.BigEndian.AppendUint16(v, uint16(pad))
			v = append(append(v, randBytes(pad)...), p[:off]...)
			fixed := binary.BigEndian.AppendUint64([]byte{0}, uint64(time.Now().Unix()))
			fixed = binary.BigEndian.AppendUint16(fixed, uint16(len(v)))
			out = s.enc.seal(out, fixed)
			out = s.enc.seal(out, v)
		} else {
			out = s.piece(out, append(append([]byte(nil), s.addr...), p[:off]...))
		}
	}
	for off < len(p) {
		n := min(len(p)-off, ssMaxPiece)
		out = s.piece(out, p[off:off+n])
		off += n
	}
	if _, err := s.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *ssStream) take(n int) ([]byte, error) {
	b := make([]byte, n+s.dec.a.Overhead())
	if _, err := io.ReadFull(s.Conn, b); err != nil {
		return nil, err
	}
	return s.dec.open(b)
}

func (s *ssStream) Read(p []byte) (int, error) {
	if s.dec == nil {
		s.wmu.Lock()
		started := s.enc != nil
		s.wmu.Unlock()
		if !started {
			if _, err := s.Write(nil); err != nil {
				return 0, err
			}
		}
		salt := make([]byte, s.m.key)
		if _, err := io.ReadFull(s.Conn, salt); err != nil {
			return 0, err
		}
		var err error
		if s.dec, err = s.sealer(salt); err != nil {
			return 0, err
		}
		if s.m.is22 {
			f, err := s.take(1 + 8 + s.m.key + 2)
			if err != nil {
				return 0, err
			}
			ts := int64(binary.BigEndian.Uint64(f[1:]))
			if d := time.Now().Unix() - ts; f[0] != 1 || d > 60 || d < -60 || !bytes.Equal(f[9:9+s.m.key], s.salt) {
				return 0, errors.New("shadowsocks 2022: the answer is not for this request (is the phone's clock right?)")
			}
			if s.rest, err = s.take(int(binary.BigEndian.Uint16(f[9+s.m.key:]))); err != nil {
				return 0, err
			}
		}
	}
	for len(s.rest) == 0 {
		l, err := s.take(2)
		if err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(l))
		if s.rest, err = s.take(n); err != nil {
			return 0, err
		}
	}
	n := copy(p, s.rest)
	s.rest = s.rest[n:]
	return n, nil
}
