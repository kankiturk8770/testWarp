package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// VMess with its AEAD header (alterId 0), the only form servers still take.

// vmessKDF is VMess's nested HMAC-SHA256: each name on the path is the key of an HMAC whose hash is
// the HMAC before it.
func vmessKDF(key []byte, path ...string) []byte {
	mk := func() hash.Hash { return hmac.New(sha256.New, []byte("VMess AEAD KDF")) }
	for _, p := range path {
		inner, name := mk, []byte(p)
		mk = func() hash.Hash { return hmac.New(inner, name) }
	}
	h := mk()
	h.Write(key)
	return h.Sum(nil)
}

type vmessStream struct {
	net.Conn
	sec  byte
	key  []byte
	iv   []byte
	head []byte
	resV byte

	wmu  sync.Mutex
	enc  *vmessBody
	dec  *vmessBody
	rest []byte
	done bool
	udp  bool // each chunk is a packet
}

// vmessBody is one direction's chunks: a masked length, then the sealed payload.
type vmessBody struct {
	a     cipher.AEAD
	iv    []byte
	count uint16
	mask  *sha3.SHAKE
}

const (
	vmessGCM    = 3
	vmessChaCha = 4
)

func newVMessBody(sec byte, key, iv []byte) (*vmessBody, error) {
	b := &vmessBody{iv: iv, mask: sha3.NewSHAKE128()}
	_, _ = b.mask.Write(iv)
	var err error
	if sec == vmessChaCha {
		one := md5.Sum(key)
		two := md5.Sum(one[:])
		b.a, err = chacha20poly1305.New(append(one[:], two[:]...))
	} else {
		b.a, err = newGCM(key)
	}
	return b, err
}

func (b *vmessBody) nonce() []byte {
	n := binary.BigEndian.AppendUint16(nil, b.count)
	b.count++
	return append(n, b.iv[2:12]...)
}

func (b *vmessBody) size(v uint16) uint16 {
	var m [2]byte
	_, _ = b.mask.Read(m[:])
	return v ^ binary.BigEndian.Uint16(m[:])
}

func (b *vmessBody) seal(dst, p []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, b.size(uint16(len(p)+b.a.Overhead())))
	return b.a.Seal(dst, b.nonce(), p, nil)
}

func vmessConn(c net.Conn, h *Helper, addr string, udp bool) (net.Conn, error) {
	id, err := uuidBytes(h.ID)
	if err != nil {
		return nil, err
	}
	a, err := proxyAddr(addr, true)
	if err != nil {
		return nil, err
	}
	s := &vmessStream{Conn: c, sec: vmessGCM, key: randBytes(16), iv: randBytes(16), resV: randBytes(1)[0], udp: udp}
	if h.Method == "chacha20-poly1305" {
		s.sec = vmessChaCha
	}
	cmd := md5.Sum(append(append([]byte(nil), id...), "c48619fe-8f02-49e0-b9e9-edf763e17e21"...))

	// the request: version 1, the body's iv and key, the answer's check byte, options (chunked,
	// lengths masked), padding length and cipher, reserved, CONNECT or UDP, address, padding, checksum
	pad := between(0, 15)
	r := append([]byte{1}, s.iv...)
	r = append(r, s.key...)
	r = append(r, s.resV, 0x01|0x04, byte(pad<<4)|s.sec, 0, map[bool]byte{false: 1, true: 2}[udp])
	r = append(append(r, a...), randBytes(pad)...)
	f := fnv.New32a()
	_, _ = f.Write(r)
	r = f.Sum(r)

	// the auth id: time, four random bytes and their checksum, one AES block
	aid := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
	aid = append(aid, randBytes(4)...)
	aid = binary.BigEndian.AppendUint32(aid, crc32.ChecksumIEEE(aid))
	block, err := aes.NewCipher(vmessKDF(cmd[:], "AES Auth ID Encryption")[:16])
	if err != nil {
		return nil, err
	}
	block.Encrypt(aid, aid)
	nonce := randBytes(8)
	part := func(p []byte, suffix string) ([]byte, error) {
		k, err := newGCM(vmessKDF(cmd[:], "VMess Header AEAD Key"+suffix, string(aid), string(nonce))[:16])
		if err != nil {
			return nil, err
		}
		return k.Seal(nil, vmessKDF(cmd[:], "VMess Header AEAD Nonce"+suffix, string(aid), string(nonce))[:12], p, aid), nil
	}
	l, err := part(binary.BigEndian.AppendUint16(nil, uint16(len(r))), "_Length")
	if err != nil {
		return nil, err
	}
	b, err := part(r, "")
	if err != nil {
		return nil, err
	}
	s.head = append(append(append(append([]byte(nil), aid...), l...), nonce...), b...)
	if s.enc, err = newVMessBody(s.sec, s.key, s.iv); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *vmessStream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	out := s.head
	s.head = nil
	for off := 0; off < len(p); {
		n := min(len(p)-off, 8000)
		out = s.enc.seal(out, p[off:off+n])
		off += n
	}
	if len(out) == 0 {
		return 0, nil
	}
	if _, err := s.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *vmessStream) answer() error {
	if _, err := s.Write(nil); err != nil {
		return err
	}
	k, v := sha256.Sum256(s.key), sha256.Sum256(s.iv)
	key, iv := k[:16], v[:16]
	open := func(n int, suffix string) ([]byte, error) {
		a, err := newGCM(vmessKDF(key, "AEAD Resp Header "+suffix+"Key")[:16])
		if err != nil {
			return nil, err
		}
		b := make([]byte, n+16)
		if _, err := io.ReadFull(s.Conn, b); err != nil {
			return nil, err
		}
		out, err := a.Open(nil, vmessKDF(iv, "AEAD Resp Header "+suffix+"IV")[:12], b, nil)
		if err != nil {
			return nil, errors.New("vmess: the answer does not decrypt (wrong id, or the phone's clock is off)")
		}
		return out, nil
	}
	l, err := open(2, "Len ")
	if err != nil {
		return err
	}
	h, err := open(int(binary.BigEndian.Uint16(l)), "")
	if err != nil {
		return err
	}
	if len(h) < 4 || h[0] != s.resV {
		return errors.New("vmess: the answer is not for this request")
	}
	s.dec, err = newVMessBody(s.sec, key, iv)
	return err
}

func (s *vmessStream) Read(p []byte) (int, error) {
	if s.dec == nil {
		if err := s.answer(); err != nil {
			return 0, err
		}
	}
	for len(s.rest) == 0 {
		if s.done {
			return 0, io.EOF
		}
		var l [2]byte
		if _, err := io.ReadFull(s.Conn, l[:]); err != nil {
			return 0, err
		}
		n := int(s.dec.size(binary.BigEndian.Uint16(l[:])))
		if n < s.dec.a.Overhead() {
			return 0, errors.New("vmess: a chunk too short")
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(s.Conn, b); err != nil {
			return 0, err
		}
		out, err := s.dec.a.Open(b[:0], s.dec.nonce(), b, nil)
		if err != nil {
			return 0, errors.New("vmess: a chunk does not decrypt")
		}
		if len(out) == 0 {
			s.done = true // an empty chunk ends the stream
			continue
		}
		s.rest = out
	}
	n := copy(p, s.rest)
	if s.rest = s.rest[n:]; s.udp {
		s.rest = nil
	}
	return n, nil
}
