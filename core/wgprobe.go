package core

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// A WireGuard handshake of our own (the Noise IKpsk2 pattern of the WireGuard paper, with the
// all-zero pre-shared key) for scanning: one initiation per gateway, and an answer counts only
// when it decrypts with our keys, so a box that echoes or a filter that answers is not taken
// for a gateway.

const (
	noiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier      = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1       = "mac1----"
	wgLabelCookie     = "cookie--"
	wgInitSize        = 148
	wgRespSize        = 92
	wgCookieSize      = 64
)

// wgHello is one initiation and what is needed to check its answer.
type wgHello struct {
	Packet []byte
	sender uint32
	ePriv  [32]byte
	ck, h  [32]byte
	// the initiation's mac1: a cookie reply is sealed with it
	mac1 [16]byte
}

// wgProber holds what every handshake of one scan shares: our static key and its public half,
// the static-static secret, the hash of the gateway's key, and the mac1 and cookie keys. They
// are worked out once per scan, not once per probe (a full scan sends thousands).
type wgProber struct {
	sPriv, sPub [32]byte
	peer        [32]byte
	ss          [32]byte // X25519(our static, the gateway's static)
	h0          [32]byte // the handshake hash after the gateway's key
	macKey      [32]byte
	cookieKey   [32]byte
	clientID    []byte
}

func newWGProber(priv, peer, clientID []byte) (*wgProber, error) {
	if len(priv) != 32 || len(peer) != 32 {
		return nil, errors.New("bad wireguard keys")
	}
	w := &wgProber{}
	copy(w.sPriv[:], priv)
	copy(w.peer[:], peer)
	pub, err := curve25519.X25519(w.sPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(w.sPub[:], pub)
	ss, err := curve25519.X25519(w.sPriv[:], peer)
	if err != nil {
		return nil, err
	}
	copy(w.ss[:], ss)
	ck := blakeHash([]byte(noiseConstruction))
	h := blakeHash(ck[:], []byte(wgIdentifier))
	w.h0 = blakeHash(h[:], peer)
	w.macKey = blakeHash([]byte(wgLabelMAC1), peer)
	w.cookieKey = blakeHash([]byte(wgLabelCookie), peer)
	if len(clientID) >= 3 {
		w.clientID = clientID[:3]
	}
	return w, nil
}

// hello makes one handshake initiation (a new ephemeral key, sender index and later TAI64N
// stamp every time); the client id, when set, goes into bytes 1..3 (a Zero Trust team's device).
func (w *wgProber) hello() (*wgHello, error) {
	x := &wgHello{}
	if _, err := rand.Read(x.ePriv[:]); err != nil {
		return nil, err
	}
	ePub, err := curve25519.X25519(x.ePriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	var idx [4]byte
	_, _ = rand.Read(idx[:])
	x.sender = binary.LittleEndian.Uint32(idx[:])

	ck := blakeHash([]byte(noiseConstruction))
	h := w.h0
	msg := make([]byte, wgInitSize)
	msg[0] = 1
	binary.LittleEndian.PutUint32(msg[4:], x.sender)
	copy(msg[8:40], ePub)
	ck = kdf(ck, ePub, 1)[0]
	h = blakeHash(h[:], ePub)

	es, err := curve25519.X25519(x.ePriv[:], w.peer[:])
	if err != nil {
		return nil, err
	}
	k := kdf(ck, es, 2)
	ck = k[0]
	encStatic := aeadSeal(k[1], w.sPub[:], h[:])
	copy(msg[40:88], encStatic)
	h = blakeHash(h[:], encStatic)

	k = kdf(ck, w.ss[:], 2)
	ck = k[0]
	encTime := aeadSeal(k[1], tai64n(), h[:])
	copy(msg[88:116], encTime)
	h = blakeHash(h[:], encTime)

	m, _ := blake2s.New128(w.macKey[:])
	m.Write(msg[:116])
	copy(x.mac1[:], m.Sum(nil))
	copy(msg[116:132], x.mac1[:])
	// mac2 stays zero: a gateway under load answers with a cookie reply, which counts too

	if w.clientID != nil {
		msg[1], msg[2], msg[3] = w.clientID[0], w.clientID[1], w.clientID[2]
	}
	x.Packet = msg
	x.ck, x.h = ck, h
	return x, nil
}

func blakeHash(parts ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hmacBlake(key []byte, data ...[]byte) [32]byte {
	m := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	for _, d := range data {
		m.Write(d)
	}
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

// kdf returns n keys derived from ck and input (the HKDF of the paper).
func kdf(ck [32]byte, input []byte, n int) [][32]byte {
	t0 := hmacBlake(ck[:], input)
	out := make([][32]byte, 0, n)
	prev := []byte{}
	for i := 1; i <= n; i++ {
		t := hmacBlake(t0[:], prev, []byte{byte(i)})
		out = append(out, t)
		prev = t[:]
	}
	return out
}

func aeadSeal(key [32]byte, plain, ad []byte) []byte {
	a, _ := chacha20poly1305.New(key[:])
	var nonce [12]byte
	return a.Seal(nil, nonce[:], plain, ad)
}

func aeadOpen(key [32]byte, sealed, ad []byte) ([]byte, error) {
	a, _ := chacha20poly1305.New(key[:])
	var nonce [12]byte
	return a.Open(nil, nonce[:], sealed, ad)
}

// tai64n stamps must grow: a gateway drops an initiation not newer than the last it saw from
// our key (and Cloudflare shares that across its addresses), so concurrent probes each get a
// later one.
var stampMu sync.Mutex
var stampLast time.Time

func tai64n() []byte {
	stampMu.Lock()
	now := time.Now()
	if !now.After(stampLast) {
		now = stampLast.Add(time.Microsecond)
	}
	stampLast = now
	stampMu.Unlock()
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b, uint64(0x400000000000000a)+uint64(now.Unix()))
	binary.BigEndian.PutUint32(b[8:], uint32(now.Nanosecond()))
	return b
}

// newWGHello makes one initiation with a prober of its own (a single probe).
func newWGHello(priv, peer []byte, clientID []byte) (*wgHello, *wgProber, error) {
	w, err := newWGProber(priv, peer, clientID)
	if err != nil {
		return nil, nil, err
	}
	x, err := w.hello()
	return x, w, err
}

// check says whether resp is the gateway's real answer to initiation x: a handshake response
// that decrypts with the keys only the holder of the gateway's private key could derive, or a
// cookie reply (the gateway is up, under load) sealed for this very initiation's mac1. A box
// that echoes or a filter that answers is never taken for a gateway.
func (w *wgProber) check(x *wgHello, resp []byte) bool {
	if len(resp) == wgCookieSize && resp[0] == 3 {
		return w.checkCookie(x, resp)
	}
	if len(resp) != wgRespSize || resp[0] != 2 {
		return false
	}
	if binary.LittleEndian.Uint32(resp[8:]) != x.sender {
		return false
	}
	ePubR := resp[12:44]
	ck := kdf(x.ck, ePubR, 1)[0]
	h := blakeHash(x.h[:], ePubR)
	ee, err := curve25519.X25519(x.ePriv[:], ePubR)
	if err != nil {
		return false
	}
	ck = kdf(ck, ee, 1)[0]
	se, err := curve25519.X25519(w.sPriv[:], ePubR)
	if err != nil {
		return false
	}
	ck = kdf(ck, se, 1)[0]
	var psk [32]byte
	k := kdf(ck, psk[:], 3)
	h = blakeHash(h[:], k[1][:])
	_, err = aeadOpen(k[2], resp[44:60], h[:])
	return err == nil
}

// checkCookie opens a cookie reply (type 3: receiver, 24-byte nonce, sealed cookie) with the
// key made from the gateway's public key and our initiation's mac1 as the additional data.
func (w *wgProber) checkCookie(x *wgHello, resp []byte) bool {
	if binary.LittleEndian.Uint32(resp[4:]) != x.sender {
		return false
	}
	a, err := chacha20poly1305.NewX(w.cookieKey[:])
	if err != nil {
		return false
	}
	_, err = a.Open(nil, resp[8:32], resp[32:64], x.mac1[:])
	return err == nil
}

// answerFor reads which initiation an answer belongs to (its receiver index): a handshake
// response or a cookie reply.
func answerFor(resp []byte) (uint32, bool) {
	switch {
	case len(resp) == wgRespSize && resp[0] == 2:
		return binary.LittleEndian.Uint32(resp[8:]), true
	case len(resp) == wgCookieSize && resp[0] == 3:
		return binary.LittleEndian.Uint32(resp[4:]), true
	}
	return 0, false
}
