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
	wgInitSize        = 148
	wgRespSize        = 92
)

// wgHello is one initiation and what is needed to check its answer.
type wgHello struct {
	Packet []byte
	sender uint32
	ePriv  [32]byte
	sPriv  [32]byte
	ck, h  [32]byte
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

// newWGHello makes one handshake initiation from our static key to the gateway's. clientID,
// when set, is stamped into bytes 1..3 (a Zero Trust team's device).
func newWGHello(priv, peer []byte, clientID []byte) (*wgHello, error) {
	if len(priv) != 32 || len(peer) != 32 {
		return nil, errors.New("bad wireguard keys")
	}
	w := &wgHello{}
	copy(w.sPriv[:], priv)
	sPub, err := curve25519.X25519(w.sPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	if _, err := rand.Read(w.ePriv[:]); err != nil {
		return nil, err
	}
	ePub, err := curve25519.X25519(w.ePriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	var idx [4]byte
	_, _ = rand.Read(idx[:])
	w.sender = binary.LittleEndian.Uint32(idx[:])

	ck := blakeHash([]byte(noiseConstruction))
	h := blakeHash(ck[:], []byte(wgIdentifier))
	h = blakeHash(h[:], peer)

	msg := make([]byte, wgInitSize)
	msg[0] = 1
	binary.LittleEndian.PutUint32(msg[4:], w.sender)
	copy(msg[8:40], ePub)
	ck = kdf(ck, ePub, 1)[0]
	h = blakeHash(h[:], ePub)

	es, err := curve25519.X25519(w.ePriv[:], peer)
	if err != nil {
		return nil, err
	}
	k := kdf(ck, es, 2)
	ck = k[0]
	encStatic := aeadSeal(k[1], sPub, h[:])
	copy(msg[40:88], encStatic)
	h = blakeHash(h[:], encStatic)

	ss, err := curve25519.X25519(w.sPriv[:], peer)
	if err != nil {
		return nil, err
	}
	k = kdf(ck, ss, 2)
	ck = k[0]
	encTime := aeadSeal(k[1], tai64n(), h[:])
	copy(msg[88:116], encTime)
	h = blakeHash(h[:], encTime)

	macKey := blakeHash([]byte(wgLabelMAC1), peer)
	m, _ := blake2s.New128(macKey[:])
	m.Write(msg[:116])
	copy(msg[116:132], m.Sum(nil))
	// mac2 stays zero: only a gateway under load asks for a cookie

	if len(clientID) >= 3 {
		msg[1], msg[2], msg[3] = clientID[0], clientID[1], clientID[2]
	}
	w.Packet = msg
	w.ck, w.h = ck, h
	return w, nil
}

// check says whether resp is the gateway's real answer to this initiation (it decrypts with
// the keys only the gateway holding the peer's private key could derive).
func (w *wgHello) check(resp []byte) bool {
	if len(resp) != wgRespSize || resp[0] != 2 {
		return false
	}
	if binary.LittleEndian.Uint32(resp[8:]) != w.sender {
		return false
	}
	ePubR := resp[12:44]
	ck := kdf(w.ck, ePubR, 1)[0]
	h := blakeHash(w.h[:], ePubR)
	ee, err := curve25519.X25519(w.ePriv[:], ePubR)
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

// answerFor reads which initiation an answer belongs to (its receiver index).
func answerFor(resp []byte) (uint32, bool) {
	if len(resp) != wgRespSize || resp[0] != 2 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(resp[8:]), true
}
