package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

// What Cloudflare's MASQUE gateways expect (as their own WARP app does it): the CONNECT-IP
// request goes to this authority with protocol "cf-connect-ip", and the client proves its
// device with a certificate made from the key enrolled at registration.
const (
	masqueURI      = "https://cloudflareaccess.com"
	masqueProto    = "cf-connect-ip"
	defaultSNI     = "consumer-masque.cloudflareclient.com"
	h3DatagramDraf = 0x276 // SETTINGS_H3_DATAGRAM of the draft, which their gateway still reads
)

// MasqueOpts are the knobs of one MASQUE connection.
type MasqueOpts struct {
	H2        bool
	SNI       string
	ECH       bool
	QUICv2    bool
	Frag      *Frag
	Noize     string
	Keepalive time.Duration
	// Via, when set, carries this connection inside another tunnel (MASQUE-in-MASQUE).
	Via *Stack
	// PacketSize, when set, is the QUIC packet size from the first packet on: the outer hop
	// of MASQUE-in-MASQUE must carry the inner hop's 1200-byte handshake packets whole.
	PacketSize uint16
}

// masqueTunnel is one open CONNECT-IP session.
type masqueTunnel struct {
	ip     *connectip.Conn
	close  []func()
	maxPkt int
}

func (t *masqueTunnel) Close() {
	if t.ip != nil {
		_ = t.ip.Close()
	}
	for i := len(t.close) - 1; i >= 0; i-- {
		t.close[i]()
	}
}

func masqueTLS(acc *Account, sni string, alpn string) (*tls.Config, error) {
	key, err := acc.MasqueKey()
	if err != nil {
		return nil, fmt.Errorf("masque key: %w", err)
	}
	peer, err := acc.MasquePeerKey()
	if err != nil {
		return nil, err
	}
	cert, err := deviceCert(key)
	if err != nil {
		return nil, err
	}
	if sni == "" {
		sni = defaultSNI
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}},
		ServerName:   sni,
		NextProtos:   []string{alpn},
		MinVersion:   tls.VersionTLS13,
		// The gateway's certificate is not issued for the name we show; its key is what we
		// trust, the one Cloudflare gave us at registration.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("gateway sent no certificate")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pub, ok := c.PublicKey.(*ecdsa.PublicKey)
			if !ok || !pub.Equal(peer) {
				return errors.New("gateway key does not match the account's: not a Cloudflare gateway")
			}
			return nil
		},
	}, nil
}

// deviceCert is a short-lived self-signed certificate for the device key.
func deviceCert(key *ecdsa.PrivateKey) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	return x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
}

// dialMasque opens a CONNECT-IP session to one gateway, giving it wait to answer. ctx is
// the session's: an HTTP/2 tunnel lives as long as the request made with it.
func dialMasque(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	if o.H2 {
		return dialMasqueH2(ctx, acc, peer, o, wait)
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	return dialMasqueH3(dctx, acc, peer, o)
}

func dialMasqueH3(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts) (*masqueTunnel, error) {
	tlsConf, err := masqueTLS(acc, o.SNI, http3.NextProtoH3)
	if err != nil {
		return nil, err
	}
	t := &masqueTunnel{maxPkt: 1280}
	var pc net.PacketConn
	if o.Via != nil {
		u, err := o.Via.ListenUDP(peer.Addr().Is6())
		if err != nil {
			return nil, err
		}
		pc = u
	} else {
		network := "udp4"
		if peer.Addr().Is6() {
			network = "udp6"
		}
		u, err := net.ListenUDP(network, nil)
		if err != nil {
			return nil, err
		}
		_ = u.SetReadBuffer(4 << 20)
		_ = u.SetWriteBuffer(4 << 20)
		pc = u
	}
	t.close = append(t.close, func() { _ = pc.Close() })
	raddr := net.UDPAddrFromAddrPort(peer)
	sendJunk(pc, raddr, o.Noize)

	qc := &quic.Config{
		EnableDatagrams:      true,
		KeepAlivePeriod:      o.Keepalive,
		MaxIdleTimeout:       45 * time.Second,
		HandshakeIdleTimeout: 10 * time.Second,
		Versions:             []quic.Version{quic.Version1},
	}
	if o.QUICv2 {
		// v2 first; a gateway that does not speak it answers with version negotiation and
		// the handshake goes on in v1.
		qc.Versions = []quic.Version{quic.Version2, quic.Version1}
	}
	if o.Via != nil {
		// inside another tunnel the path is the outer tunnel's, smaller than the network's
		qc.InitialPacketSize = 1200
		qc.DisablePathMTUDiscovery = true
	} else if o.PacketSize > 0 {
		qc.InitialPacketSize = o.PacketSize
	}
	// The gateway wants 20-byte connection IDs; shorter ones get the session closed.
	tr := &quic.Transport{Conn: pc, ConnectionIDLength: 20}
	t.close = append(t.close, func() { _ = tr.Close() })
	qconn, err := tr.Dial(ctx, raddr, tlsConf, qc)
	if err != nil {
		t.Close()
		return nil, explainTLS(err)
	}
	t.close = append(t.close, func() { _ = qconn.CloseWithError(0, "") })
	h3 := &http3.Transport{
		EnableDatagrams:    true,
		DisableCompression: true,
		AdditionalSettings: map[uint64]uint64{h3DatagramDraf: 1},
	}
	hc := h3.NewClientConn(qconn)
	ip, rsp, err := connectip.Dial(ctx, hc, uritemplate.MustNew(masqueURI), masqueProto, http.Header{"User-Agent": {""}}, true)
	if err != nil {
		t.Close()
		return nil, explainTLS(err)
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ip.Close()
		t.Close()
		return nil, fmt.Errorf("gateway refused the tunnel: %s", rsp.Status)
	}
	t.ip = ip
	return t, nil
}

func dialMasqueH2(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	tlsConf, err := masqueTLS(acc, o.SNI, "h2")
	if err != nil {
		return nil, err
	}
	t := &masqueTunnel{maxPkt: 1280}
	var raw net.Conn
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if o.Via != nil {
		raw, err = o.Via.dialAddr(dctx, "tcp", peer)
	} else {
		raw, err = (&net.Dialer{}).DialContext(dctx, "tcp", peer.String())
	}
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	conn := raw
	if o.Frag != nil {
		conn = &fragConn{Conn: raw, f: *o.Frag}
	}
	var tc *tls.Conn
	if o.ECH {
		if list := echConfigs(dctx); list != nil {
			ec := tlsConf.Clone()
			ec.EncryptedClientHelloConfigList = list
			tc = tls.Client(conn, ec)
			if err = tc.HandshakeContext(dctx); err != nil {
				_ = raw.Close()
				logf("masque h2: ECH not taken by %s (%v); plain handshake", peer, shortErr(err))
				tc = nil
				if raw, err = (&net.Dialer{}).DialContext(dctx, "tcp", peer.String()); err != nil {
					return nil, err
				}
				conn = raw
				if o.Frag != nil {
					conn = &fragConn{Conn: raw, f: *o.Frag}
				}
			}
		}
	}
	if tc == nil {
		tc = tls.Client(conn, tlsConf)
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = raw.Close()
			return nil, explainTLS(err)
		}
	}
	t.close = append(t.close, func() { _ = tc.Close() })
	h2t := &http2.Transport{ReadIdleTimeout: 20 * time.Second, PingTimeout: 10 * time.Second}
	cc, err := h2t.NewClientConn(tc)
	if err != nil {
		t.Close()
		return nil, err
	}
	t.close = append(t.close, func() { _ = cc.Close() })
	hdr := http.Header{
		"User-Agent":       {""},
		"Cf-Connect-Proto": {masqueProto},
		"Pq-Enabled":       {"false"},
	}
	// the request carries the tunnel for as long as it lives; only its answer is timed
	rctx, rcancel := context.WithCancel(ctx)
	t.close = append(t.close, rcancel)
	timer := time.AfterFunc(wait, rcancel)
	ip, rsp, err := connectip.DialH2(rctx, &http.Client{Transport: cc}, uritemplate.MustNew(masqueURI), hdr)
	timer.Stop()
	if err != nil {
		t.Close()
		return nil, explainTLS(err)
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ip.Close()
		t.Close()
		return nil, fmt.Errorf("gateway refused the tunnel: %s", rsp.Status)
	}
	t.ip = ip
	return t, nil
}

func explainTLS(err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "access denied") {
		return errors.New("gateway does not know this device key (account needs re-registering)")
	}
	return err
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// sendJunk sends a few random datagrams to the gateway before the QUIC handshake, so the
// flow does not start with a recognisable QUIC Initial. The gateway drops them unread.
func sendJunk(pc net.PacketConn, to net.Addr, level string) {
	var count, lo, hi int
	switch level {
	case "light":
		count, lo, hi = 2, 20, 60
	case "firewall":
		count, lo, hi = 5, 60, 200
	case "gfw":
		count, lo, hi = 8, 120, 600
	default:
		return
	}
	for i := 0; i < count; i++ {
		b := make([]byte, between(lo, hi))
		_, _ = rand.Read(b)
		// a first byte with the top bit clear reads as a QUIC short header for a connection
		// the gateway does not have: dropped, never answered with a reset worth sending
		b[0] &= 0x3f
		_, _ = pc.WriteTo(b, to)
		time.Sleep(time.Duration(between(2, 12)) * time.Millisecond)
	}
}
