package core

import (
	"bytes"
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
	"sync"
	"sync/atomic"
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
	masqueURI   = "https://cloudflareaccess.com"
	masqueProto = "cf-connect-ip"
	// the name shown in the handshake: the gateway does not check it, so the most ordinary one
	defaultSNI = "www.cloudflare.com"
	// a Zero Trust team's device, as Cloudflare's own client shows it
	teamSNI        = "zt-masque.cloudflareclient.com"
	h3DatagramDraf = 0x276 // SETTINGS_H3_DATAGRAM of the draft, which their gateway still reads
)

// MasqueOpts are the knobs of one MASQUE connection.
type MasqueOpts struct {
	H2        bool
	SNI       string
	ECH       bool
	ECHFrom   ECHOpts
	QUICv2    bool
	Frag      *Frag
	Noize     string
	Print     *TLSPrint
	Keepalive time.Duration
	// Via, when set, carries this connection inside another tunnel (MASQUE-in-MASQUE).
	Via *Stack
	// PacketSize, when set, is the QUIC packet size from the first packet on: the outer hop
	// of MASQUE-in-MASQUE must carry the inner hop's 1200-byte handshake packets whole.
	PacketSize uint16
	// Opener: the UDP flow opens like a call (opener.go): auto, stun or off; Try counts the
	// attempts, for auto
	Opener string
	Try    int
	// Trial: SNI was picked by the session for this attempt (flow.go), not by the user
	Trial bool
	// Helper, when set, chooses the exit's country by where the handshake comes from (handoff.go)
	Helper *helperPlan
	// Conn, when set, is the socket HTTP/3 runs on (the handoff's); this dial closes it
	Conn net.PacketConn
}

// masqueTunnel is one open CONNECT-IP session.
type masqueTunnel struct {
	ip     *connectip.Conn
	close  []func()
	maxPkt int
	stop   chan struct{}
	once   sync.Once
	end    context.CancelFunc // ends the tunnel's request
	// with a helper: the gateway and kind it really uses (when not the ones asked for), and
	// whether packets go «direct» or through the «helper»
	peer         netip.AddrPort
	detail, path string
	// carried: it answered a question while the helper still carried it (handoff.go)
	carried bool
	// cut ends the network connection under the tunnel at once, with no goodbye
	cut func()
	// ping asks the gateway itself (nothing behind it) for a sign of life
	ping func(ctx context.Context) error
	// moved is, on a tunnel that moved to the own line, the way it came by; early a packet that came while
	// the move was checked (move.go)
	moved *movedFrom
	early chan []byte
	quic  *quic.Conn
	// room, when set, is the largest IP packet that comes through; TCP inside is told so
	room atomic.Int32
	// sizes, when set, is asking how large that is (room.go)
	sizes atomic.Pointer[sizeProbe]
}

// closeGrace is how long a goodbye may take before the connection under it is cut: closing never
// waits for a network that is gone.
const closeGrace = 300 * time.Millisecond

func (t *masqueTunnel) Close() {
	t.once.Do(t.closeNow)
}

func (t *masqueTunnel) closeNow() {
	if t.cut != nil {
		defer time.AfterFunc(closeGrace, t.cut).Stop()
	}
	if t.moved != nil {
		t.moved.leave()
		defer t.moved.close()
	}
	// the request ends first: closing its body would wait for the writes before it
	if t.end != nil {
		t.end()
	}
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
		sni = defaultSNIFor(acc)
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
				return errWrongKey
			}
			return nil
		},
	}, nil
}

// SNIChoices are the names known to pass Cloudflare's MASQUE gateways.
var SNIChoices = []string{defaultSNI, "consumer-masque.cloudflareclient.com", "consumer-masque-proxy.cloudflareclient.com", teamSNI}

func defaultSNIFor(acc *Account) string {
	if acc != nil && acc.Team != "" {
		return teamSNI
	}
	return defaultSNI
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
// the session's: an HTTP/2 tunnel lives as long as the request made with it. A SNI the user
// picked that the path refuses is tried once more with the default one.
func dialMasque(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	if o.Helper != nil {
		return o.Helper.dial(ctx, acc, peer, o, wait)
	}
	t, err := dialMasqueOnce(ctx, acc, peer, o, wait)
	if err == nil || ctx.Err() != nil || errors.Is(err, errWrongKey) || errors.Is(err, errUnknownDevice) {
		return t, err
	}
	def := defaultSNIFor(acc)
	if o.SNI != "" && o.SNI != def && !o.Trial {
		logf("masque: SNI %s did not pass (%s); again with %s", o.SNI, shortErr(err), def)
		o.SNI = def
		if t, err2 := dialMasqueOnce(ctx, acc, peer, o, wait); err2 == nil {
			return t, nil
		}
	}
	return nil, err
}

func dialMasqueOnce(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	t, err := dialMasqueKind(ctx, acc, peer, o, wait)
	return t, refused(acc, err)
}

func dialMasqueKind(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	if !o.H2 {
		return dialMasqueH3(ctx, acc, peer, o, wait)
	}
	// Behind one address are many machines, and not all of them carry tunnels at every moment: a
	// 400 or a web front's certificate may be another machine's answer on the next connection.
	deadline := time.Now().Add(wait)
	for try := 1; ; try++ {
		t, err := dialMasqueH2(ctx, acc, peer, o, time.Until(deadline))
		if err == nil || try >= h2SameGateway || ctx.Err() != nil || time.Until(deadline) < time.Second ||
			!(errors.Is(err, errWrongKey) || errors.Is(err, errBadRequest)) {
			return t, err
		}
		logf("masque h2: %s: %s; the same gateway once more (%d)", peer, shortErr(err), try)
	}
}

// h2SameGateway is how many connections one HTTP/2 gateway gets when its answers are not a
// gateway's.
const h2SameGateway = 4

// The QUIC Initial size Chrome sends; quic-go's own is 1280.
const chromeInitial = 1250

// dialMasqueH3: wait bounds the handshake and the tunnel request's answer; ctx (the session's)
// is what the tunnel lives on once it is up, so nothing that ends with this call ends it.
func dialMasqueH3(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	deadline := time.Now().Add(wait)
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	tlsConf, err := masqueTLS(acc, o.SNI, http3.NextProtoH3)
	if err != nil {
		return nil, err
	}
	if o.ECH {
		if list := echConfigs(dctx, o.ECHFrom, viaDial(o.Via)); list != nil {
			tlsConf.EncryptedClientHelloConfigList = list
		}
	}
	t := &masqueTunnel{maxPkt: 1280, stop: make(chan struct{}), early: make(chan []byte, 1)}
	t.close = append(t.close, func() { close(t.stop) })
	var pc net.PacketConn
	if o.Conn != nil {
		pc = o.Conn
	} else if o.Via != nil {
		u, err := o.Via.ListenUDP(peer.Addr().Is6())
		if err != nil {
			return nil, err
		}
		pc = u
	} else {
		u, err := listenDirect(peer.Addr().Is6(), openerOn(o.Opener, o.Try))
		if err != nil {
			return nil, err
		}
		pc = u
	}
	t.close = append(t.close, func() { _ = pc.Close() })
	// a write that waits (a full buffer of the tunnel under it) ends too
	t.cut = func() { _ = pc.SetWriteDeadline(time.Unix(1, 0)); _ = pc.Close() }
	raddr := net.UDPAddrFromAddrPort(peer)
	junk := NoizeOf(o.Noize)
	if oc, ok := pc.(*openerConn); ok {
		oc.before(raddr) // the flow opens like a call, before any junk
	}
	if !junk.before(dctx, pc, raddr, true) {
		t.Close()
		return nil, dctx.Err()
	}

	qc := &quic.Config{
		EnableDatagrams:      true,
		KeepAlivePeriod:      o.Keepalive,
		MaxIdleTimeout:       45 * time.Second,
		HandshakeIdleTimeout: 10 * time.Second,
		Versions:             []quic.Version{quic.Version1},
		// room for bursts: Chrome opens with 6 MB / 15 MB windows
		InitialStreamReceiveWindow:     6 << 20,
		InitialConnectionReceiveWindow: 15 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
	}
	if o.QUICv2 {
		// v2 first; a gateway that does not speak it answers with version negotiation and
		// the handshake goes on in v1.
		qc.Versions = []quic.Version{quic.Version2, quic.Version1}
	}
	switch {
	case o.Via != nil:
		// inside another tunnel the path is the outer tunnel's, smaller than the network's
		qc.InitialPacketSize = 1200
		qc.DisablePathMTUDiscovery = true
	case o.PacketSize > 0:
		qc.InitialPacketSize = o.PacketSize
		// a connection that will move must not learn a packet size on the way it leaves
		qc.DisablePathMTUDiscovery = o.Conn != nil
	default:
		if id, parrot := o.Print.helloID(); parrot && id.Client == "Chrome" {
			qc.InitialPacketSize = chromeInitial
		}
	}
	// The gateway wants 20-byte connection IDs; shorter ones get the session closed.
	tr := &quic.Transport{Conn: pc, ConnectionIDLength: 20}
	t.close = append(t.close, func() { _ = tr.Close() })
	// ECH and QUIC v2 are extras the gateway may ignore or drop silently (0.15.0 on a phone:
	// every gateway the plain v1 scan reached timed out with them). They get half the time;
	// then the handshake Cloudflare's own app makes (v1, no ECH) gets the rest.
	var qconn *quic.Conn
	if tlsConf.EncryptedClientHelloConfigList != nil || o.QUICv2 {
		fctx, fcancel := context.WithTimeout(dctx, halfLeft(dctx))
		qconn, err = tr.Dial(fctx, raddr, tlsConf, qc)
		fcancel()
		if err != nil && dctx.Err() == nil {
			logf("masque h3: ECH/QUIC v2 not taken by %s (%s); plain v1 handshake", peer, shortErr(err))
		}
	}
	if qconn == nil && dctx.Err() == nil {
		tlsConf.EncryptedClientHelloConfigList = nil
		qc.Versions = []quic.Version{quic.Version1}
		qconn, err = tr.Dial(dctx, raddr, tlsConf, qc)
	}
	if qconn == nil {
		t.Close()
		if err == nil {
			err = dctx.Err()
		}
		return nil, explainTLS(err)
	}
	t.quic = qconn
	t.close = append(t.close, func() { _ = qconn.CloseWithError(0, "") })
	h3 := &http3.Transport{
		EnableDatagrams:    true,
		DisableCompression: true,
		AdditionalSettings: map[uint64]uint64{h3DatagramDraf: 1},
	}
	hc := h3.NewClientConn(qconn)
	// the request stream lives as long as the tunnel: only its answer is timed
	ip, _, err := timedRequest(ctx, t, time.Until(deadline), func(rctx context.Context) (*connectip.Conn, *http.Response, error) {
		// reading the answer knows no context, and neither does a packet that waits to go out: the
		// connection ends with the request (0.21.0: a gateway that took the handshake and never
		// answered the request held the session, and its port, for ever)
		context.AfterFunc(rctx, func() { _ = qconn.CloseWithError(0, "") })
		return connectip.Dial(rctx, hc, uritemplate.MustNew(masqueURI), masqueProto, http.Header{"User-Agent": {""}}, true)
	})
	if err != nil {
		return nil, err
	}
	t.ip = ip
	if p := pingPacket(acc); p != nil {
		t.ping = func(ctx context.Context) error {
			had := qconn.ConnectionStats().PacketsReceived
			// beside this one: a packet waits when many wait already
			return signOfLife(ctx, func() { b := bytes.Clone(p); go func() { _, _ = ip.WritePacket(b) }() },
				func() bool { return qconn.ConnectionStats().PacketsReceived > had })
		}
	}
	junk.afterAndEvery(pc, raddr, true, t.stop)
	return t, nil
}

// timedRequest sends the CONNECT-IP request on a context of the session's (ctx) that t's close
// cancels, and gives its answer wait: a request that answers after wait is a timeout too. do must end
// when its context does. On any failure t is closed.
func timedRequest(ctx context.Context, t *masqueTunnel, wait time.Duration,
	do func(rctx context.Context) (*connectip.Conn, *http.Response, error)) (*connectip.Conn, *http.Response, error) {
	rctx, rcancel := context.WithCancel(ctx)
	t.end = rcancel
	if wait <= 0 {
		wait = time.Millisecond
	}
	timer := time.AfterFunc(wait, rcancel)
	ip, rsp, err := do(rctx)
	if !timer.Stop() && err == nil {
		// the answer came, but after the time was up and the request's context was cancelled
		_ = ip.Close()
		err = context.DeadlineExceeded
	}
	if err != nil {
		late := rctx.Err() != nil && rsp == nil
		t.Close()
		switch {
		case rsp != nil && rsp.StatusCode == http.StatusBadRequest:
			return nil, nil, errBadRequest
		case late && ctx.Err() != nil:
			return nil, nil, ctx.Err()
		case late:
			return nil, nil, context.DeadlineExceeded // not how the connection was ended for it
		}
		return nil, nil, explainTLS(err)
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ip.Close()
		t.Close()
		return nil, nil, fmt.Errorf("gateway refused the tunnel: %s", rsp.Status)
	}
	return ip, rsp, nil
}

// viaDial is how a request is carried inside the outer tunnel (nil: the phone's network).
func viaDial(via *Stack) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if via == nil {
		return nil
	}
	return via.DialContext
}

func dialMasqueH2(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	tlsConf, err := masqueTLS(acc, o.SNI, "h2")
	if err != nil {
		return nil, err
	}
	t := &masqueTunnel{maxPkt: 1280}
	deadline := time.Now().Add(wait)
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// one TLS handshake on a new TCP connection. The layers, from the wire up: TCP, the
	// fragmenter (it cuts the ClientHello, the first write, and must see it whole), then the
	// coalescer (it joins the tunnel's small frames later on; under the fragmenter it would
	// join the ClientHello's pieces back together). The coalescer is closed on every failure,
	// so its goroutine never waits forever.
	var wire net.Conn // the TCP connection of the last handshake
	handshake := func(hctx context.Context, echList []byte) (net.Conn, string, error) {
		var raw net.Conn
		var err error
		if o.Via != nil {
			raw, err = o.Via.dialAddr(hctx, "tcp", peer)
		} else {
			raw, err = dialTCP(hctx, []netip.AddrPort{peer})
		}
		if err != nil {
			return nil, "", err
		}
		under := raw
		if o.Frag != nil {
			under = newFragConn(hctx, raw, *o.Frag)
		}
		cc := newCoalesceConn(under)
		tc, alpn, err := tlsClient(hctx, cc, tlsConf, o.Print, echList)
		if err != nil {
			_ = cc.Close()
			return nil, "", err
		}
		wire = raw
		return tc, alpn, nil
	}
	var echList []byte
	if o.ECH {
		echList = echConfigs(dctx, o.ECHFrom, viaDial(o.Via))
	}
	var tc net.Conn
	var alpn string
	if echList != nil {
		// with ECH a gateway either refuses it (certificate error) or takes it as Cloudflare's
		// web front and shows that certificate, not the gateway's (wrong key): both mean
		// "no ECH here", so plain again with the rest of the time
		ectx, ecancel := context.WithTimeout(dctx, halfLeft(dctx))
		tc, alpn, err = handshake(ectx, echList)
		ecancel()
		if err != nil && dctx.Err() == nil {
			logf("masque h2: ECH not taken by %s (%s); plain handshake", peer, shortErr(err))
			tc, alpn, err = handshake(dctx, nil)
		}
	} else {
		tc, alpn, err = handshake(dctx, nil)
	}
	if err != nil {
		return nil, explainTLS(err)
	}
	if alpn != "h2" {
		_ = tc.Close()
		return nil, fmt.Errorf("gateway did not speak HTTP/2 (alpn %q)", alpn)
	}
	t.close = append(t.close, func() { _ = tc.Close() })
	t.cut = func() { _ = wire.SetDeadline(time.Unix(1, 0)); _ = wire.Close() }
	idle := o.Keepalive
	if idle <= 0 {
		idle = 20 * time.Second
	}
	h2t := &http2.Transport{ReadIdleTimeout: idle, PingTimeout: 10 * time.Second, MaxReadFrameSize: 1 << 20}
	cc, err := h2t.NewClientConn(tc)
	if err != nil {
		t.Close()
		return nil, err
	}
	t.close = append(t.close, func() { _ = cc.Close() })
	t.ping = cc.Ping
	hdr := http.Header{
		"User-Agent":       {""},
		"Cf-Connect-Proto": {masqueProto},
		"Pq-Enabled":       {"false"},
	}
	// the request carries the tunnel for as long as it lives; only its answer is timed
	ip, _, err := timedRequest(ctx, t, time.Until(deadline), func(rctx context.Context) (*connectip.Conn, *http.Response, error) {
		return connectip.DialH2(rctx, &http.Client{Transport: cc}, uritemplate.MustNew(masqueURI), hdr)
	})
	if err != nil {
		return nil, err
	}
	t.ip = ip
	return t, nil
}

var (
	errWrongKey      = errors.New("gateway key does not match the account's: not a Cloudflare gateway")
	errBadRequest    = errors.New("gateway refused the tunnel: 400 Bad Request")
	errUnknownDevice = errors.New("gateway does not know this device key (account needs re-registering)")
)

func explainTLS(err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), errWrongKey.Error()) {
		return errWrongKey
	}
	if strings.Contains(err.Error(), "access denied") {
		return errUnknownDevice
	}
	return err
}

// halfLeft is half the time ctx has left (or 5 s without a deadline): for an extra that may
// be dropped silently, so the plain way after it still has time.
func halfLeft(ctx context.Context) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		return time.Until(dl) / 2
	}
	return 5 * time.Second
}

func shortErr(err error) string { return clip(err.Error(), 160) }
