package core

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// AWG is the Amnezia disguise on top of plain WireGuard that Cloudflare's server still reads:
// junk packets (Jc of Jmin..Jmax bytes) and signature packets (I1..I5) before each handshake.
// The message types (H1..H4) stay WireGuard's own and no padding is added (S1/S2), since
// those would change what the server sees.
type AWG struct {
	Jc   int      `json:"jc"`
	Jmin int      `json:"jmin"`
	Jmax int      `json:"jmax"`
	I    []string `json:"i,omitempty"`
}

// wgProfile is one way of trying a gateway: the disguise, lightest last.
type wgProfile struct {
	name  string
	awg   *AWG
	noize string // our own junk beside the engine's (before, after, with keepalives)
	// room, when set, is the largest packet that fits the path: TCP inside is told so
	room int
	// id: the device's id is in every packet, from the handshake on (configwg.go)
	id bool
}

// withIDs tries each profile with the device's id first, and without only as long as nobody answered to one.
func withIDs(ps []wgProfile, only bool) []wgProfile {
	var out []wgProfile
	for _, p := range ps {
		q := p
		q.id = true
		if out = append(out, q); !only {
			out = append(out, p)
		}
	}
	return out
}

// wgProfiles: with a disguise asked for, the full one, then junk only, then plain WireGuard;
// noize is the level of our extra junk ("auto": strong on plain WireGuard, lighter after). With
// Amnezia's own junk (Jc) in the profile, "auto" adds none of ours: Jc packets, the I packets and
// six more of ours went out at once (14 datagrams before one handshake), a burst a filter notices.
func wgProfiles(a *AWG, noize string) []wgProfile {
	disguised := a != nil && a.Jc > 0
	strong, mild := noize, noize
	switch {
	case noize == "auto" && disguised:
		strong, mild = "", ""
	case noize == "auto":
		strong, mild = "aggressive", "light"
	}
	if NoizeOf(strong) == nil {
		strong = ""
	}
	if NoizeOf(mild) == nil {
		mild = ""
	}
	if !disguised {
		if strong != "" {
			return []wgProfile{{name: "noize", noize: strong}, {name: "plain"}}
		}
		return []wgProfile{{name: "plain"}}
	}
	out := []wgProfile{}
	if len(a.I) > 0 {
		out = append(out, wgProfile{name: "full", awg: a, noize: strong})
	}
	out = append(out, wgProfile{name: "junk", awg: &AWG{Jc: a.Jc, Jmin: a.Jmin, Jmax: a.Jmax}, noize: mild}, wgProfile{name: "plain"})
	return out
}

// wgProfileDetail is how a profile is shown to the user.
func wgProfileDetail(name string) string {
	return map[string]string{"full": "Amnezia · full disguise", "junk": "Amnezia · junk only",
		"noize": "WireGuard + junk", "plain": "WireGuard plain"}[name]
}

// uapi writes the disguise's lines of the engine's config. A value that could start a line of
// its own (a line break in an I packet) is refused: it would set any key of the config.
func (a *AWG) uapi(b *strings.Builder) error {
	if a == nil {
		return nil
	}
	for _, s := range a.I {
		if strings.ContainsAny(s, "\r\n\x00") {
			return errors.New("amnezia signature packet with a line break")
		}
	}
	jmin, jmax := a.Jmin, a.Jmax
	if jmin < 1 {
		jmin = 1
	}
	if jmax < jmin {
		jmax = jmin
	}
	fmt.Fprintf(b, "jc=%d\njmin=%d\njmax=%d\n", a.Jc, jmin, jmax)
	// the four message types plain WireGuard uses: what Cloudflare's server reads
	for i := 1; i <= 4; i++ {
		fmt.Fprintf(b, "h%d=%d\n", i, i)
	}
	for i, s := range a.I {
		if i >= 5 {
			break
		}
		if s = strings.TrimSpace(s); s != "" {
			fmt.Fprintf(b, "i%d=%s\n", i+1, s)
		}
	}
	return nil
}

type wgTunnel struct {
	dev  *device.Device
	peer *device.Peer
	tun  *devTun
	name string
	// what its handshakes go through, with a country
	config *configBind
}

func (w *wgTunnel) Close() {
	if w.config != nil {
		w.config.end() // before the engine: it waits for whoever writes there
	}
	w.dev.Close()
}

// startWG brings WireGuard up to one gateway over dev and waits for its handshake.
// bind is nil for the phone's network, or a bind inside another tunnel (Gool).
func startWG(ctx context.Context, acc *Account, peer netip.AddrPort, prof wgProfile, dev Device, bind conn.Bind, mtu int, keepalive int, wait time.Duration, stamp bool) (*wgTunnel, error) {
	priv, peerKey, err := acc.WgKeys()
	if err != nil {
		return nil, err
	}
	if bind == nil {
		bind = conn.NewDefaultBind()
	}
	var cid []byte
	if stamp {
		cid = acc.ClientIDBytes()
	}
	bind = newShapeBind(bind, cid, NoizeOf(prof.noize))
	dt := newDevTun(dev, mtu)
	dt.room.Store(int32(prof.room))
	d := device.NewDevice(dt, bind, wgLogger())
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(priv))
	if err := prof.awg.uapi(&b); err != nil {
		return nil, err
	}
	fmt.Fprintf(&b, "public_key=%s\nendpoint=%s\npersistent_keepalive_interval=%d\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		hex.EncodeToString(peerKey), peer.String(), keepalive)
	if err := d.IpcSet(b.String()); err != nil {
		d.Close()
		return nil, fmt.Errorf("wireguard config (%s): %w", prof.name, err)
	}
	if err := d.Up(); err != nil {
		d.Close()
		return nil, err
	}
	w := &wgTunnel{dev: d, peer: d.LookupPeer(device.NoisePublicKey(peerKey)), tun: dt, name: prof.name}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if handshaked(d) {
			return w, nil
		}
		if !waitCtx(ctx, 150*time.Millisecond) {
			w.Close()
			return nil, ctx.Err()
		}
	}
	w.Close()
	return nil, fmt.Errorf("no handshake answer from %s (%s)", peer, prof.name)
}

func handshaked(d *device.Device) bool { return !handshakeAt(d).IsZero() }

// ping makes a new handshake and waits for its answer. WireGuard's own timers stop while the phone
// sleeps: it would go on with keys the gateway has thrown away.
func (w *wgTunnel) ping(ctx context.Context) error {
	last := handshakeAt(w.dev)
	if w.peer == nil || time.Since(last) < device.RekeyTimeout {
		return nil // just now
	}
	return signOfLife(ctx, func() { _ = w.peer.SendHandshakeInitiation(false) },
		func() bool { return handshakeAt(w.dev).After(last) })
}

// lastHandshake is how long ago the tunnel's last handshake was (a dead gateway stops
// answering the rekey every two minutes).
func lastHandshake(d *device.Device) time.Duration {
	at := handshakeAt(d)
	if at.IsZero() {
		return time.Hour
	}
	return time.Since(at)
}

// handshakeAt is when the last handshake was (zero: never).
func handshakeAt(d *device.Device) time.Time {
	s, err := d.IpcGet()
	if err != nil {
		return time.Time{}
	}
	var sec, nsec int64
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			sec, _ = strconv.ParseInt(v, 10, 64)
		}
		if v, ok := strings.CutPrefix(line, "last_handshake_time_nsec="); ok {
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

func wgLogger() *device.Logger {
	var last atomic.Int64
	return &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			now := time.Now().UnixMilli()
			if now-last.Load() < 3000 {
				return
			}
			last.Store(now)
			logf("wg: "+format, args...)
		},
	}
}

// devTun shows a Device to the WireGuard engine as its TUN.
type devTun struct {
	d      Device
	mtu    int
	room   atomic.Int32              // see wgProfile.room
	sizes  atomic.Pointer[sizeProbe] // when set, asks how large that is
	extra  chan []byte               // its questions
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newDevTun(d Device, mtu int) *devTun {
	t := &devTun{d: d, mtu: mtu, events: make(chan tun.Event, 1), closed: make(chan struct{}), extra: make(chan []byte, 16)}
	t.events <- tun.EventUp
	return t
}

func (t *devTun) File() *os.File { return nil }

func (t *devTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p, ok := <-t.d.Out():
		if !ok {
			return 0, os.ErrClosed
		}
		room := int(t.room.Load())
		if room > 0 {
			if no := tooBig(p.Data, room); no != nil {
				p.Free()
				_ = t.d.In(no)
				return 0, nil
			}
		}
		sizes[0] = copy(bufs[0][offset:], p.Data)
		p.Free()
		if room > 0 {
			clampMSS(bufs[0][offset:offset+sizes[0]], room)
		}
		return 1, nil
	case b := <-t.extra:
		sizes[0] = copy(bufs[0][offset:], b)
		return 1, nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *devTun) Write(bufs [][]byte, offset int) (int, error) {
	room, q := int(t.room.Load()), t.sizes.Load()
	for _, b := range bufs {
		if len(b) > offset {
			if q != nil && q.take(b[offset:]) {
				continue
			}
			if room > 0 {
				clampMSS(b[offset:], room)
			}
			_ = t.d.In(b[offset:])
		}
	}
	return len(bufs), nil
}

// measure asks how large a packet, of at most room bytes, comes through both ways; 0: nothing answered.
func (t *devTun) measure(ctx context.Context, src, to netip.Addr, room int) int {
	q := newSizeProbe(wgSizes(room))
	t.sizes.Store(q)
	defer t.sizes.CompareAndSwap(q, nil)
	return q.run(ctx, src, to, 4, func(b []byte) {
		select {
		case t.extra <- b:
		default:
		}
	})
}

func (t *devTun) MTU() (int, error)        { return t.mtu, nil }
func (t *devTun) Name() (string, error)    { return "kanki", nil }
func (t *devTun) Events() <-chan tun.Event { return t.events }
func (t *devTun) BatchSize() int           { return 1 }

// Close only detaches the engine; the Device belongs to the session.
func (t *devTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

// stackBind is WireGuard's transport through another tunnel's stack (Gool).
type stackBind struct {
	st *Stack
	v6 bool // the gateway's address is IPv6 (through NAT64)
	mu sync.Mutex
	c  *gonet.UDPConn
}

type stackEndpoint struct{ ap netip.AddrPort }

func (e *stackEndpoint) ClearSrc()           {}
func (e *stackEndpoint) SrcToString() string { return "" }
func (e *stackEndpoint) DstToString() string { return e.ap.String() }
func (e *stackEndpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e *stackEndpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e *stackEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *stackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	c, err := b.st.listenUDP(b.v6, port)
	if err != nil {
		return nil, 0, err
	}
	b.c = c
	// the port really taken (port 0 asks for any): the engine keeps it for its next Open
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		port = uint16(ua.Port)
	}
	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, addr, err := c.ReadFrom(packets[0])
		if err != nil {
			return 0, net.ErrClosed
		}
		ua, ok := addr.(*net.UDPAddr)
		if !ok {
			return 0, nil
		}
		sizes[0] = n
		eps[0] = &stackEndpoint{ap: ua.AddrPort()}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (b *stackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil {
		_ = b.c.Close()
		b.c = nil
	}
	return nil
}

func (b *stackBind) SetMark(uint32) error { return nil }
func (b *stackBind) BatchSize() int       { return 1 }

func (b *stackBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	se, ok := ep.(*stackEndpoint)
	if !ok {
		return errors.New("foreign endpoint")
	}
	to := net.UDPAddrFromAddrPort(se.ap)
	for _, buf := range bufs {
		if _, err := c.WriteTo(buf, to); err != nil {
			return err
		}
	}
	return nil
}

func (b *stackBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &stackEndpoint{ap: ap}, nil
}
