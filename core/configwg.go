package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
)

// AWG and WG with the country of the user's own server (Helper), by themselves.
//
// Cloudflare decides the country by where a handshake comes from, so WireGuard's handshakes go through the
// config, as UDP (helper_udp.go). Its data packets go by the phone's own line: a WireGuard server answers
// where the last good packet of a peer came from, which is how a phone that changes networks keeps its
// tunnel, so after the first one the answers come by the own line too and the config goes off. WireGuard
// makes a new handshake every two minutes; for each the config comes on for a moment.
//
// The packets of the own line reach the nearest Cloudflare site, which need not be the one the handshake was
// with, and whether that one passes them on is written nowhere. So it is tried, and the log says what came of
// it. When it does not, mode «auto» leaves everything on the config and «handshake» says so.

var (
	// how long a connection to the config, and one gateway through it, may take
	configDial = 9 * time.Second
	configWait = 4 * time.Second
	// how long the own line may stay without an answer
	apartWait = 2500 * time.Millisecond
	// the config goes off when nothing needed it for so long
	configRest = 3 * time.Second
	// how long the servers of udpAsk may take
	udpAskWait = 4 * time.Second
	// udpAsk are the DNS servers a config that carries UDP reaches
	udpAsk = []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("8.8.8.8:53")}
)

// openConfigUDP opens a helper whose UDP has room for a whole WireGuard packet.
func openConfigUDP(ctx context.Context, h *Helper) (*helperLink, error) {
	if h.WG != nil {
		return openBare(ctx, h)
	}
	return openHelper(ctx, h)
}

// carriesUDP asks two DNS servers through the config; its error is errNoUDP when neither answers.
func carriesUDP(ctx context.Context, h *Helper) error {
	ctx, cancel := context.WithTimeout(ctx, configDial)
	defer cancel()
	link, err := openConfigUDP(ctx, h)
	if err != nil {
		return err
	}
	defer link.Close() // and with it whoever still reads
	res := make(chan error, len(udpAsk))
	for _, to := range udpAsk {
		go func() {
			c, err := link.DialUDP(ctx, to)
			if err != nil {
				res <- err
				return
			}
			go func() {
				_, err := c.Read(make([]byte, 2048))
				res <- err
			}()
			for range 3 {
				if _, err := c.Write(dnsAsk(1, 1)); err != nil || !waitCtx(ctx, time.Second) {
					return
				}
			}
		}()
	}
	late := time.NewTimer(udpAskWait)
	defer late.Stop()
	for range udpAsk {
		select {
		case err := <-res:
			if err == nil {
				return nil
			}
			if errors.Is(err, errNoUDP) {
				return err
			}
		case <-late.C:
			return helperErr(h, errNoUDP)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return helperErr(h, errNoUDP)
}

// configBind is the socket of a WireGuard tunnel whose handshakes go through the config, and its data too
// until it is apart.
type configBind struct {
	conn.Bind // the phone's own line
	h         *Helper
	to        netip.AddrPort
	ep        conn.Endpoint
	ctx       context.Context
	cancel    context.CancelFunc
	peer      atomic.Pointer[device.Peer]

	came  chan *[]byte // by the config
	apart atomic.Bool  // data goes by the own line
	at    time.Time    // since when
	// data packets that came, and that went by the own line
	own, via wayCount
	sent     atomic.Int64
	used     atomic.Int64 // when the config was last needed, unix milliseconds
	room     int          // of the phone's packets that fit the config whole; 0: all do

	writing sync.Mutex // the layers of a config are written by one at a time

	mu      sync.Mutex
	way     net.Conn // nil: the config is off
	link    *helperLink
	dialing bool
	waits   [][]byte // for the config to come on
	misses  int      // dials that failed, in a row
	next    time.Time
	stop    chan struct{} // of the reader the engine has now
}

// dialConfigBind connects to gateway to through the config.
func dialConfigBind(ctx context.Context, h *Helper, to netip.AddrPort) (*configBind, error) {
	b := &configBind{Bind: conn.NewDefaultBind(), h: h, to: to, came: make(chan *[]byte, 512)}
	var err error
	if b.ep, err = b.Bind.ParseEndpoint(to.String()); err != nil {
		return nil, err
	}
	b.ctx, b.cancel = context.WithCancel(context.WithoutCancel(ctx))
	link, way, err := b.dial(ctx)
	if err != nil {
		b.cancel()
		return nil, err
	}
	b.link, b.way = link, way
	if link.hy != nil {
		b.room = hy2Room
	}
	b.touch()
	go b.read(way)
	return b, nil
}

func (b *configBind) dial(ctx context.Context) (*helperLink, net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, configDial)
	defer cancel()
	link, err := openConfigUDP(ctx, b.h)
	if err != nil {
		return nil, nil, err
	}
	way, err := link.DialUDP(ctx, b.to)
	if err != nil {
		link.Close()
		return nil, nil, err
	}
	return link, way, nil
}

func (b *configBind) touch() { b.used.Store(time.Now().UnixMilli()) }

// end switches the config off for good; the engine closes the rest.
func (b *configBind) end() {
	b.cancel()
	b.mu.Lock()
	way := b.way
	b.mu.Unlock()
	b.drop(way)
}

// drop ends the connection way, if it is still the one in use.
func (b *configBind) drop(way net.Conn) bool {
	b.mu.Lock()
	if way == nil || b.way != way {
		b.mu.Unlock()
		return false
	}
	link := b.link
	b.way, b.link = nil, nil
	b.mu.Unlock()
	_ = way.Close()
	link.Close()
	return true
}

// isData: a data packet of WireGuard's (its other three kinds make a handshake).
func isData(p []byte) bool { return len(p) >= 32 && p[0] == 4 }

var packetBufs = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// read brings what comes by way to the engine.
func (b *configBind) read(way net.Conn) {
	for {
		p := packetBufs.Get().(*[]byte)
		n, err := way.Read((*p)[:cap(*p)])
		if err != nil {
			packetBufs.Put(p)
			// (dropped already: by us)
			if b.drop(way) && b.ctx.Err() == nil && !b.apart.Load() {
				logf("wireguard: the connection to the config ended (%s); again", shortErr(helperErr(b.h, err)))
				b.open(nil)
			}
			return
		}
		*p = (*p)[:n]
		if isData(*p) {
			b.via.add(n)
		}
		b.touch()
		select {
		case b.came <- p:
		case <-b.ctx.Done():
			return
		}
	}
}

func (b *configBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	stop := make(chan struct{})
	b.mu.Lock()
	b.stop = stop
	b.mu.Unlock()
	out := make([]conn.ReceiveFunc, 0, len(fns)+1)
	for _, fn := range fns {
		out = append(out, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			for i := range n {
				if isData(packets[i][:sizes[i]]) {
					b.own.add(sizes[i])
				}
			}
			return n, err
		})
	}
	out = append(out, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n := 0
		take := func(p *[]byte) {
			sizes[n], eps[n] = copy(packets[n], *p), b.ep
			packetBufs.Put(p)
			n++
		}
		select {
		case <-stop:
			return 0, net.ErrClosed
		case p := <-b.came:
			take(p)
		}
		for n < len(packets) {
			select {
			case p := <-b.came:
				take(p)
			default:
				return n, nil
			}
		}
		return n, nil
	})
	return out, p, nil
}

func (b *configBind) Close() error {
	b.mu.Lock()
	if b.stop != nil {
		close(b.stop)
		b.stop = nil
	}
	b.mu.Unlock()
	return b.Bind.Close()
}

func (b *configBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.apart.Load() && len(bufs) > 0 && isData(bufs[0]) {
		b.sent.Add(int64(len(bufs)))
		return b.Bind.Send(bufs, ep)
	}
	b.touch()
	b.mu.Lock()
	way := b.way
	b.mu.Unlock()
	if way != nil {
		if b.put(way, bufs) == nil {
			return nil
		}
		b.drop(way)
	}
	b.open(bufs)
	return nil
}

func (b *configBind) put(way net.Conn, bufs [][]byte) error {
	b.writing.Lock()
	defer b.writing.Unlock()
	for _, p := range bufs {
		if _, err := way.Write(p); err != nil {
			return err
		}
	}
	return nil
}

// waitMost is how many packets wait for the config to come on: a handshake with all of Amnezia's before it,
// twice.
const waitMost = 32

// open switches the config on in the background; bufs wait for it.
func (b *configBind) open(bufs [][]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range bufs {
		b.waits = append(b.waits, append([]byte(nil), p...))
	}
	if n := len(b.waits); n > waitMost {
		b.waits = append([][]byte(nil), b.waits[n-waitMost:]...)
	}
	if b.dialing || b.ctx.Err() != nil || time.Now().Before(b.next) {
		return
	}
	b.dialing = true
	go func() {
		link, way, err := b.dial(b.ctx)
		if err != nil {
			b.mu.Lock()
			b.dialing = false
			b.next = time.Now().Add(min(500*time.Millisecond<<min(b.misses, 5), 10*time.Second))
			b.misses++
			first := b.misses == 1
			b.mu.Unlock()
			if first && b.ctx.Err() == nil {
				logf("wireguard: the config did not come on for a handshake: %s", shortErr(err))
			}
			return
		}
		for {
			b.mu.Lock()
			waits := b.waits
			b.waits = nil
			if len(waits) == 0 {
				b.dialing, b.misses = false, 0
				if b.ctx.Err() != nil {
					b.mu.Unlock()
					_ = way.Close()
					link.Close()
					return
				}
				b.way, b.link = way, link
				b.mu.Unlock()
				break
			}
			b.mu.Unlock()
			_ = b.put(way, waits)
		}
		b.touch()
		go b.read(way)
		if !b.apart.Load() {
			b.wake() // the gateway answers to the new connection from now on
		}
	}()
}

// wake sends the gateway a packet, so it knows where to answer to.
func (b *configBind) wake() {
	if p := b.peer.Load(); p != nil {
		p.SendKeepalive()
	}
}

// leave sends the data by the own line from now on.
func (b *configBind) leave() {
	b.own.reset()
	b.via.reset()
	b.sent.Store(0)
	b.at = time.Now()
	b.apart.Store(true)
	b.wake()
}

// back sends it by the config again.
func (b *configBind) back() {
	b.apart.Store(false)
	b.wake()
}

func (b *configBind) tell() string {
	return fmt.Sprintf("%.1f s: %d packets sent by your own line; %s came by it, %s by the config",
		time.Since(b.at).Seconds(), b.sent.Load(), &b.own, &b.via)
}

// rest keeps the config off, once the data is apart, but for the moments a handshake needs it. path is told
// how the packets go.
func (b *configBind) rest(path func(string, bool)) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	shown := "direct on"
	show := func(p string, on bool) {
		if s := p + map[bool]string{true: " on", false: ""}[on]; s != shown {
			shown = s
			path(p, on)
		}
	}
	once, told := false, false
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-tick.C:
		}
		if !told && time.Since(b.at) > 30*time.Second {
			told = true
			logf("wireguard: %s", b.tell())
		}
		if time.Since(time.UnixMilli(b.used.Load())) < configRest {
			if last := b.via.last.Load(); time.Since(b.at) > 2*configRest && last > b.at.Add(configRest).UnixMilli() && time.Since(time.UnixMilli(last)) < configRest {
				show("both", true) // (more than what was on its way when the data left)
			}
			continue
		}
		b.mu.Lock()
		way := b.way
		b.mu.Unlock()
		if b.drop(way) && !once {
			once = true
			logf("wireguard: the config is off (%s); it comes on for a moment every two minutes, for a new key", b.tell())
		}
		show("direct", false)
	}
}

// leaveConfig takes the data of a WireGuard tunnel that just shook hands through the config to the phone's own
// line, and checks it there. When nothing comes back by it, mode «auto» leaves it on the config, and
// «handshake» gives errNoMove.
func (s *Session) leaveConfig(ctx context.Context, w *wgTunnel, b *configBind) (*Trace, error) {
	w.tun.room.Store(0) // the own line takes them whole
	if !*s.cfg.Verify {
		b.leave()
		return nil, nil
	}
	s.helper.note("moving")
	b.leave()
	type result struct {
		tr  *Trace
		err error
	}
	cctx, cancel := context.WithCancel(ctx)
	res := make(chan result, 1)
	go func() {
		tr, err := s.hopReady(cctx, "main")
		res <- result{tr, err}
	}()
	silent := time.NewTimer(apartWait)
	defer silent.Stop()
	var r result
wait:
	for {
		select {
		case r = <-res:
			break wait
		case <-silent.C:
			if b.own.all.Load() == 0 {
				cancel()
			}
		}
	}
	cancel()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if r.err == nil || errors.Is(r.err, errExit) {
		if r.err == nil {
			logf("wireguard: on your own line in %d ms: %s", time.Since(b.at).Milliseconds(), b.tell())
		}
		return r.tr, r.err
	}
	logf("wireguard: the gateway did not follow to your own line: %s", b.tell())
	w.tun.room.Store(int32(b.room))
	b.back()
	tr, err := s.hopReady(ctx, "main")
	if err != nil {
		return nil, err // it carries nothing by the config either: the gateway's own fault
	}
	if tr != nil {
		s.helper.place.Store(tr)
	}
	if s.helper.mode == helperAuto {
		logf("wireguard: it works through the config, which stays on")
		return tr, nil
	}
	return nil, s.helper.explainNoMove(ctx, fmt.Errorf("%w: WireGuard works only through the config here", errNoMove))
}
