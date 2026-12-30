package core

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The country of a WARP address is decided by where the handshake comes from. handoff lets the user
// choose it with a server of their own (Helper):
//
//  1. a MASQUE tunnel over HTTP/2 (plain TCP) goes to Cloudflare through the helper;
//  2. inside it the real tunnel's QUIC handshake and CONNECT-IP request are made, so the gateway
//     sees them come from the helper's country and gives the tunnel an exit there;
//  3. the same QUIC connection then moves to a UDP socket on the user's own line (QUIC names its
//     connections by id, not by address: a phone that changes networks does the same);
//  4. the first tunnel and the helper are switched off. Nothing goes through the helper any more.
//
// A connection lives in one Cloudflare site and anycast decides which site a packet reaches, but on a
// phone it moved even where the two ways reach different sites, so nothing is assumed: step 3 is tried.
// When it does not move, mode "auto" keeps the whole tunnel (over HTTP/2) on the helper, and
// "handshake" says so. The other protocols: ways.go.
//
// The idea is Aether's (--handshake-via, with Psiphon); the code is ours.

// HelperCfg is the session's «exit country» part.
type HelperCfg struct {
	// the user's config, as pasted (see ParseHelper)
	Config string `json:"config"`
	// handshake (default): the helper is off once the tunnel is up; auto: the same, but if the
	// connection cannot move the helper carries it all; all: the helper carries it all
	Mode string `json:"mode,omitempty"`
	// gateways of the first tunnel (default: the known HTTP/2 ones)
	Boot []string `json:"boot,omitempty"`
}

const (
	helperHandshake = "handshake"
	helperAuto      = "auto"
	helperAll       = "all"
)

var (
	// errHelper: the way to the helper, or from it to Cloudflare, failed; no other gateway helps
	errHelper = errors.New("helper failed")
	// errNoMove: the handshake went well, but the connection did not live on the user's own line
	errNoMove = errors.New("handoff: the connection did not move to your own line")
	// errLineMute is the errNoMove of a line on which nothing came back at all, not even a packet of QUIC's
	// own: it is closed to the gateway, and the next connection there would find the same
	errLineMute = fmt.Errorf("%w: nothing came back by it", errNoMove)
	// errBootLost: the first tunnel was gone before the handshake inside it was done
	errBootLost = errors.New("the first tunnel dropped during the handshake")
)

// helperError is an error of the helper; its text never has the server's address in it.
type helperError struct {
	msg string
	err error
	// far: the server answered, Cloudflare's gateways through it did not
	far bool
}

func (e *helperError) Error() string        { return e.msg }
func (e *helperError) Unwrap() error        { return e.err }
func (e *helperError) Is(target error) bool { return target == errHelper }

var (
	// how long the helper and the first tunnel may take, together
	bootBudget = 16 * time.Second
	// the next gateway of the first tunnel starts this long after the last one
	bootStagger = 900 * time.Millisecond
)

// moveShake is how long one gateway has for the handshake through the first tunnel.
const moveShake = 4 * time.Second

// moveHalves is how many connections of a session are left because the gateway answered the own line by the
// config; the next one is used as it is.
const moveHalves = 1

// autoMoves is how many connections mode «auto» tries to move before the config carries it all.
const autoMoves = 3

// handoffPacket is the QUIC packet size of a handed-over tunnel: a whole 1280-byte packet fits, and
// so does its own 1378-byte IP packet in the first tunnel (HTTP/2 has no packet size).
const handoffPacket = 1350

// bootGateways are the HTTP/2 gateways of the first tunnel: the account's own range, then one of the
// range every account can use.
func bootGateways(acc *Account) []netip.AddrPort {
	ips := []string{"162.159.198.2", "162.159.198.1"}
	if acc.Team != "" {
		ips = []string{"162.159.197.2", "162.159.197.1"}
	}
	var out []netip.AddrPort
	for _, ip := range ips {
		out = append(out, netip.MustParseAddrPort(ip+":443"))
	}
	out = append(out, netip.MustParseAddrPort("162.159.199.2:443"))
	for _, port := range []string{"8443", "4443", "8095"} {
		out = append(out, netip.MustParseAddrPort(ips[0]+":"+port))
	}
	return out
}

// helperPlan is the helper of one session's MASQUE hop. It is used by one dial at a time.
type helperPlan struct {
	h    *Helper
	mode string
	boot []netip.AddrPort // the user's own, or nil
	dir  string           // where memory.json is
	// note tells the session's status what is being done (helper, handshake, moving)
	note func(stage string)
	// acc is the account of the first tunnel. nil: the tunnel's own (a team's allows no second one: firstAcc)
	acc *Account
	// path tells the status which way a moved tunnel goes after all («direct», «both»), and whether the
	// config is still on
	path func(way string, on bool)
	// found adds to what the session knows, should it fail (why.go)
	found func(func(*Why))

	halves int // connections that moved with one direction only
	small  int // connections that were left because only small packets came back

	mu    sync.Mutex
	cur   *bootTunnel
	why   error // of a bare helper (bareBoot): what TCP through it said
	whole bool  // auto: the connection could not move once, so the helper carries it all

	place *atomic.Pointer[Trace] // where the first tunnel came out
	own   *ownSite               // where the phone's own line does
}

// ownSite is the Cloudflare site of the phone's own line, asked once in a session and only to explain a
// connection that did not move.
type ownSite struct {
	once sync.Once
	done chan struct{}
	t    *Trace
}

var askOwnSite = lineTrace

// look asks for it in the background.
func (s *ownSite) look(ctx context.Context) {
	s.once.Do(func() {
		ask := askOwnSite
		go func() {
			defer close(s.done)
			if t, err := ask(ctx); err == nil {
				s.t = t
			}
		}()
	})
}

// with is the same helper for one way of a session.
func (p *helperPlan) with(mode string) *helperPlan {
	return &helperPlan{h: p.h, mode: mode, boot: p.boot, dir: p.dir, note: p.note, path: p.path, found: p.found, place: p.place, own: p.own}
}

func newHelperPlan(c *HelperCfg, dir string) (*helperPlan, error) {
	h, err := ParseHelper(c.Config)
	if err != nil {
		return nil, err
	}
	p := &helperPlan{h: h, mode: c.Mode, dir: dir, note: func(string) {}, path: func(string, bool) {}, found: func(func(*Why)) {}, place: new(atomic.Pointer[Trace]), own: &ownSite{done: make(chan struct{})}}
	switch p.mode {
	case "":
		p.mode = helperHandshake
	case helperHandshake, helperAuto, helperAll:
	default:
		return nil, fmt.Errorf("helper config: unknown mode %q", c.Mode)
	}
	for _, b := range c.Boot {
		ap, err := netip.ParseAddrPort(strings.TrimSpace(b))
		if err != nil {
			return nil, fmt.Errorf("helper config: gateway %q", b)
		}
		p.boot = append(p.boot, ap)
	}
	return p, nil
}

// bootTunnel is the HTTP/2 tunnel through the helper, ending in a stack of its own; or the helper
// alone, when it carries UDP itself (t and dev are nil).
type bootTunnel struct {
	link *helperLink
	t    *masqueTunnel
	gw   netip.AddrPort

	dev    *stackDevice
	st     *Stack
	cancel context.CancelFunc
	done   chan struct{}
}

func (b *bootTunnel) alive() bool {
	select {
	case <-b.done:
		return false
	default:
		return true
	}
}

func (b *bootTunnel) Close() {
	b.cancel()
	if b.t != nil {
		b.t.Close()
	}
	<-b.done
	if b.dev != nil {
		_ = b.dev.Close()
	}
	b.link.Close()
}

// Release switches the helper off (the first tunnel and every connection to the helper).
func (p *helperPlan) Release() {
	p.mu.Lock()
	b := p.cur
	p.cur = nil
	p.mu.Unlock()
	if b != nil {
		b.Close()
	}
}

// openH2 opens the HTTP/2 tunnel through the helper: a few gateways, the next one starting while the
// last is still being tried.
func (p *helperPlan) openH2(ctx context.Context, acc *Account, o MasqueOpts, first netip.AddrPort) (*helperLink, *masqueTunnel, netip.AddrPort, error) {
	bctx, cancel := context.WithTimeout(ctx, bootBudget)
	defer cancel()
	link, err := openHelper(bctx, p.h)
	if err != nil {
		return nil, nil, netip.AddrPort{}, err
	}
	key := "boot"
	if acc.Team != "" {
		key = "boot/team"
	}
	var cands []netip.AddrPort
	add := func(a netip.AddrPort) {
		if !a.IsValid() {
			return
		}
		for _, c := range cands {
			if c == a {
				return
			}
		}
		cands = append(cands, a)
	}
	if len(p.boot) > 0 {
		for _, b := range p.boot {
			add(b)
		}
	} else {
		if last, err := netip.ParseAddrPort(loadMemory(p.dir).Last[key].Gateway); err == nil {
			add(last)
		}
		add(first)
		for _, b := range bootGateways(acc) {
			add(b)
		}
	}
	o.H2, o.Helper, o.ECH, o.Via = true, nil, false, nil
	if p.h.Sec != "" || (p.h.Kind != "socks5" && p.h.Kind != "http") {
		o.Frag = nil // the helper's own encryption already hides the ClientHello
	}
	n := netOf(ctx)
	n.out.Dial = link.Dial
	type result struct {
		i   int
		t   *masqueTunnel
		gw  netip.AddrPort
		err error
		end context.CancelFunc
	}
	res := make(chan result)
	started, pending := 0, 0
	var ends []context.CancelFunc
	start := func() {
		i, gw := started, cands[started]
		started++
		pending++
		// this attempt's own cancel ends a loser. The tunnel does not end with ctx but with its Close: a
		// tunnel inside it has a goodbye to say first
		cctx, end := context.WithCancel(WithNet(context.WithoutCancel(ctx), n.out, n.api))
		ends = append(ends, end)
		go func() {
			t, err := dialMasqueH2(cctx, acc, gw, o, 9*time.Second)
			res <- result{i, t, gw, refused(acc, err), end}
		}()
	}
	drain := func(won int) {
		for i, end := range ends {
			if i != won {
				end()
			}
		}
		for i := 0; i < pending; i++ {
			go func() {
				r := <-res
				r.end()
				if r.t != nil {
					r.t.Close()
				}
			}()
		}
	}
	start()
	tick := time.NewTicker(bootStagger)
	defer tick.Stop()
	var errs peerErrors
	var last error
	wrongKey := 0
	for {
		select {
		case r := <-res:
			pending--
			if r.err == nil {
				drain(r.i)
				r.t.close = append([]func(){r.end}, r.t.close...)
				if *rememberBoot && len(p.boot) == 0 {
					updateMemory(p.dir, func(m *memory) { m.Last[key] = memLast{Gateway: r.gw.String(), At: time.Now().Unix()} })
				}
				return link, r.t, r.gw, nil
			}
			r.end()
			logf("helper: first tunnel via %s: %s", r.gw, shortErr(r.err))
			errs.add(r.gw, r.err)
			last = r.err
			if errors.Is(r.err, errWrongKey) {
				wrongKey++
			}
			if errors.Is(r.err, errUnknownDevice) {
				drain(-1)
				link.Close()
				return nil, nil, r.gw, r.err
			}
			if started < len(cands) {
				start()
			} else if pending == 0 {
				link.Close()
				msg := "helper " + p.h.Label() + ": no Cloudflare gateway answered through it: " + errs.String()
				if wrongKey > 0 {
					msg = noGateways(p.h) + ": " + errs.String()
				}
				return nil, nil, r.gw, &helperError{msg: msg, err: r.err, far: true}
			}
		case <-tick.C:
			if started < len(cands) && pending < 3 {
				start()
			}
		case <-bctx.Done():
			drain(-1)
			link.Close()
			if ctx.Err() != nil {
				return nil, nil, netip.AddrPort{}, ctx.Err()
			}
			if !link.opened.Load() {
				if in := (*helperError)(nil); errors.As(last, &in) {
					return nil, nil, netip.AddrPort{}, in
				}
				return nil, nil, netip.AddrPort{}, &helperError{msg: "helper " + p.h.Label() + ": no answer from the server in time", err: context.DeadlineExceeded}
			}
			return nil, nil, netip.AddrPort{}, &helperError{msg: "helper " + p.h.Label() + ": no Cloudflare gateway answered through it in time: " + errs.String(), err: context.DeadlineExceeded, far: true}
		}
	}
}

// rememberBoot is off in tests that share a memory file.
var rememberBoot = ptr(true)

// bootstrap returns a first tunnel, open and running. It is always a new one: on a phone (0.23.1) every
// first handshake through one went well, and half of those after a gateway that had failed were never
// answered.
func (p *helperPlan) bootstrap(ctx context.Context, acc *Account, o MasqueOpts, first netip.AddrPort) (*bootTunnel, error) {
	p.Release()
	p.note("helper")
	addrs, err := accountAddrs(acc)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	link, t, gw, err := p.openH2(ctx, acc, o, first)
	if err != nil {
		if he := (*helperError)(nil); errors.As(err, &he) && he.far && p.h.Kind == "wireguard" && ctx.Err() == nil {
			return p.bareBoot(ctx, err)
		}
		return nil, err
	}
	// the QUIC packets it carries are larger than a tunnel's usual 1280 bytes
	st, err := NewStack(addrs, 1500, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err != nil {
		t.Close()
		link.Close()
		return nil, err
	}
	pctx, cancel := context.WithCancel(context.WithoutCancel(ctx)) // until its Close (Release)
	b := &bootTunnel{link: link, t: t, gw: gw, st: st, dev: newStackDevice(st), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(b.done)
		_ = pumpMasque(pctx, b.dev, t)
	}()
	took := time.Since(start).Milliseconds()
	p.found(func(w *Why) { w.ConfigMS = max(1, int(took)) })
	logf("helper: %s reached Cloudflare (%s) in %d ms", p.h.Label(), gw, took)
	go func() {
		if tr, err := traceVia(pctx, st.DialContext, nil, 6*time.Second); err == nil {
			p.place.Store(tr)
			logf("helper: its side of Cloudflare is %s %s", tr.Colo, tr.Loc)
		}
	}()
	p.mu.Lock()
	p.cur = b
	p.mu.Unlock()
	return b, nil
}

// openBare opens a WireGuard helper so that a whole QUIC packet of the handshake fits in it.
func openBare(ctx context.Context, h *Helper) (*helperLink, error) {
	c, wg := *h, *h.WG
	wg.MTU = max(wg.MTU, handoffPacket+28)
	c.WG = &wg
	return openHelper(ctx, &c)
}

// noGateways says that Cloudflare's gateways are out of h's reach, and the usual reason.
func noGateways(h *Helper) string {
	why := "a Worker config?" // a server that itself sits behind Cloudflare cannot connect to Cloudflare
	if h.Kind == "wireguard" {
		why = "the server keeps their addresses for itself" // 0.22.0 on a phone
	}
	return "helper " + h.Label() + ": it cannot reach Cloudflare's gateways (" + why + ")"
}

// bareBoot is for a WireGuard helper through which TCP reaches no gateway (why): it carries UDP too, so
// the QUIC handshake goes through it as it is.
func (p *helperPlan) bareBoot(ctx context.Context, why error) (*bootTunnel, error) {
	link, err := openBare(ctx, p.h)
	if err != nil {
		return nil, why
	}
	logf("helper: %s; the handshake goes through it as plain UDP", shortErr(why))
	pctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	b := &bootTunnel{link: link, st: link.wg.st, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(b.done)
		<-pctx.Done()
	}()
	go func() {
		if tr, err := traceVia(pctx, b.st.DialContext, nil, 6*time.Second); err == nil {
			p.place.Store(tr)
			logf("helper: it is in %s %s", tr.Colo, tr.Loc)
		}
	}()
	p.mu.Lock()
	p.cur, p.why = b, why
	p.mu.Unlock()
	return b, nil
}

// dial is dialMasque for a hop whose country the helper chooses.
func (p *helperPlan) dial(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	if p.mode == helperAll || p.whole {
		return p.dialWhole(ctx, acc, peer, o)
	}
	t, err := p.dialAndMove(ctx, acc, peer, o, wait)
	for i := 1; i < autoMoves && errors.Is(err, errNoMove) && !errors.Is(err, errLineMute) && p.mode == helperAuto && ctx.Err() == nil; i++ {
		logf("handoff: %s; once more", shortErr(err))
		t, err = p.dialAndMove(ctx, acc, peer, o, wait)
	}
	if err != nil && errors.Is(err, errNoMove) && p.mode == helperAuto && ctx.Err() == nil {
		logf("handoff: %s; the config carries the whole tunnel instead", shortErr(err))
		p.whole = true
		return p.dialWhole(ctx, acc, peer, o)
	}
	return t, err
}

// dialWhole is the tunnel over HTTP/2 with every packet through the helper.
func (p *helperPlan) dialWhole(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts) (*masqueTunnel, error) {
	p.Release()
	p.note("helper")
	link, t, gw, err := p.openH2(ctx, acc, o, peer)
	if err != nil {
		return nil, err
	}
	t.close = append([]func(){link.Close}, t.close...) // closers run last to first
	t.peer, t.detail, t.path = gw, "MASQUE HTTP/2", "helper"
	return t, nil
}

func (p *helperPlan) dialAndMove(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, wait time.Duration) (*masqueTunnel, error) {
	if !peer.Addr().Is4() {
		return nil, errors.New("handoff: an IPv6 gateway cannot be reached from inside the first tunnel")
	}
	bacc, first := acc, netip.AddrPortFrom(peer.Addr(), 443)
	if p.acc != nil {
		bacc = p.acc
	}
	if bacc.Team != acc.Team {
		first = netip.AddrPort{} // its gateways are not this account's
	}
	b, err := p.bootstrap(ctx, bacc, o, first)
	if err != nil {
		return nil, err
	}
	p.note("handshake")
	u, err := b.st.ListenUDP(false)
	if err != nil {
		return nil, err
	}
	sc := newSwitchConn(peer, u)
	from := &movedFrom{sc: sc} // the way through the helper, until the connection has left it for good
	oo := o
	oo.Helper, oo.ECH, oo.QUICv2, oo.Noize, oo.Frag = nil, false, false, "off", nil
	oo.PacketSize, oo.Conn = handoffPacket, sc
	// through the helper every step takes longer, but a gateway that is silent so long stays silent (on
	// phones the handshake took two seconds at most, or never came)
	hctx, hcancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() { from.leave(); hcancel() }) // the goodbye goes by a way that works
	made := make(chan struct{})
	go func() {
		select {
		case <-b.done:
			hcancel()
		case <-made:
		}
	}()
	shaking := time.Now()
	t, err := dialMasqueOnce(hctx, acc, peer, oo, min(wait+3*time.Second, moveShake))
	close(made)
	if err == nil {
		took := time.Since(shaking)
		p.found(func(w *Why) { w.shakes(peer, took) })
	}
	if err != nil {
		stop()
		hcancel()
		sc.Close()
		if b.alive() {
			time.Sleep(goodbyeWait)
		}
		_ = u.Close()
		if ctx.Err() == nil && !b.alive() {
			p.Release()
			return nil, fmt.Errorf("helper %s: %w (%s)", p.h.Label(), errBootLost, shortErr(err))
		}
		p.Release()
		if b.t == nil && ctx.Err() == nil {
			logf("helper: no gateway answered UDP through it either: %s", shortErr(err))
			return nil, p.why // the server's own fault: another gateway changes nothing
		}
		return nil, err
	}
	t.close = append([]func(){func() { stop(); hcancel() }}, t.close...)
	t.moved = from
	p.note("moving")
	start := time.Now()
	if err := p.move(ctx, acc, peer, o, t); err != nil {
		p.found(from.left)
		t.Close()
		p.Release()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, errNoMove) {
			err = p.explainNoMove(ctx, err)
		}
		return nil, err
	}
	logf("handoff: moved to your own line in %d ms; so far %s by it, %s by the config", time.Since(start).Milliseconds(), from.own(), &sc.got)
	if from.half && p.halves < moveHalves {
		p.halves++
		p.found(from.left)
		t.Close()
		p.Release()
		return nil, fmt.Errorf("%w: the gateway goes on by the config", errNoMove)
	}
	t.path = "direct"
	return t, nil
}

// movedReady checks a tunnel that has just moved to the user's own line with a real request (whole
// packets both ways, not only the small ones that proved the move). When only small packets pass, TCP
// inside is told so and the tunnel is used all the same. A tunnel that carries nothing is errNoMove,
// or the gateway's own fault when it carried nothing before the move either.
//
// 0.21.0 on a phone: the move was proven by one small answer, the outer tunnel of MiM counted as up,
// and its inner hop then asked every gateway for 40 seconds without an answer.
func (s *Session) movedReady(ctx context.Context, role string, acc *Account, p *helperPlan, t *masqueTunnel) (*Trace, error) {
	st, urls := s.stack, s.cfg.VerifyURLs
	if role == "outer" {
		st, urls = s.outerStack, nil // the user's own check page is for the exit, one tunnel further
		s.outerRoom.Store(movedRoom)
	}
	if !*s.cfg.Verify {
		return nil, nil
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		tr  *Trace
		err error
	}
	res, sizes := make(chan result, 2), make(chan int, 1)
	check := func() {
		c, end := context.WithTimeout(cctx, movedTry)
		defer end()
		tr, err := traceVia(c, st.DialContext, urls, movedTry*2/3)
		res <- result{tr, err}
	}
	go check()
	if src, ok := accountV4(acc); ok {
		// on ctx, not cctx: what it finds is worth knowing after the check too
		go func() { sizes <- s.fit(ctx, role, t, src) }()
	}
	var tr *Trace
	var err error
	small := false
	// smaller packets: the check starts again beside the one that may be stuck
	shrink := func(n int) {
		small = true
		t.room.Store(int32(n))
		go check()
	}
	for open := 1; open > 0; {
		select {
		case r := <-res:
			open--
			if tr, err = r.tr, r.err; err == nil {
				open = 0
			} else if whole := t.moved != nil && t.moved.fits >= wholeRoom; !small && !whole && t.carried && ctx.Err() == nil {
				shrink(movedRoom)
				open++
			}
		case n := <-sizes:
			if n > 0 && n < wholeRoom && !small && ctx.Err() == nil {
				shrink(n)
				open++
			}
		}
	}
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil && !t.carried:
		return nil, fmt.Errorf("no answer through the tunnel, before the move or after it: %s", shortErr(err))
	case err != nil:
		if t.moved != nil {
			logf("handoff: %s", t.moved.tell())
			p.found(t.moved.left)
		}
		return nil, p.explainNoMove(ctx, fmt.Errorf("%w: it answers there but carries no traffic (%s)", errNoMove, shortErr(err)))
	case role == "outer":
		return nil, nil
	case !s.cfg.Exit.ok(tr):
		return tr, fmt.Errorf("%w: %s %s", errExit, tr.Colo, tr.Loc)
	}
	return tr, nil
}

// movedTry is how long one check of a moved tunnel may take.
var movedTry = 3500 * time.Millisecond

// fit finds how large a packet the moved tunnel carries and tells everybody inside it.
func (s *Session) fit(ctx context.Context, role string, t *masqueTunnel, src netip.Addr) int {
	n := wholeRoom
	if t.moved == nil || t.moved.fits < wholeRoom { // the move may have seen it
		n = t.measure(ctx, src, moveDNS[0].Addr())
	}
	switch {
	case ctx.Err() != nil:
	case n == 0:
		logf("handoff: how large a packet fits on your own line is not known (no ping answered)")
	case n < wholeRoom:
		logf("handoff: packets of up to %d bytes come through on your own line", n)
		t.room.Store(int32(n))
	case role == "outer":
		s.outerRoom.Store(wholeRoom)
	}
	return n
}

// explainNoMove adds which Cloudflare sites the two ways reach, when both are known by now: the next
// connection does not wait for that, and its error, should there be one, will have it.
func (p *helperPlan) explainNoMove(ctx context.Context, err error) error {
	p.own.look(ctx)
	select {
	case <-p.own.done:
	default:
		return err
	}
	own, there := p.own.t, p.place.Load()
	if own == nil || there == nil || own.Colo == "" || there.Colo == "" {
		return err
	}
	return fmt.Errorf("%w (Cloudflare site: the config's %s, yours %s)", err, there.Colo, own.Colo)
}

// lineTrace is where the phone's own line reaches Cloudflare.
func lineTrace(ctx context.Context) (*Trace, error) {
	base := helperBase(ctx)
	cctx, cancel := context.WithTimeout(base, 4*time.Second)
	defer cancel()
	return traceVia(cctx, func(ctx context.Context, _, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		return dialTCP(ctx, []netip.AddrPort{ap})
	}, nil, 3*time.Second)
}

// The questions carry their round and number in the DNS id and leave from a port of the stack's
// range, so an answer that comes late never reaches the phone.
const moveDNSPort = stackPortHi

// dnsQuestion is an IPv4/UDP packet asking for cloudflare.com's address.
func dnsQuestion(src netip.Addr, to netip.AddrPort, round, seq byte) []byte {
	return ipv4UDP(netip.AddrPortFrom(src, moveDNSPort), to, dnsAsk(round, seq))
}

// dnsAsk is the question alone.
func dnsAsk(round, seq byte) []byte {
	q := []byte{round, seq, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1}
	q = append(q, "\x0acloudflare\x03com\x00\x00\x01\x00\x01"...)
	return append(q, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0) // OPT, 1232-byte answers
}

// dnsAnswer reads the round and number out of an answer to one of our questions.
func dnsAnswer(p []byte) (round, seq byte, ok bool) {
	if len(p) < 20 || p[0]>>4 != 4 || p[9] != 17 {
		return 0, 0, false
	}
	ihl := int(p[0]&15) * 4
	if len(p) < ihl+8+12 || binary.BigEndian.Uint16(p[ihl:]) != 53 || binary.BigEndian.Uint16(p[ihl+2:]) != moveDNSPort {
		return 0, 0, false
	}
	if d := p[ihl+8:]; d[2]&0x80 != 0 {
		return d[0], d[1], true
	}
	return 0, 0, false
}

// ipv4UDP is an IPv4 packet with one UDP datagram.
func ipv4UDP(src, dst netip.AddrPort, data []byte) []byte {
	b := make([]byte, 28+len(data))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[4:6], randBytes(2))
	b[8], b[9] = 64, 17
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], src.Port())
	binary.BigEndian.PutUint16(b[22:], dst.Port())
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(data)))
	copy(b[28:], data)
	binary.BigEndian.PutUint16(b[10:], ipSum(0, b[:20]))
	pseudo := uint32(17) + uint32(8+len(data))
	for i := 12; i < 20; i += 2 {
		pseudo += uint32(b[i])<<8 | uint32(b[i+1])
	}
	c := ipSum(pseudo, b[20:])
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(b[26:], c)
	return b
}
