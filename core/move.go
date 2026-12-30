package core

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// How an open QUIC connection goes from the helper's way to the user's own line (step 3 of handoff.go).
//
// The socket under the connection is swapped, which is what a NAT does to a connection without its
// knowledge; the gateway sees the packets come from another address and answers there. It does not do so
// at once and for good, so two things go with it:
//
//  1. both ways are read, until enough came by the own line and nothing by the old way: up to 0.23.1
//     what still came by the old way was thrown away, and most first connections then carried nothing;
//  2. a connection is only taken for moved when a large packet came back over the own line. On phones
//     (0.23.1 and 0.23.2) all 18 that answered pings after the swap carried pages, and of the 13 that
//     answered small questions only, 2 did: such a one is left at once, for a new connection.
//
// 0.23.2 asked the gateway first, the way QUIC has for it (RFC 9000, 9: a PATH_CHALLENGE from the new
// address, then the switch). Cloudflare's gateways do not take part: 11 of 14 never answered, and of
// those 14 connections 1 carried pages afterwards, swapped or switched, against 11 of the 13 that were
// swapped without a question. Nothing is asked any more.

var (
	// how long the whole move may take
	moveBudget = 6 * time.Second
	// how long a socket has for the first answer
	moveTry = 1600 * time.Millisecond
	// the time between two questions
	moveAsk = 150 * time.Millisecond
	// how long the tunnel may take to answer on the helper's way
	moveSettle = 2500 * time.Millisecond
	// and, when it did, how much longer for the answer to a ping there
	movePing = 300 * time.Millisecond
	// a socket is good when a question asked this long after its first answer is answered too, and is given
	// up when that takes moveSilent longer
	moveHold   = 300 * time.Millisecond
	moveSilent = 1800 * time.Millisecond
	// a whole-size answer is waited for so long after the first one
	moveWhole = 900 * time.Millisecond
	// the old way is let go so long after the move at the earliest, and when it has been quiet so long
	oldWayStays = 12 * time.Second
	oldWayQuiet = 3 * time.Second
	// who answers the questions that prove the move
	moveDNS = []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("1.0.0.1:53")}
)

const (
	// moveSockets is how many direct sockets one connection is moved to: a gateway keeps few addresses
	// of a connection, so another connection has better chances than a third socket
	moveSockets = 2
	// moveHasty is how many connections of a session are left as soon as large packets do not come back;
	// the ones after them get all the time there is, on a line that may just be slow or lose a lot
	moveHasty = 3
	// largePacket: a QUIC packet with a whole-size packet of the tunnel in it is larger
	largePacket = 1200
)

// wayCount counts what came by one way.
type wayCount struct {
	all, large atomic.Int64
	last       atomic.Int64 // unix milliseconds
}

func (c *wayCount) add(n int) {
	c.all.Add(1)
	if n >= largePacket {
		c.large.Add(1)
	}
	c.last.Store(time.Now().UnixMilli())
}

func (c *wayCount) reset() { c.all.Store(0); c.large.Store(0); c.last.Store(0) }

func (c *wayCount) String() string {
	return fmt.Sprintf("%d packets (%d large)", c.all.Load(), c.large.Load())
}

// ownLine is a direct socket a connection moves to, with a count of what goes and comes.
type ownLine struct {
	*net.UDPConn
	open *openerConn // the same socket when its flow opens like a call, or nil
	peer *net.UDPAddr
	got  wayCount
	sent atomic.Int64
}

func listenOwn(peer netip.AddrPort, opener bool) (*ownLine, error) {
	pc, err := listenDirect(false, opener)
	if err != nil {
		return nil, err
	}
	l := &ownLine{peer: net.UDPAddrFromAddrPort(peer)}
	switch c := pc.(type) {
	case *openerConn:
		l.open, l.UDPConn = c, c.UDPConn
	case *net.UDPConn:
		l.UDPConn = c
	}
	return l, nil
}

func (l *ownLine) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := l.UDPConn.ReadFrom(b)
	if err == nil {
		l.got.add(n)
	}
	return n, from, err
}

func (l *ownLine) WriteTo(b []byte, to net.Addr) (int, error) {
	l.sent.Add(1)
	if l.open != nil {
		return l.open.WriteTo(b, to)
	}
	return l.UDPConn.WriteTo(b, to)
}

// switchConn is the socket the handshake of a handed-over connection runs on: the helper's way to the
// gateway. After a move what is written goes to the direct socket (goBy), and both are read (readToo) until
// letGo. It is no more than a net.PacketConn, so quic-go asks nothing of a socket underneath.
type switchConn struct {
	peer netip.AddrPort
	addr *net.UDPAddr
	u    net.PacketConn // the way through the helper; closed by the one who made it, or by letGo
	got  wayCount

	mu      sync.Mutex
	out     net.PacketConn // where packets go; nil: u
	own     *ownLine       // when set, read here: quic-go does not read it itself
	waiting [][]byte       // what came by the old way meanwhile
	old     bool           // readOld runs
	gone    bool           // nothing comes from u any more
	closed  bool
	end     chan struct{}
}

func newSwitchConn(peer netip.AddrPort, u net.PacketConn) *switchConn {
	return &switchConn{peer: peer, addr: net.UDPAddrFromAddrPort(peer), u: u, end: make(chan struct{})}
}

// goBy makes w the way of what is written; nil: the helper's again.
func (s *switchConn) goBy(w net.PacketConn) {
	s.mu.Lock()
	s.out = w
	s.mu.Unlock()
	if w != nil {
		_ = s.u.SetWriteDeadline(time.Unix(1, 0)) // a write that waits there goes on here
	} else {
		_ = s.u.SetWriteDeadline(time.Time{})
	}
}

// readToo makes it read l beside the old way.
func (s *switchConn) readToo(l *ownLine) {
	s.mu.Lock()
	before := s.own
	s.own = l
	s.mu.Unlock()
	if before != nil {
		_ = before.SetReadDeadline(time.Unix(1, 0))
	} else {
		_ = s.u.SetReadDeadline(time.Unix(1, 0)) // whoever reads there goes on with l
	}
}

// readOld brings what comes by the old way to the reader of the own line.
func (s *switchConn) readOld() {
	b := make([]byte, 2048)
	for {
		n, from, err := s.u.ReadFrom(b)
		if err != nil {
			return
		}
		if !s.fromPeer(from) {
			continue
		}
		s.got.add(n)
		s.mu.Lock()
		if len(s.waiting) < 256 {
			s.waiting = append(s.waiting, append([]byte(nil), b[:n]...))
		}
		own := s.own
		s.mu.Unlock()
		_ = own.SetReadDeadline(time.Unix(1, 0)) // wakes its reader
	}
}

func (s *switchConn) fromPeer(a net.Addr) bool {
	u, ok := a.(*net.UDPAddr)
	return ok && u.Port == s.addr.Port && u.IP.Equal(s.addr.IP)
}

// letGo ends the old way.
func (s *switchConn) letGo() {
	s.mu.Lock()
	s.gone = true
	s.mu.Unlock()
	_ = s.u.Close()
}

func (s *switchConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		s.mu.Lock()
		own, gone, closed := s.own, s.gone, s.closed
		if own != nil && !s.old && !closed {
			// here, where nobody reads the old way any more
			s.old = true
			_ = s.u.SetReadDeadline(time.Time{})
			go s.readOld()
		}
		if len(s.waiting) > 0 && !closed {
			p := s.waiting[0]
			s.waiting = s.waiting[1:]
			s.mu.Unlock()
			return copy(b, p), s.addr, nil
		}
		s.mu.Unlock()
		switch {
		case closed:
			return 0, nil, net.ErrClosed
		case own != nil:
			n, from, err := own.ReadFrom(b)
			if err == nil {
				if s.fromPeer(from) {
					return n, s.addr, nil
				}
				continue
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				if s.reads(own) {
					return 0, nil, err
				}
				continue
			}
			s.mu.Lock()
			if s.own == own && !s.closed {
				_ = own.SetReadDeadline(time.Time{}) // before what waits is looked at: nothing is missed
			}
			s.mu.Unlock()
		case gone:
			// quic-go ends a connection with the socket it began on: this one waits for the end
			<-s.end
			return 0, nil, net.ErrClosed
		default:
			n, from, err := s.u.ReadFrom(b)
			if err != nil {
				s.mu.Lock()
				moved := s.out != nil || s.own != nil || s.gone
				if moved && s.own == nil {
					s.gone = true // the first tunnel has ended; the connection lives elsewhere
				}
				s.mu.Unlock()
				if moved {
					continue
				}
				return 0, nil, err
			}
			if s.fromPeer(from) {
				s.got.add(n)
				return n, s.addr, nil
			}
		}
	}
}

func (s *switchConn) reads(l *ownLine) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.own == l || s.closed
}

func (s *switchConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	for {
		s.mu.Lock()
		w, closed := s.out, s.closed
		s.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		to := w
		if to == nil {
			to = s.u
		}
		n, err := to.WriteTo(b, s.addr)
		if err == nil {
			return n, nil
		}
		s.mu.Lock()
		same, closed := s.out == w, s.closed
		s.mu.Unlock()
		if !closed && !same {
			continue
		}
		if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, err
		}
		// a full buffer or a network that is away for a moment is a lost packet, which QUIC sends
		// again; an error here would end the whole connection
		return len(b), nil
	}
}

func (s *switchConn) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	own := s.own
	s.mu.Unlock()
	close(s.end)
	_ = s.u.SetDeadline(time.Unix(1, 0))
	if own != nil {
		_ = own.SetReadDeadline(time.Unix(1, 0))
	}
	return nil
}

func (s *switchConn) LocalAddr() net.Addr { return s.u.LocalAddr() }

// SetReadDeadline: quic-go sets one, in the past, to stop reading for good.
func (s *switchConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		s.mu.Lock()
		if !s.closed {
			s.closed = true
			close(s.end)
		}
		own := s.own
		s.mu.Unlock()
		_ = s.u.SetReadDeadline(t)
		if own != nil {
			_ = own.SetReadDeadline(t)
		}
	}
	return nil
}

func (s *switchConn) SetDeadline(t time.Time) error      { return s.SetReadDeadline(t) }
func (s *switchConn) SetWriteDeadline(t time.Time) error { return s.u.SetWriteDeadline(t) }

// quic-go asks for large buffers and logs a warning where it cannot; the sockets have ours.
func (s *switchConn) SetReadBuffer(int) error  { return nil }
func (s *switchConn) SetWriteBuffer(int) error { return nil }

// movedFrom is what a moved connection still has of the helper: the way it came by.
type movedFrom struct {
	sc   *switchConn
	owns []*ownLine // the direct sockets it was moved to; the last one is in use
	src  netip.Addr // the tunnel's own address
	ask  []netip.AddrPort
	// oldWayStays and oldWayQuiet as they were at the move
	stays, quiet time.Duration
	at           time.Time // of the move
	fits         int       // the largest packet known to come through both ways, or 0
	half         bool      // whole-size packets came by the old way only

	mu    sync.Mutex
	state int
}

const (
	moveChecked = iota // not yet known to be good
	moveGood           // it is; the old way is still read (linger)
	moveBack           // gone back to the old way, to say goodbye
	moveOver
)

// goodbyeWait is how long the last packet of a tunnel gets to leave through the tunnel under it.
const goodbyeWait = 80 * time.Millisecond

// leave is for a tunnel that ends before its new way was found good: it goes back to the old one, for its
// goodbye.
func (m *movedFrom) leave() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != moveChecked {
		return
	}
	m.state = moveBack
	m.sc.goBy(nil)
}

// close lets the old way go once a goodbye is through it.
func (m *movedFrom) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == moveBack {
		time.Sleep(goodbyeWait)
	}
	if m.state != moveOver {
		m.state = moveOver
		m.sc.letGo()
	}
}

// own is what came by the direct socket in use.
func (m *movedFrom) own() *wayCount {
	if n := len(m.owns); n > 0 {
		return &m.owns[n-1].got
	}
	return new(wayCount)
}

// tell is the log's line about both ways since the move. It is what the next change here is made after.
func (m *movedFrom) tell() string {
	var sent int64
	if n := len(m.owns); n > 0 {
		sent = m.owns[n-1].sent.Load()
	}
	return fmt.Sprintf("%.1f s after the move: %d packets sent by your own line; %s came by it, %s by the config",
		time.Since(m.at).Seconds(), sent, m.own(), &m.sc.got)
}

// left tells w of this attempt.
func (m *movedFrom) left(w *Why) {
	if n := len(m.owns); n > 0 {
		w.left(m.owns[n-1].sent.Load(), &m.owns[n-1].got, &m.sc.got)
	}
}

// take puts l under the connection of t.
func (m *movedFrom) take(t *masqueTunnel, l *ownLine) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != moveChecked {
		_ = l.Close()
		return context.Canceled
	}
	m.owns = append(m.owns, l)
	was := t.cut
	t.cut = func() { _ = l.SetWriteDeadline(time.Unix(1, 0)); _ = l.Close(); was() }
	t.close = append([]func(){func() { _ = l.Close() }}, t.close...)
	m.sc.got.reset()
	m.sc.readToo(l)
	m.at = time.Now()
	m.sc.goBy(l)
	return nil
}

// moveProof asks questions through a tunnel that moves and reads their answers: small ones to a DNS
// server, and pings as large as a packet of the tunnel gets.
type moveProof struct {
	t   *masqueTunnel
	src netip.Addr
	id  uint16
	out chan []byte
	seq int

	mu     sync.Mutex
	want   byte // the questions of which socket count
	over   bool
	first  time.Time // the first answer over the socket being tried
	goesOn bool      // a question asked well after that was answered too
	pings  bool      // one was answered on the helper's way: the tunnel lets them through
	whole  int       // the largest ping that came back
	asked  [256]time.Time

	news, settled chan struct{}
	ended         chan error
}

func newMoveProof(t *masqueTunnel, src netip.Addr) *moveProof {
	r := &moveProof{t: t, src: src, id: binary.BigEndian.Uint16(randBytes(2)), out: make(chan []byte, 6),
		news: make(chan struct{}, 1), settled: make(chan struct{}, 1), ended: make(chan error, 1)}
	go func() {
		// written beside the one who asks: a write waits when many packets wait already, and the time must not
		for b := range r.out {
			_, _ = t.ip.WritePacket(b)
		}
	}()
	go r.read()
	return r
}

// stop: the tunnel's packets after this are the pump's; one that is taken here all the same is handed on.
func (r *moveProof) stop() {
	r.mu.Lock()
	r.over = true
	r.mu.Unlock()
	close(r.out)
}

func (r *moveProof) read() {
	for {
		pkt, err := r.t.ip.ReadPacketZeroCopy(true)
		if err != nil {
			r.ended <- err
			return
		}
		round, n, ok := dnsAnswer(pkt)
		size := 0
		if !ok {
			round, n, size, ok = r.pong(pkt)
		}
		r.mu.Lock()
		switch {
		case r.over:
			r.mu.Unlock()
			if !ok {
				select {
				case r.t.early <- append([]byte(nil), pkt...):
				default:
				}
			}
			return
		case !ok:
		case round == 0:
			r.pings = r.pings || size > 0
			tell(r.settled)
		case round == r.want:
			r.whole = max(r.whole, size)
			if r.first.IsZero() {
				r.first = time.Now()
			} else if r.asked[n].Sub(r.first) >= moveHold {
				r.goesOn = true
			}
			tell(r.news)
		}
		r.mu.Unlock()
	}
}

func tell(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// pong reads an uncut answer to one of our pings.
func (r *moveProof) pong(p []byte) (round, seq byte, size int, ok bool) {
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 1 {
		return 0, 0, 0, false
	}
	ihl := int(p[0]&15) * 4
	if len(p) < ihl+8 || p[ihl] != 0 || binary.BigEndian.Uint16(p[ihl+4:]) != r.id || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return 0, 0, 0, false
	}
	return p[ihl+6], p[ihl+7], len(p), true
}

// ask sends one question: a DNS one, or (size > 0) a ping.
func (r *moveProof) ask(round byte, size int) {
	seq := byte(r.seq)
	to := moveDNS[r.seq%len(moveDNS)]
	r.seq++
	var b []byte
	if size > 0 {
		b = echoRequest(r.src, to.Addr(), r.id, uint16(round)<<8|uint16(seq), size)
	} else {
		b = dnsQuestion(r.src, to, round, seq)
	}
	select {
	case r.out <- b:
		r.mu.Lock()
		r.asked[seq] = time.Now()
		r.mu.Unlock()
	default:
	}
}

// settle waits for an answer on the helper's way: the handshake is confirmed then and the gateway
// settled. It asks there with a ping too: only where one is answered does its silence later say something.
func (r *moveProof) settle(ctx context.Context) error {
	ask := func() { r.ask(0, 0); r.ask(0, movedRoom) }
	ask()
	end := time.NewTimer(moveSettle)
	defer end.Stop()
	again := time.NewTicker(900 * time.Millisecond)
	defer again.Stop()
	for {
		select {
		case <-r.settled:
			r.t.carried = true
			r.mu.Lock()
			pings := r.pings
			r.mu.Unlock()
			if pings {
				return nil
			}
			end.Reset(movePing)
		case <-again.C:
			ask()
		case <-end.C:
			return nil // no answer to a DNS question is no proof the move would fail
		case err := <-r.ended:
			return fmt.Errorf("handoff: the tunnel closed before the move: %w", explainTLS(err))
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

var (
	errMoveMute   = errors.New("nothing came back on the direct socket")
	errMoveSilent = errors.New("the direct socket went silent after the first answer")
	errMoveSmall  = errors.New("no large packet came back on the direct socket")
)

// live says whether the tunnel lives on the way m took it to: errMoveMute, errMoveSilent and, when hasty,
// errMoveSmall when not.
func (r *moveProof) live(ctx context.Context, round byte, m *movedFrom, hasty bool) error {
	r.mu.Lock()
	r.want, r.first, r.goesOn, r.whole = round, time.Time{}, false, 0
	r.mu.Unlock()
	end := time.NewTimer(moveTry)
	defer end.Stop()
	tick := time.NewTicker(moveAsk)
	defer tick.Stop()
	heard := false
	ask := func(n int) {
		// a gateway may answer an address it does not know with three times what it got: the large one
		// makes room for the answers
		r.ask(round, wholeRoom)
		r.ask(round, 0)
		if n%2 == 1 {
			r.ask(round, movedRoom)
		}
	}
	ask(0)
	for n := 1; ; {
		timeUp := false
		select {
		case <-r.news:
		case <-tick.C:
			if n < 5 || n%3 == 0 {
				ask(n)
			}
			n++
		case <-end.C:
			timeUp = true
		case err := <-r.ended:
			return fmt.Errorf("%w: the gateway closed it (%s)", errNoMove, shortErr(err))
		case <-ctx.Done():
			return ctx.Err()
		}
		r.mu.Lock()
		first, goesOn, whole, pings := r.first, r.goesOn, r.whole, r.pings
		r.mu.Unlock()
		if !heard && !first.IsZero() {
			heard = true
			end.Reset(moveSilent)
		}
		own, old := m.own(), &m.sc.got
		switch {
		case hasty && pings && goesOn && whole == 0 && time.Since(first) > moveWhole:
			return errMoveSmall
		case goesOn && (whole >= wholeRoom || time.Since(first) > moveWhole):
		case timeUp && heard:
			return errMoveSilent
		case timeUp && (own.all.Load() < 3 || r.t.carried):
			return errMoveMute // or it is acknowledged and no more, where the old way had answers
		case timeUp:
			// the gateway talks to this address: the connection is here. That no question is answered may
			// be a team's rule; the real request made next says what it is worth
			logf("handoff: the gateway answers on the direct socket (%s), nobody behind it does", own)
		default:
			continue
		}
		m.fits = whole
		m.half = own.all.Load() == 0 || (own.large.Load() == 0 && old.large.Load() > 0)
		return nil
	}
}

// move takes the QUIC connection of t from the helper's way to the user's own line and sees that it lives
// there. A socket nothing comes back to is left for another one (another local port: another flow to the
// filter, and maybe another of Cloudflare's machines).
func (p *helperPlan) move(ctx context.Context, acc *Account, peer netip.AddrPort, o MasqueOpts, t *masqueTunnel) error {
	src, ok := accountV4(acc)
	if !ok {
		return errors.New("handoff: the account has no IPv4 address")
	}
	m, r, heard := t.moved, newMoveProof(t, src), false
	defer r.stop()
	m.src, m.ask, m.stays, m.quiet = src, moveDNS, oldWayStays, oldWayQuiet
	if err := r.settle(ctx); err != nil {
		return err
	}
	deadline := time.Now().Add(moveBudget)
	for try := 0; try < moveSockets && (try == 0 || time.Now().Before(deadline)); try++ {
		l, err := listenOwn(peer, openerOn(o.Opener, try))
		if err != nil {
			return err
		}
		junk := NoizeOf(o.Noize)
		if o.Noize == "auto" && try%2 == 1 {
			junk = NoizeOf("balanced")
		}
		if l.open != nil {
			l.open.before(l.peer)
		}
		if !junk.before(ctx, l, l.peer, true) {
			_ = l.Close()
			return ctx.Err()
		}
		if err := m.take(t, l); err != nil {
			return err
		}
		err = r.live(ctx, byte(try+1), m, p.small < moveHasty)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, errMoveSmall):
			p.small++
			logf("handoff: %s, only small ones: %s", err, m.tell())
			p.own.look(ctx)
			return errNoMove // the next connection has better chances than another socket of this one
		case !errors.Is(err, errMoveMute) && !errors.Is(err, errMoveSilent):
			return err
		}
		heard = heard || m.own().all.Load() > 0
		logf("handoff: %s (try %d): %s", err, try+1, m.tell())
		p.own.look(ctx) // while the next socket is tried: nobody waits for it at the end
	}
	if !heard {
		return errLineMute
	}
	return errNoMove
}

// settled is told that a moved tunnel lives on its new way: the old one goes when it is quiet.
func (p *helperPlan) settled(t *masqueTunnel) {
	m := t.moved
	if m == nil {
		return
	}
	m.mu.Lock()
	first := m.state == moveChecked
	if first {
		m.state = moveGood
	}
	m.mu.Unlock()
	if first {
		p.mu.Lock()
		b := p.cur
		p.mu.Unlock()
		go p.linger(t, m, b)
	}
}

// linger keeps the old way of a moved tunnel, and the first tunnel b under it, while the gateway may still
// use it. That it is quiet is no proof (the user may be): it goes when enough came by the own line since
// the last packet that did not, and pings see to that when nothing else does. The log says how the two
// ways did.
func (p *helperPlan) linger(t *masqueTunnel, m *movedFrom, b *bootTunnel) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	told, open, said := 0, true, false
	own, old := m.own(), &m.sc.got
	seen, all, large := old.all.Load(), own.all.Load(), own.large.Load()
	quietFrom, bursts, burst := time.UnixMilli(old.last.Load()), 0, time.Time{}
	for {
		select {
		case <-t.stop:
			p.drop(b)
			return
		case <-tick.C:
		}
		now, since := time.Now(), time.Since(m.at)
		if told < len(moveTold) && since >= moveTold[told] {
			if told++; told == len(moveTold) {
				tick.Reset(time.Second)
			}
			logf("handoff: %s", m.tell())
		}
		if n := old.all.Load(); n != seen {
			seen, all, large, quietFrom = n, own.all.Load(), own.large.Load(), now
		}
		if open && since >= m.stays {
			quiet := now.Sub(quietFrom) >= m.quiet
			switch {
			case quiet && own.all.Load()-all >= burstSize*3/4 && (m.fits < wholeRoom || own.large.Load()-large >= burstSize/2):
				open = false
				m.mu.Lock()
				if m.state == moveGood {
					m.state = moveOver
					m.sc.letGo()
				}
				m.mu.Unlock()
				p.drop(b)
				logf("handoff: the config is off")
				p.path("direct", false)
			case !quiet && !said:
				said = true
				logf("handoff: the gateway still sends by the config, which stays on: %s", m.tell())
				p.path("both", true)
			}
			if open && now.After(burst) {
				// ever more seldom: a phone pays for them
				burst = now.Add(m.quiet << min(bursts, 7))
				bursts++
				go t.burst(m, max(m.fits, movedRoom))
			}
		}
		if !open && told == len(moveTold) {
			return
		}
	}
}

// burstSize is how many pings a burst has: more than a chance, less than a page.
const burstSize = 24

// burst sends pings of size bytes, whose answers show which way the gateway sends large packets.
func (t *masqueTunnel) burst(m *movedFrom, size int) {
	q := newSizeProbe([]int{size})
	if !t.sizes.CompareAndSwap(nil, q) {
		return // somebody measures: large packets enough
	}
	for i := range burstSize {
		if _, err := t.ip.WritePacket(echoRequest(m.src, m.ask[i%len(m.ask)].Addr(), q.id, uint16(i), size)); err != nil {
			break
		}
	}
	select {
	case <-time.After(m.quiet / 2):
	case <-t.stop:
	}
	t.sizes.CompareAndSwap(q, nil)
}

// moveTold are the times after a move at which the log gets a line about both ways.
var moveTold = []time.Duration{5 * time.Second, 30 * time.Second}

// drop switches the helper off if b is still its first tunnel.
func (p *helperPlan) drop(b *bootTunnel) {
	p.mu.Lock()
	mine := b != nil && p.cur == b
	if mine {
		p.cur = nil
	}
	p.mu.Unlock()
	if mine {
		b.Close()
	}
}
