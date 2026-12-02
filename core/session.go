package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"golang.org/x/sys/unix"
)

// Config is what the app asks for, as JSON.
type Config struct {
	// "masque", "wg", "gool" (WireGuard inside MASQUE) or "mim" (MASQUE inside MASQUE)
	Transport string `json:"transport"`
	// MASQUE over HTTP/2 (TCP 443) instead of HTTP/3; for gool and mim, their outer hop
	H2       bool   `json:"h2"`
	Accounts string `json:"accounts"`
	// the WireGuard account file in Accounts (a Zero Trust team's own, say); default wg.json
	WgAccount string `json:"wg_account,omitempty"`
	// gateways tried in order for the (outer) hop, and for the inner hop of gool / mim
	Peers      []string `json:"peers,omitempty"`
	InnerPeers []string `json:"inner_peers,omitempty"`
	SNI        string   `json:"sni,omitempty"`
	ECH        bool     `json:"ech,omitempty"`
	QUICv2     bool     `json:"quic_v2,omitempty"`
	Fragment   bool     `json:"fragment,omitempty"`
	FragSize   string   `json:"frag_size,omitempty"`
	FragDelay  string   `json:"frag_delay,omitempty"`
	// junk before the QUIC handshake: off, light, firewall, gfw
	Noize string `json:"noize,omitempty"`
	// the Amnezia disguise for WireGuard; nil is plain
	AWG *AWG `json:"awg,omitempty"`
	// the phone's TUN; -1 serves only the SOCKS listener (tests)
	TunFd     int      `json:"tun_fd"`
	MTU       int      `json:"mtu,omitempty"`
	Socks     string   `json:"socks,omitempty"`
	DNS       []string `json:"dns,omitempty"`
	Keepalive int      `json:"keepalive,omitempty"`
	// seconds a gateway gets to answer before the next is tried
	PeerWait int `json:"peer_wait,omitempty"`
}

// Status is what the app reads every second.
type Status struct {
	State    string `json:"state"` // connecting, ready, reconnecting, failed, stopped
	Gateway  string `json:"gateway,omitempty"`
	Inner    string `json:"inner,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Error    string `json:"error,omitempty"`
	Up       uint64 `json:"up"`
	Down     uint64 `json:"down"`
	Connects int    `json:"connects"`
	V4       string `json:"v4,omitempty"`
	V6       string `json:"v6,omitempty"`
}

// Session is one running tunnel.
type Session struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu sync.Mutex
	st Status

	tun   *tunDevice
	dev   Device
	socks net.Listener
	// what the outer hop of gool / mim is, for the status line
	outerDetail string
}

func (s *Session) set(f func(*Status)) {
	s.mu.Lock()
	f(&s.st)
	s.mu.Unlock()
}

// Status returns a copy of the current status.
func (s *Session) Status() Status {
	s.mu.Lock()
	st := s.st
	s.mu.Unlock()
	if s.tun != nil {
		st.Up, st.Down = s.tun.Up.Load(), s.tun.Down.Load()
	}
	return st
}

// Stop ends the session and waits (a little) for it to let go of everything.
func (s *Session) Stop() {
	s.cancel()
	select {
	case <-s.done:
	case <-time.After(4 * time.Second):
		logf("session: stop took too long; leaving it to finish")
	}
}

// Done is closed when the session has ended.
func (s *Session) Done() <-chan struct{} { return s.done }

// Start checks the config, makes the stack, the device and the SOCKS listener, and starts
// connecting in the background.
func Start(raw []byte) (*Session, error) {
	var cfg Config
	cfg.TunFd = -1
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	// The TUN descriptor is ours from here on, whatever happens: closed on any failure below.
	tookFd := false
	if cfg.TunFd >= 0 {
		defer func() {
			if !tookFd {
				_ = unix.Close(cfg.TunFd)
			}
		}()
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	if cfg.MTU < 1100 || cfg.MTU > 1500 {
		return nil, fmt.Errorf("mtu %d out of range", cfg.MTU)
	}
	if cfg.Keepalive == 0 {
		cfg.Keepalive = 20
	}
	if cfg.PeerWait == 0 {
		cfg.PeerWait = 8
	}
	if cfg.WgAccount == "" {
		cfg.WgAccount = "wg.json"
	}
	if len(cfg.DNS) == 0 {
		cfg.DNS = []string{"1.1.1.1", "1.0.0.1"}
	}
	switch cfg.Transport {
	case "masque", "wg", "gool", "mim":
	default:
		return nil, fmt.Errorf("unknown transport %q", cfg.Transport)
	}
	// the account whose addresses the phone's traffic carries
	inner := map[string]string{"masque": "masque.json", "wg": cfg.WgAccount, "gool": cfg.WgAccount, "mim": "masque2.json"}[cfg.Transport]
	acc, err := LoadAccount(filepath.Join(cfg.Accounts, inner))
	if err != nil {
		return nil, err
	}
	addrs, err := accountAddrs(acc)
	if err != nil {
		return nil, err
	}
	var dns []netip.Addr
	for _, d := range cfg.DNS {
		if a, err := netip.ParseAddr(d); err == nil {
			dns = append(dns, a)
		}
	}
	st, err := NewStack(addrs, cfg.MTU, dns)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{cfg: cfg, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	s.st = Status{State: "connecting", V4: acc.V4, V6: acc.V6}
	var dev Device
	if cfg.TunFd >= 0 {
		td, err := newTunDevice(cfg.TunFd, st)
		if err != nil {
			st.Close()
			cancel()
			return nil, err
		}
		tookFd = true // the device closes it now
		s.tun = td
		dev = td
		go func() {
			select {
			case <-td.Done():
				s.cancel()
			case <-ctx.Done():
			}
		}()
	} else {
		dev = newStackDevice(st)
	}
	s.dev = dev
	if cfg.Socks != "" {
		ln, err := serveSocks(ctx, cfg.Socks, st)
		if err != nil {
			_ = dev.Close()
			cancel()
			return nil, fmt.Errorf("socks %s: %w", cfg.Socks, err)
		}
		s.socks = ln
	}
	logf("session: %s%s, tunnel %s / %s, mtu %d", cfg.Transport, map[bool]string{true: " over HTTP/2", false: ""}[cfg.H2 && cfg.Transport != "wg"], acc.V4, acc.V6, cfg.MTU)
	go func() {
		defer close(s.done)
		err := s.run(dev, st)
		if s.socks != nil {
			_ = s.socks.Close()
		}
		_ = dev.Close()
		s.set(func(x *Status) {
			if err != nil && ctx.Err() == nil {
				x.State, x.Error = "failed", err.Error()
				logf("session: failed: %v", err)
			} else {
				x.State = "stopped"
			}
		})
	}()
	return s, nil
}

func accountAddrs(a *Account) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range []string{a.V4, a.V6} {
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Addr())
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("account address %q: %w", s, err)
		}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, errors.New("account has no address")
	}
	return out, nil
}

// peerList turns the app's list (or the account's own gateway) into addresses.
func peerList(given []string, acc *Account, port uint16) []netip.AddrPort {
	var out []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	add := func(ap netip.AddrPort) {
		if ap.IsValid() && !seen[ap] {
			seen[ap] = true
			out = append(out, ap)
		}
	}
	for _, g := range given {
		g = strings.TrimSpace(g)
		if ap, err := netip.ParseAddrPort(g); err == nil {
			add(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		} else if ip, err := netip.ParseAddr(g); err == nil {
			add(netip.AddrPortFrom(ip.Unmap(), port))
		}
	}
	if acc != nil {
		if ip, err := netip.ParseAddr(acc.EndpointV4); err == nil {
			add(netip.AddrPortFrom(ip, port))
		}
	}
	return out
}

func (s *Session) masqueOpts(h2 bool) (MasqueOpts, error) {
	o := MasqueOpts{H2: h2, SNI: s.cfg.SNI, ECH: s.cfg.ECH, QUICv2: s.cfg.QUICv2, Noize: s.cfg.Noize,
		Keepalive: time.Duration(s.cfg.Keepalive) * time.Second}
	if s.cfg.Fragment && h2 {
		f, err := ParseFrag(s.cfg.FragSize, s.cfg.FragDelay)
		if err != nil {
			return o, err
		}
		o.Frag = f
	}
	return o, nil
}

func (s *Session) run(dev Device, st *Stack) error {
	switch s.cfg.Transport {
	case "masque":
		acc, err := LoadAccount(filepath.Join(s.cfg.Accounts, "masque.json"))
		if err != nil {
			return err
		}
		o, err := s.masqueOpts(s.cfg.H2)
		if err != nil {
			return err
		}
		return s.keepMasque(s.ctx, acc, peerList(s.cfg.Peers, acc, 443), o, dev, "main", nil)
	case "wg":
		acc, err := LoadAccount(filepath.Join(s.cfg.Accounts, s.cfg.WgAccount))
		if err != nil {
			return err
		}
		return s.keepWG(s.ctx, acc, peerList(s.cfg.Peers, acc, 2408), dev, nil, "main")
	case "gool", "mim":
		return s.twoLayers()
	}
	return errors.New("unknown transport")
}

// keepMasque connects to the first gateway that answers and keeps the tunnel up, moving
// to the next gateway when one stops answering. It returns when none of them answers
// (before the first connect), or when ctx ends. role is "main", "outer" or "inner" (of a
// two-layer tunnel); up, when set, is told every time the tunnel comes up or drops.
func (s *Session) keepMasque(ctx context.Context, acc *Account, peers []netip.AddrPort, o MasqueOpts, dev Device, role string, up func(bool)) error {
	label := rolePrefix(role)
	if len(peers) == 0 {
		return errors.New("no MASQUE gateway to try")
	}
	kind := "HTTP/3"
	if o.H2 {
		kind = "HTTP/2"
	}
	connected := false
	start := 0
	failRounds := 0
	for ctx.Err() == nil {
		var t *masqueTunnel
		var peer netip.AddrPort
		var errs peerErrors
		for i := 0; i < len(peers) && ctx.Err() == nil; i++ {
			peer = peers[(start+i)%len(peers)]
			logf("%smasque %s: trying %s", label, kind, peer)
			tt, err := dialMasque(ctx, acc, peer, o, time.Duration(s.cfg.PeerWait)*time.Second)
			if err == nil {
				t = tt
				start = (start + i) % len(peers)
				break
			}
			errs.add(peer, err)
			logf("%smasque %s: %s: %s", label, kind, peer, shortErr(err))
		}
		if ctx.Err() != nil {
			if t != nil {
				t.Close()
			}
			return nil
		}
		if t == nil {
			failRounds++
			if !connected {
				return fmt.Errorf("no MASQUE gateway answered: %s", errs)
			}
			s.set(func(x *Status) { x.State, x.Error = "reconnecting", errs.String() })
			wait := time.Duration(min(failRounds, 6)) * 2 * time.Second
			if !waitCtx(ctx, wait) {
				return nil
			}
			continue
		}
		failRounds = 0
		connected = true
		logf("%smasque %s: tunnel up via %s", label, kind, peer)
		if up != nil {
			up(true)
		}
		s.tunnelUp(role, peer, "MASQUE "+kind)
		err := pumpMasque(ctx, dev, t)
		t.Close()
		if up != nil {
			up(false)
		}
		if ctx.Err() != nil {
			return nil
		}
		logf("%smasque %s: tunnel via %s dropped: %s", label, kind, peer, shortErr(err))
		if role != "outer" {
			s.set(func(x *Status) { x.State = "reconnecting" })
		}
	}
	return nil
}

// pumpMasque moves packets both ways until the session or the tunnel ends.
func pumpMasque(ctx context.Context, dev Device, t *masqueTunnel) error {
	errc := make(chan error, 1)
	go func() {
		for {
			p, err := t.ip.ReadPacketZeroCopy(true)
			if err != nil {
				errc <- err
				return
			}
			_ = dev.In(p)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errc:
			return err
		case p := <-dev.Out():
			icmp, err := t.ip.WritePacketBuffer(*p.Buf, headroom, len(p.Data))
			p.Free()
			if err != nil {
				var ce *connectip.CloseError
				if errors.As(err, &ce) || errors.Is(err, net.ErrClosed) {
					return err
				}
				continue
			}
			if len(icmp) > 0 {
				_ = dev.In(icmp)
			}
		}
	}
}

// keepWG brings WireGuard up to the first gateway (and disguise) that answers and keeps
// it up; a tunnel whose handshake goes stale is moved to the next gateway.
func (s *Session) keepWG(ctx context.Context, acc *Account, peers []netip.AddrPort, dev Device, via *Stack, role string) error {
	label := rolePrefix(role)
	if len(peers) == 0 {
		return errors.New("no WireGuard gateway to try")
	}
	profiles := wgProfiles(s.cfg.AWG)
	connected := false
	start := 0
	failRounds := 0
	wait := time.Duration(s.cfg.PeerWait) * time.Second
	for ctx.Err() == nil {
		var w *wgTunnel
		var peer netip.AddrPort
		var errs peerErrors
	search:
		for i := 0; i < len(peers); i++ {
			peer = peers[(start+i)%len(peers)]
			for _, prof := range profiles {
				if ctx.Err() != nil {
					return nil
				}
				logf("%swireguard: trying %s (%s)", label, peer, prof.name)
				var err error
				if via != nil {
					w, err = startWG(ctx, acc, peer, prof, dev, &stackBind{st: via}, s.cfg.MTU, s.cfg.Keepalive, wait)
				} else {
					w, err = startWG(ctx, acc, peer, prof, dev, nil, s.cfg.MTU, s.cfg.Keepalive, wait)
				}
				if err == nil {
					start = (start + i) % len(peers)
					break search
				}
				errs.add(peer, err)
				logf("%swireguard: %s", label, shortErr(err))
			}
		}
		if ctx.Err() != nil {
			if w != nil {
				w.Close()
			}
			return nil
		}
		if w == nil {
			failRounds++
			if !connected {
				return fmt.Errorf("no WireGuard gateway answered: %s", errs)
			}
			s.set(func(x *Status) { x.State, x.Error = "reconnecting", errs.String() })
			if !waitCtx(ctx, time.Duration(min(failRounds, 6))*2*time.Second) {
				return nil
			}
			continue
		}
		failRounds = 0
		connected = true
		detail := map[string]string{"full": "Amnezia · full disguise", "junk": "Amnezia · junk only", "plain": "WireGuard plain"}[w.name]
		logf("%swireguard: handshake with %s (%s)", label, peer, detail)
		s.tunnelUp(role, peer, detail)
		// WireGuard rekeys every two minutes; three minutes without a fresh handshake means
		// the gateway is gone.
		for ctx.Err() == nil {
			if !waitCtx(ctx, 5*time.Second) {
				break
			}
			if lastHandshake(w.dev) > 180*time.Second {
				logf("%swireguard: %s stopped answering", label, peer)
				break
			}
		}
		w.Close()
		if ctx.Err() != nil {
			return nil
		}
		start++
		s.set(func(x *Status) { x.State = "reconnecting" })
	}
	return nil
}

// twoLayers: an outer MASQUE tunnel ending in a stack of its own, and inside it WireGuard
// (gool) or a second MASQUE (mim) carrying the phone's traffic.
func (s *Session) twoLayers() error {
	outerAcc, err := LoadAccount(filepath.Join(s.cfg.Accounts, "masque.json"))
	if err != nil {
		return err
	}
	addrs, err := accountAddrs(outerAcc)
	if err != nil {
		return err
	}
	var dns []netip.Addr
	for _, d := range s.cfg.DNS {
		if a, err := netip.ParseAddr(d); err == nil {
			dns = append(dns, a)
		}
	}
	// the outer tunnel carries whole inner packets: its own size is the network's
	outerStack, err := NewStack(addrs, 1280, dns)
	if err != nil {
		return err
	}
	outerDev := newStackDevice(outerStack)
	defer outerDev.Close()
	o, err := s.masqueOpts(s.cfg.H2)
	if err != nil {
		return err
	}
	if s.cfg.Transport == "mim" {
		// an inner QUIC handshake packet is 1200 bytes, 1228 with its headers; the outer
		// datagram that carries it needs a packet of about 1270. 1350 fits almost any path.
		o.PacketSize = 1350
	}
	upCh := make(chan bool, 4)
	outerErr := make(chan error, 1)
	go func() {
		outerErr <- s.keepMasque(s.ctx, outerAcc, peerList(s.cfg.Peers, outerAcc, 443), o, outerDev, "outer", func(b bool) {
			select {
			case upCh <- b:
			default:
			}
		})
	}()
	for {
		// wait for the outer tunnel
		select {
		case <-s.ctx.Done():
			return nil
		case err := <-outerErr:
			return err
		case b := <-upCh:
			if !b {
				continue
			}
		}
		innerCtx, cancel := context.WithCancel(s.ctx)
		innerDone := make(chan error, 1)
		go func() {
			if s.cfg.Transport == "gool" {
				acc, err := LoadAccount(filepath.Join(s.cfg.Accounts, s.cfg.WgAccount))
				if err != nil {
					innerDone <- err
					return
				}
				innerDone <- s.keepWG(innerCtx, acc, peerList(s.cfg.InnerPeers, acc, 2408), s.dev, outerStack, "inner")
			} else {
				acc, err := LoadAccount(filepath.Join(s.cfg.Accounts, "masque2.json"))
				if err != nil {
					innerDone <- err
					return
				}
				// the inner hop is HTTP/3 (QUIC over the outer tunnel's UDP): no TCP inside TCP
				io := MasqueOpts{SNI: s.cfg.SNI, QUICv2: s.cfg.QUICv2, Keepalive: time.Duration(s.cfg.Keepalive) * time.Second, Via: outerStack}
				innerDone <- s.keepMasque(innerCtx, acc, peerList(s.cfg.InnerPeers, acc, 443), io, s.dev, "inner", nil)
			}
		}()
		select {
		case <-s.ctx.Done():
			cancel()
			<-innerDone
			return nil
		case err := <-innerDone:
			cancel()
			if err != nil {
				return err
			}
		case b := <-upCh:
			if !b {
				logf("session: outer tunnel dropped; inner restarts with it")
				s.set(func(x *Status) { x.State = "reconnecting" })
			}
			cancel()
			<-innerDone
		case err := <-outerErr:
			cancel()
			<-innerDone
			return err
		}
	}
}

func rolePrefix(role string) string {
	if role == "main" {
		return ""
	}
	return role + " "
}

// tunnelUp records a hop that came up: the main or inner one makes the session ready.
func (s *Session) tunnelUp(role string, peer netip.AddrPort, detail string) {
	s.set(func(x *Status) {
		switch role {
		case "outer":
			s.outerDetail = detail
			x.Gateway = peer.String()
		case "inner":
			name := map[string]string{"gool": "Gool", "mim": "MASQUE in MASQUE"}[s.cfg.Transport]
			x.State, x.Inner, x.Error = "ready", peer.String(), ""
			x.Detail = name + " · " + s.outerDetail + " → " + detail
			x.Connects++
		default:
			x.State, x.Gateway, x.Error, x.Detail = "ready", peer.String(), "", detail
			x.Connects++
		}
	})
}

// peerErrors keeps why each gateway failed (once per gateway), for the app to show.
type peerErrors struct {
	seen  map[netip.AddrPort]bool
	lines []string
}

func (e *peerErrors) add(p netip.AddrPort, err error) {
	if e.seen == nil {
		e.seen = map[netip.AddrPort]bool{}
	}
	if e.seen[p] {
		return
	}
	e.seen[p] = true
	e.lines = append(e.lines, p.String()+": "+shortErr(err))
}

func (e peerErrors) String() string {
	if len(e.lines) == 0 {
		return "no gateway tried"
	}
	out := e.lines
	more := ""
	if len(out) > 3 {
		more = fmt.Sprintf(" (+%d more)", len(out)-3)
		out = out[:3]
	}
	return strings.Join(out, "; ") + more
}
