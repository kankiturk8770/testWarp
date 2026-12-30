package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/amnezia-vpn/amneziawg-go/conn"
	"golang.org/x/sys/unix"
)

// Config is what the app asks for, as JSON.
type Config struct {
	// "masque", "wg", "gool" (WireGuard inside MASQUE), "mim" (MASQUE inside MASQUE) or
	// "wiw" (WireGuard inside WireGuard, the classic Gool)
	Transport string `json:"transport"`
	// MASQUE over HTTP/2 (TCP 443) instead of HTTP/3; for gool and mim, their outer hop
	H2       bool   `json:"h2"`
	Accounts string `json:"accounts"`
	// the WireGuard account file in Accounts (a Zero Trust team's own, say); default wg.json
	WgAccount string `json:"wg_account,omitempty"`
	// the MASQUE account file in Accounts (a Zero Trust team's, team-<team>-masque.json); default masque.json
	MasqueAccount string `json:"masque_account,omitempty"`
	// gateways tried in order for the (outer) hop, and for the inner hop of gool / mim
	Peers      []string `json:"peers,omitempty"`
	InnerPeers []string `json:"inner_peers,omitempty"`
	SNI        string   `json:"sni,omitempty"`
	ECH        bool     `json:"ech,omitempty"`
	QUICv2     bool     `json:"quic_v2,omitempty"`
	Fragment   bool     `json:"fragment,omitempty"`
	FragSize   string   `json:"frag_size,omitempty"`
	FragDelay  string   `json:"frag_delay,omitempty"`
	// tcp (cut the ClientHello into segments), tls (into TLS records) or both
	FragMode string `json:"frag_mode,omitempty"`
	// also cut the API's and DoH's ClientHello
	FragAPI bool `json:"frag_api,omitempty"`
	// where the ECH keys come from (domain and DNS / DoH server)
	ECHFrom ECHOpts `json:"ech_from,omitempty"`
	// ECH for the API's calls too
	ECHAPI bool `json:"ech_api,omitempty"`
	// the TLS fingerprint (default Chrome)
	TLS *TLSPrint `json:"tls,omitempty"`
	// junk beside UDP tunnels: off, light, balanced, firewall, aggressive, gfw, or auto (each
	// level on each gateway, strongest first; the one that passes is remembered)
	Noize string `json:"noize,omitempty"`
	// how the core reaches the internet: v4 / v6 / both, and an upstream proxy (TCP only)
	IP    string `json:"ip,omitempty"`
	Proxy string `json:"proxy,omitempty"`
	// an HTTP proxy beside the SOCKS one (loopback address)
	HTTPProxy string `json:"http_proxy,omitempty"`
	// a Zero Trust team's client id in bytes 1..3 of WireGuard packets
	StampClientID bool `json:"stamp_client_id,omitempty"`
	// a real request through each tunnel before it counts as up (default on), where to, and
	// how long it may take; then one every Health seconds (0: 20, -1: never)
	Verify     *bool    `json:"verify,omitempty"`
	VerifyURLs []string `json:"verify_urls,omitempty"`
	VerifyWait int      `json:"verify_wait,omitempty"`
	Health     int      `json:"health,omitempty"`
	// seconds between rounds of retries once every gateway failed (grows up to 6×)
	Reconnect int `json:"reconnect,omitempty"`
	// where the traffic may leave Cloudflare
	Exit *ExitRule `json:"exit,omitempty"`
	// the exit's country chosen with a server of the user's own (every transport but wiw; ways.go)
	Helper *HelperCfg `json:"helper,omitempty"`
	// Gool's exit country through a public NAT64 gateway: nl, gb, fi, us, auto or off (nat64.go)
	NAT64 string `json:"nat64,omitempty"`
	// the UDP flow of HTTP/3 opens like a call: auto (default), stun or off
	Opener string `json:"opener,omitempty"`
	// start with what worked last time on this phone (default on)
	Remember *bool `json:"remember,omitempty"`
	// buffers: auto (default), low, normal, high
	Perf string `json:"perf,omitempty"`
	// the phone's DNS (UDP 53) answered by this DoH server through the tunnel
	DoH string `json:"doh,omitempty"`
	// destinations dropped in the tunnel (CIDRs)
	Block []string `json:"block,omitempty"`
	// names, addresses and ports that go by the phone's own line, or nowhere (route.go)
	Routes *Routes `json:"routes,omitempty"`
	// the Amnezia disguise for WireGuard; nil is plain
	AWG *AWG `json:"awg,omitempty"`
	// the phone's TUN; -1 serves only the SOCKS listener (tests)
	TunFd int    `json:"tun_fd"`
	MTU   int    `json:"mtu,omitempty"`
	Socks string `json:"socks,omitempty"`
	// the password (user name «kanki») asked for on that port: any app on the phone can reach it
	SocksPass string   `json:"socks_pass,omitempty"`
	DNS       []string `json:"dns,omitempty"`
	Keepalive int      `json:"keepalive,omitempty"`
	// seconds a gateway gets to answer before the next is tried
	PeerWait int `json:"peer_wait,omitempty"`
}

// Status is what the app reads every second.
type Status struct {
	State   string `json:"state"` // connecting, ready, reconnecting, failed, stopped
	Gateway string `json:"gateway,omitempty"`
	Inner   string `json:"inner,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Level   string `json:"level,omitempty"` // the junk level that passed
	Error   string `json:"error,omitempty"`
	// the error in Persian, short, for the screen
	ErrorFa string `json:"error_fa,omitempty"`
	// the error as a short English code (ErrCode), what the app's screen shows
	Code string `json:"code,omitempty"`
	// where the traffic leaves Cloudflare, from the last real request through the tunnel
	ExitIP   string `json:"exit_ip,omitempty"`
	Colo     string `json:"colo,omitempty"`
	Loc      string `json:"loc,omitempty"`
	Warp     string `json:"warp,omitempty"` // the trace's warp= (on, plus, off)
	RTT      int    `json:"rtt_ms,omitempty"`
	Checks   int    `json:"checks,omitempty"`
	Up       uint64 `json:"up"`
	Down     uint64 `json:"down"`
	Connects int    `json:"connects"`
	// where the SOCKS port is (Config.Socks may leave the number to us: port 0)
	Socks string `json:"socks,omitempty"`
	// bytes that went by the phone's own line, and destinations refused (Config.Routes)
	Side    uint64 `json:"side,omitempty"`
	Blocked uint64 `json:"blocked,omitempty"`
	// the account file Cloudflare refuses (its device is gone), when one is why it failed
	BadAccount string `json:"bad_account,omitempty"`
	V4         string `json:"v4,omitempty"`
	V6         string `json:"v6,omitempty"`
	// with a helper: what is being done (helper, handshake, moving), then how the packets go
	// (direct: the helper is off; helper: it carries them), and the Cloudflare site it reaches
	Stage string `json:"stage,omitempty"`
	// the way it went (move, whole; ways.go)
	Way        string `json:"way,omitempty"`
	Path       string `json:"path,omitempty"`
	HelperOn   bool   `json:"helper_on,omitempty"` // also for a few seconds after a move, until it is proven
	HelperColo string `json:"helper_colo,omitempty"`
	HelperLoc  string `json:"helper_loc,omitempty"`
	// the NAT64 gateway's country in use (Gool)
	NAT64 string `json:"nat64,omitempty"`
	// a session that failed: what was measured, and what it comes down to (why.go)
	Why *Why `json:"why,omitempty"`
}

// Session is one running tunnel.
type Session struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	free   chan struct{} // closed when the ports are let go

	// slept: the phone was asleep; ask: the inner hop has no answers, is the outer one alive?
	// mute: the outer hop is up and carries nothing
	slept, ask, mute pulse

	mu  sync.Mutex
	st  Status
	why Why

	tun   *tunDevice
	dev   Device
	stack *Stack
	socks net.Listener
	httpx net.Listener
	// what the outer hop of gool / mim is, for the status line
	outerDetail string
	// the outer hop's own end of its tunnel, and the largest packet that comes through it when that
	// is less than usual (0: usual)
	outerStack *Stack
	outerRoom  atomic.Int32
	// the user's own server that chooses the exit's country, or nil; the way being tried, and
	// whether another one waits behind it (ways.go). Written by run alone, under mu
	helper *helperPlan
	way    way
	more   bool
	// the phone's packets carry a Zero Trust team's account
	team bool
	// the NAT64 gateway Gool's inner tunnel goes through (set before each start of it), or none
	nat64 netip.Prefix
	// where the data of AWG and WG goes by the own line, when not to the gateway of the handshake (sites.go)
	line netip.AddrPort
}

func (s *Session) set(f func(*Status)) {
	s.mu.Lock()
	f(&s.st)
	s.mu.Unlock()
}

// Status returns a copy of the current status.
func (s *Session) Status() Status {
	s.mu.Lock()
	st, helper := s.st, s.helper
	if st.Why == nil && st.State == "connecting" && s.why.Tried > 0 {
		st.Why = s.why.sofar()
	}
	s.mu.Unlock()
	st.ErrorFa = Persian(st.Error)
	st.Code = CodeOf(st.Error)
	if helper != nil {
		if t := helper.place.Load(); t != nil {
			st.HelperColo, st.HelperLoc = t.Colo, t.Loc
		}
	}
	if s.tun != nil {
		st.Up, st.Down = s.tun.Up.Load(), s.tun.Down.Load()
		if r := s.tun.route; r != nil {
			st.Side, st.Blocked = r.carried.Load(), r.blocked.Load()
		}
	}
	return st
}

// Stop ends the session and waits (a little) for it to let go of everything.
func (s *Session) Stop() {
	s.cancel()
	<-s.free // the ports: at once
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
	jerr := json.Unmarshal(raw, &cfg)
	if jerr != nil && cfg.TunFd < 0 {
		// a config that is not JSON as a whole may still say which descriptor it hands over
		cfg.TunFd = tunFdOf(raw)
	}
	// The TUN descriptor is ours from here on, whatever happens (a half-broken config too):
	// closed on any failure below.
	tookFd := false
	if cfg.TunFd >= 0 {
		defer func() {
			if !tookFd {
				_ = unix.Close(cfg.TunFd)
			}
		}()
	}
	if jerr != nil {
		return nil, fmt.Errorf("config: %w", jerr)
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
	if cfg.MasqueAccount == "" {
		cfg.MasqueAccount = "masque.json"
	}
	if cfg.VerifyWait == 0 {
		cfg.VerifyWait = 10
	}
	if cfg.Health == 0 {
		cfg.Health = 20
	}
	if cfg.Reconnect == 0 {
		cfg.Reconnect = 2
	}
	if cfg.Verify == nil {
		cfg.Verify = ptr(true)
	}
	if cfg.Remember == nil {
		cfg.Remember = ptr(true)
	}
	SetPerf(cfg.Perf)
	apiO := APIOpts{Print: cfg.TLS, ECH: cfg.ECHAPI, From: cfg.ECHFrom}
	if cfg.FragAPI {
		if f, err := ParseFrag(cfg.FragSize, cfg.FragDelay, cfg.FragMode); err == nil {
			apiO.Frag = f
		}
	}
	if len(cfg.DNS) == 0 {
		cfg.DNS = []string{"1.1.1.1", "1.0.0.1"}
	}
	switch cfg.Transport {
	case "masque", "wg", "gool", "mim", "wiw":
	default:
		return nil, fmt.Errorf("unknown transport %q", cfg.Transport)
	}
	var helper *helperPlan
	if cfg.Helper != nil {
		if cfg.Transport == "wiw" {
			return nil, errors.New("helper config: not with WireGuard inside WireGuard")
		}
		var err error
		if helper, err = newHelperPlan(cfg.Helper, cfg.Accounts); err != nil {
			return nil, err
		}
	}
	n64, err := checkNAT64(cfg.NAT64)
	if err != nil {
		return nil, err
	}
	if cfg.NAT64 = n64; cfg.Transport != "gool" || helper != nil {
		cfg.NAT64 = "" // the outer tunnel has the helper's country already
	}
	var block []netip.Prefix
	for _, b := range cfg.Block {
		p, err := parsePrefix(b)
		if err != nil {
			return nil, fmt.Errorf("block %q: %w", b, err)
		}
		block = append(block, p)
	}
	// the account whose addresses the phone's traffic carries
	inner := map[string]string{"masque": cfg.MasqueAccount, "wg": cfg.WgAccount, "gool": cfg.WgAccount, "mim": "masque2.json", "wiw": "wg2.json"}[cfg.Transport]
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
	// how this session reaches the internet travels with its context (never a global another
	// caller could change under it)
	ctx, cancel := context.WithCancel(WithNet(context.Background(), Outbound{Proxy: cfg.Proxy, IP: cfg.IP}, apiO))
	s := &Session{cfg: cfg, ctx: ctx, cancel: cancel, done: make(chan struct{}), free: make(chan struct{}), helper: helper, team: acc.Team != ""}
	if helper != nil {
		logf("session: the exit's country comes from the user's config (%s, mode %s)", helper.h.Label(), helper.mode)
	}
	s.st = Status{State: "connecting", V4: acc.V4, V6: acc.V6}
	var dev Device
	if cfg.TunFd >= 0 {
		td, err := newTunDevice(cfg.TunFd, st, tunExtras{block: block, doh: cfg.DoH, routes: cfg.Routes, dns: cfg.DNS, ctx: ctx})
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
	s.stack = st
	if cfg.HTTPProxy != "" {
		ln, err := serveHTTPProxy(ctx, cfg.HTTPProxy, st)
		if err != nil {
			_ = dev.Close()
			cancel()
			return nil, fmt.Errorf("http proxy %s: %w", cfg.HTTPProxy, err)
		}
		s.httpx = ln
	}
	if cfg.Socks != "" {
		ln, err := serveSocks(ctx, cfg.Socks, cfg.SocksPass, st)
		if err != nil {
			if s.httpx != nil {
				_ = s.httpx.Close()
			}
			_ = dev.Close()
			cancel()
			return nil, fmt.Errorf("socks %s: %w", cfg.Socks, err)
		}
		s.socks = ln
		s.st.Socks = ln.Addr().String()
	}
	logf("session: %s%s, tunnel %s / %s, mtu %d, ip %s%s", cfg.Transport, map[bool]string{true: " over HTTP/2", false: ""}[cfg.H2 && cfg.Transport != "wg" && cfg.Transport != "wiw"], acc.V4, acc.V6, cfg.MTU,
		map[bool]string{true: cfg.IP, false: "both"}[cfg.IP != ""], map[bool]string{true: ", upstream proxy", false: ""}[cfg.Proxy != ""])
	// what the next session needs is let go the moment this one is told to end, and never waits for
	// its tunnels: the ports first, then the TUN
	let := func() {
		if s.socks != nil {
			_ = s.socks.Close()
		}
		if s.httpx != nil {
			_ = s.httpx.Close()
		}
	}
	context.AfterFunc(ctx, func() { let(); close(s.free); _ = dev.Close() })
	go s.noticeSleep(sleptSoFar)
	go func() {
		defer close(s.done)
		// whatever ends the session (a failure too) lets go of everything hung on its context
		defer s.cancel()
		err := s.run(dev)
		// asked before the device closes: that ends the session's context too, and until 0.21.1 the
		// reason of a failure was lost with it
		told := ctx.Err() != nil
		var why Why
		if err != nil && !told {
			why = s.explain(ctx, err)
		}
		let()
		_ = dev.Close()
		s.set(func(x *Status) {
			if err != nil && !told {
				x.State, x.Error, x.Why = "failed", err.Error(), &why
				logf("session: failed: %v", err)
				logf("cause: %s", why)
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

// tunFdOf reads "tun_fd" out of a config that does not parse as a whole, or -1.
func tunFdOf(raw []byte) int {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) == nil {
		var fd int
		if json.Unmarshal(m["tun_fd"], &fd) == nil && m["tun_fd"] != nil {
			return fd
		}
		return -1
	}
	s := string(raw)
	i := strings.Index(s, `"tun_fd"`)
	if i < 0 {
		return -1
	}
	rest := strings.TrimLeft(s[i+len(`"tun_fd"`):], " \t\r\n:")
	n := 0
	for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
		n++
	}
	fd, err := strconv.Atoi(rest[:n])
	if err != nil {
		return -1
	}
	return fd
}

// peerList turns the app's list into addresses; only when it gives none, the account's own
// gateway (a server the user pinned, or a list of their own, is never quietly swapped for it).
func peerList(ctx context.Context, given []string, acc *Account, port uint16) []netip.AddrPort {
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
	if acc != nil && len(out) == 0 {
		for _, e := range []string{acc.EndpointV4, acc.EndpointV6} {
			if ip, err := netip.ParseAddr(e); err == nil {
				add(netip.AddrPortFrom(ip, port))
			}
		}
	}
	return outboundOf(ctx).filter(out)
}

func (s *Session) masqueOpts(h2 bool) (MasqueOpts, error) {
	o := MasqueOpts{H2: h2, SNI: s.cfg.SNI, ECH: s.cfg.ECH, ECHFrom: s.cfg.ECHFrom, QUICv2: s.cfg.QUICv2,
		Noize: s.cfg.Noize, Print: s.cfg.TLS, Keepalive: time.Duration(s.cfg.Keepalive) * time.Second,
		Opener: s.cfg.Opener, Helper: s.helper}
	if s.cfg.Fragment && (h2 || s.helper != nil) {
		f, err := ParseFrag(s.cfg.FragSize, s.cfg.FragDelay, s.cfg.FragMode)
		if err != nil {
			return o, err
		}
		o.Frag = f
	}
	return o, nil
}

// accountFile is an account of this session by its file name.
func (s *Session) accountFile(name string) string { return filepath.Join(s.cfg.Accounts, name) }

// memKey names what is remembered for this session's kind of tunnel.
func (s *Session) memKey() string {
	k := s.cfg.Transport + map[bool]string{true: "/h2", false: ""}[s.cfg.H2]
	if s.helper == nil {
		return k
	}
	k = "country/" + k + map[bool]string{true: "/team", false: ""}[s.team]
	if s.cfg.Transport == "wg" {
		// what one config's server lets through says nothing of another's
		sum := sha256.Sum256([]byte(s.cfg.Helper.Config))
		k += "/" + hex.EncodeToString(sum[:4])
	}
	return k
}

// withMemory puts the gateway that worked last first (unless the user pinned their own).
func (s *Session) withMemory(peers []netip.AddrPort, inner bool) []netip.AddrPort {
	given := s.cfg.Peers
	if inner {
		given = s.cfg.InnerPeers
	}
	if !*s.cfg.Remember || len(given) == 1 {
		return peers // one gateway asked for: that one only
	}
	last := loadMemory(s.cfg.Accounts).Last[s.memKey()]
	if inner {
		return s.lastFirst(peers, last.Inner)
	}
	return s.lastFirst(peers, last.Gateway)
}

// lastFirst puts gateway last (none, when it is empty) in front of peers.
func (s *Session) lastFirst(peers []netip.AddrPort, last string) []netip.AddrPort {
	ap, err := netip.ParseAddrPort(last)
	if err != nil || !outboundOf(s.ctx).allows(ap.Addr()) {
		return peers
	}
	out := []netip.AddrPort{ap}
	for _, p := range peers {
		if p != ap {
			out = append(out, p)
		}
	}
	logf("session: starting with the gateway that worked last (%s)", ap)
	return out
}

func (s *Session) run(dev Device) error {
	if s.helper != nil {
		return s.runWays(dev)
	}
	switch s.cfg.Transport {
	case "masque":
		return s.mainMasque(dev, s.cfg.H2)
	case "wg":
		return s.mainWG(dev)
	}
	l, err := s.layers()
	if err != nil {
		return err
	}
	return s.twoLayers(l)
}

// mainWG is one WireGuard tunnel that carries the phone's packets itself.
func (s *Session) mainWG(dev Device) error {
	acc, err := s.account(s.cfg.WgAccount)
	if err != nil {
		return err
	}
	return s.keepWG(s.ctx, acc, s.withMemory(peerList(s.ctx, s.cfg.Peers, acc, 2408), false), dev, nil, "main", nil)
}

// mainMasque is one MASQUE tunnel that carries the phone's packets itself.
func (s *Session) mainMasque(dev Device, h2 bool) error {
	acc, err := s.account(s.cfg.MasqueAccount)
	if err != nil {
		return err
	}
	o, err := s.masqueOpts(h2)
	if err != nil {
		return err
	}
	peers := s.withMemory(peerList(s.ctx, s.cfg.Peers, acc, 443), false)
	return s.keepMasque(s.ctx, acc, s.few(peers), o, dev, "main", nil)
}

// account loads one of the session's accounts by its file name.
func (s *Session) account(name string) (*Account, error) { return LoadAccount(s.accountFile(name)) }

// hopBudget bounds the whole check of a new hop (every URL together), hopTry one URL: a gateway
// that brings the tunnel up but carries no traffic is dropped in hopBudget, not URLs × VerifyWait.
var (
	hopBudget = 6 * time.Second
	hopTry    = 4 * time.Second
)

// hopTrace is hopReady's real request: every URL within hopBudget, each at most hopTry (or
// verifyWait seconds when that is shorter).
func hopTrace(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), urls []string, verifyWait int) (*Trace, error) {
	try := hopTry
	if w := time.Duration(verifyWait) * time.Second; w > 0 && w < try {
		try = w
	}
	cctx, cancel := context.WithTimeout(ctx, hopBudget)
	defer cancel()
	return traceVia(cctx, dial, urls, try)
}

// hopReady checks a hop that just came up with a real request through the tunnel (main and
// inner hops; the outer one is checked by its inner). False means: drop it, next gateway.
func (s *Session) hopReady(ctx context.Context, role string) (*Trace, error) {
	if role == "outer" || !*s.cfg.Verify {
		return nil, nil
	}
	t, err := hopTrace(ctx, s.stack.DialContext, s.cfg.VerifyURLs, s.cfg.VerifyWait)
	if err != nil {
		return nil, fmt.Errorf("no answer through the tunnel: %s", shortErr(err))
	}
	if !s.cfg.Exit.ok(t) {
		return t, fmt.Errorf("%w: %s %s", errExit, t.Colo, t.Loc)
	}
	return t, nil
}

// kick ends a hop: why, and whether its gateway is still a good one to try first.
type kick struct {
	why  string
	same bool
}

// watch makes a real request through the tunnel every Health seconds; two misses in a row,
// or an exit somewhere not allowed, end the hop (end) so the next gateway is tried while
// the phone's VPN stays on. The gateway itself is asked for a sign of life (ping) as soon as the
// phone wakes up, and an outer hop's whenever its inner hop gets no answers.
func (s *Session) watch(ctx context.Context, role string, ping func(context.Context) error, end func(kick)) {
	slept := s.slept.C()
	var ask, mute <-chan struct{}
	if role == "outer" {
		ask, mute = s.ask.C(), s.mute.C()
	}
	var tick <-chan time.Time
	every := time.Duration(s.cfg.Health) * time.Second
	if role != "outer" && *s.cfg.Verify && s.cfg.Health >= 0 {
		t := time.NewTicker(every)
		defer t.Stop()
		tick = t.C
	}
	quiet := s.newQuiet(role)
	defer quiet.stop()
	upAt := time.Now()
	misses := 0
	for {
		why := ""
		select {
		case <-ctx.Done():
			return
		case <-slept:
			slept, why = s.slept.C(), "is silent after the phone slept"
		case <-ask:
			ask, why = s.ask.C(), "is silent"
		case <-mute:
			end(kick{why: "carries nothing"})
			return
		case <-quiet.look():
			if !quiet.long() {
				continue
			}
			why = "is silent to the phone"
			if role == "inner" {
				s.ask.fire() // or is it the tunnel under it?
			}
		case <-tick:
		}
		if why != "" {
			if !alive(ctx, ping) {
				// a gateway that worked for a while is where to go back to
				end(kick{why, time.Since(upAt) > flowShort})
				return
			}
			continue
		}
		t, err := traceVia(ctx, s.stack.DialContext, s.cfg.VerifyURLs, time.Duration(s.cfg.VerifyWait)*time.Second)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			misses++
			logf("%shealth: no answer (%d): %s", rolePrefix(role), misses, shortErr(err))
			if role == "inner" {
				s.ask.fire()
			}
			if misses >= 2 {
				end(kick{why: "stopped answering"})
				return
			}
			continue
		}
		misses = 0
		s.noteTrace(t)
		if !s.cfg.Exit.ok(t) {
			end(kick{why: fmt.Sprintf("exit moved to %s %s", t.Colo, t.Loc)})
			return
		}
	}
}

func (s *Session) noteTrace(t *Trace) {
	if t == nil {
		return
	}
	s.set(func(x *Status) {
		x.ExitIP, x.Colo, x.Loc, x.Warp, x.RTT = t.IP, t.Colo, t.Loc, t.Warp, t.RTT
		x.Checks++
	})
}

// keepMasque connects to the first gateway that answers (each with the junk levels of the
// ladder, strongest first) and keeps the tunnel up, moving to the next gateway when one
// stops answering. It returns when none of them answers (before the first connect), or when
// ctx ends. role is "main", "outer" or "inner" (of a two-layer tunnel); up, when set, is told
// every time the tunnel comes up or drops.
func (s *Session) keepMasque(ctx context.Context, acc *Account, peers []netip.AddrPort, o MasqueOpts, dev Device, role string, up func(bool)) error {
	label := rolePrefix(role)
	if len(peers) == 0 {
		return errors.New("no MASQUE gateway to try")
	}
	kind := "HTTP/3"
	if o.H2 {
		kind = "HTTP/2"
	}
	ladder := []string{o.Noize}
	if !o.H2 && o.Via == nil && o.Helper == nil {
		ladder = noizeLadder(o.Noize)
	}
	if o.Helper != nil {
		defer o.Helper.Release()
		label += "(own country) "
	}
	flow := s.newFlowPick(acc, o)
	connected := false
	start := 0
	failRounds := 0
	shortMoves, movedWell := 0, false // of tunnels handed over to the own line
	shortLives := 0                   // in a row, of tunnels that dropped soon after they came up
	enough := 6                       // connections that did not follow to the own line
	if s.more {
		enough = 3 // another way waits
	}
	wait := time.Duration(s.cfg.PeerWait) * time.Second
	for ctx.Err() == nil {
		var t *masqueTunnel
		var peer netip.AddrPort
		var level string
		var trace *Trace
		var live liveHop
		var errs peerErrors
		var stop error // an error no other gateway changes
		noMoves := 0
		mem := loadMemory(s.cfg.Accounts)
		tries := len(peers)
		if o.Helper != nil && o.Helper.mode != helperAll {
			tries = max(tries, enough) // the same gateway may do better on the next connection
		}
	search:
		for i := 0; i < tries && ctx.Err() == nil; i++ {
			peer = peers[(start+i)%len(peers)]
			steps := ladder
			if lv, ok := mem.Levels[levelKey("masque/"+kind, peer.String())]; ok && len(ladder) > 1 {
				steps = append([]string{lv.Level}, without(ladder, lv.Level)...)
			}
			for j, lv := range steps {
				oo := flow.next(o)
				oo.Noize = lv
				w := s.innerWait(wait, role, connected, failRounds)
				if j > 0 {
					w = max(wait/2, 3*time.Second)
				}
				logf("%smasque %s: trying %s%s", label, kind, peer, levelNote(lv, len(steps)))
				s.asks(role, peer)
				asked := time.Now()
				tt, err := dialMasque(ctx, acc, peer, oo, w)
				if err == nil && tt.moved == nil {
					s.shookHands(peer, time.Since(asked))
				}
				if err != nil {
					if ctx.Err() != nil {
						break search
					}
					if role == "inner" {
						s.ask.fire() // or is it the tunnel under it?
					}
					errs.add(peer, err)
					logf("%smasque %s: %s: %s", label, kind, peer, shortErr(err))
					s.noteRefused(err)
					if errors.Is(err, errHelper) || (o.Helper != nil && errors.Is(err, errUnknownDevice)) {
						stop = err
						break search
					}
					if errors.Is(err, errNoMove) || errors.Is(err, errBootLost) {
						stop = err
						if noMoves++; errors.Is(err, errLineMute) {
							noMoves++ // one more gateway at most, and never the same again
							if i+1 >= len(peers) {
								break search
							}
						}
						if noMoves >= enough {
							break search
						}
					}
					if errors.Is(err, errWrongKey) || errors.Is(err, errUnknownDevice) {
						break // no level changes that
					}
					continue
				}
				// a real request through it before it counts
				tctx, tcancel := context.WithCancel(ctx)
				done := make(chan error, 1)
				go func() { done <- pumpMasque(tctx, dev, tt) }()
				// a tunnel that moved is told of once it is checked: what fits it decides how the
				// inner one is made
				told := up != nil && tt.path != "direct"
				if role == "outer" && tt.path != "direct" {
					s.outerRoom.Store(0)
				}
				if told {
					up(true)
				}
				var tr *Trace
				if tt.path == "direct" {
					tr, err = s.movedReady(ctx, role, acc, o.Helper, tt)
				} else {
					tr, err = s.hopReady(ctx, role)
				}
				if err != nil {
					tcancel()
					<-done
					tt.Close()
					if told {
						up(false)
					}
					if ctx.Err() != nil {
						break search
					}
					if role == "inner" {
						s.ask.fire()
					}
					errs.add(peer, err)
					logf("%smasque %s: %s: %s", label, kind, peer, err)
					if errors.Is(err, errNoMove) {
						noMoves++
						stop = err
						if o.Helper.mode == helperAuto && noMoves >= autoMoves {
							logf("handoff: the config carries the whole tunnel instead")
							o.Helper.whole = true
							i-- // the same gateway again, that way
							break
						}
						if noMoves >= enough {
							break search
						}
					}
					if errors.Is(err, errExit) {
						break
					}
					continue
				}
				if tt.path == "direct" {
					o.Helper.settled(tt)
				}
				if up != nil && !told {
					up(true)
				}
				t, level, trace = tt, lv, tr
				start = (start + i) % len(peers)
				live = liveHop{cancel: tcancel, done: done}
				flow.won(oo)
				break search
			}
		}
		if ctx.Err() != nil {
			if t != nil {
				live.cancel()
				t.Close()
			}
			return nil
		}
		if t == nil {
			failRounds++
			if o.Helper != nil {
				o.Helper.Release()
			}
			if !connected {
				if stop != nil {
					return stop
				}
				if role == "inner" && failRounds == 1 && !s.more {
					continue // that was the quick round: once more with the whole wait
				}
				return fmt.Errorf("no MASQUE gateway answered: %s", errs)
			}
			why := errs.String()
			if stop != nil {
				why = stop.Error()
			}
			s.set(func(x *Status) { x.State, x.Error = "reconnecting", why })
			if !waitCtx(ctx, time.Duration(min(failRounds, 6)*s.cfg.Reconnect)*time.Second) {
				return nil
			}
			continue
		}
		failRounds = 0
		connected = true
		logf("%smasque %s: tunnel up via %s%s", label, kind, peer, levelNote(level, len(ladder)))
		if len(ladder) > 1 {
			updateMemory(s.cfg.Accounts, func(m *memory) {
				m.Levels[levelKey("masque/"+kind, peer.String())] = memLevel{level, time.Now().Unix()}
			})
		}
		shown, detail := peer, "MASQUE "+kind
		if t.peer.IsValid() {
			shown, detail = t.peer, t.detail
		}
		if o.Helper != nil {
			s.set(func(x *Status) {
				x.Path, x.Stage, x.HelperOn = t.path, "", true // until its old way is let go (linger)
				if t.moved != nil && t.moved.half {
					x.Path = "both"
				}
			})
		}
		s.tunnelUp(role, shown, detail, level, trace)
		upAt := time.Now()
		kicked := make(chan kick, 1)
		wctx, wcancel := context.WithCancel(ctx)
		go s.watch(wctx, role, t.ping, func(k kick) {
			kicked <- k
			live.cancel()
		})
		err := <-live.done
		wcancel()
		live.cancel()
		t.Close()
		if up != nil {
			up(false)
		}
		if ctx.Err() != nil {
			return nil
		}
		next := false
		select {
		case k := <-kicked:
			logf("%smasque %s: %s %s; %s", label, kind, peer, k.why, map[bool]string{true: "again", false: "next gateway"}[k.same])
			next = !k.same
		default:
			logf("%smasque %s: tunnel via %s dropped: %s", label, kind, peer, shortErr(errOr(err, "closed")))
		}
		short := time.Since(upAt) < flowShort
		if !short {
			shortLives = 0
		} else {
			flow.lost()
			if shortLives++; shortLives >= 2 && !next {
				logf("%smasque %s: tunnels via %s keep ending soon; next gateway", label, kind, peer)
				next = true
			}
		}
		if next {
			start++
			shortLives = 0
		}
		if t.path == "direct" {
			if !short {
				shortMoves, movedWell = 0, true
			} else if shortMoves++; shortMoves >= 2 {
				if o.Helper.mode == helperAuto {
					logf("handoff: tunnels that moved do not live; the config carries the whole tunnel instead")
					o.Helper.whole = true
				} else if !movedWell {
					return fmt.Errorf("%w: it went silent soon after, twice", errNoMove)
				}
			}
		}
		if role != "outer" {
			s.set(func(x *Status) { x.State = "reconnecting" })
		}
	}
	return nil
}

// innerWait is how long a gateway gets. The inner hop of a two-layer tunnel first goes round its
// gateways quickly: inside a tunnel that is up, one that works answers at once, and 0.20.1 spent
// some 20 s on those that do not.
func (s *Session) innerWait(wait time.Duration, role string, connected bool, rounds int) time.Duration {
	if role == "inner" && !connected && rounds == 0 {
		return min(wait, 3500*time.Millisecond)
	}
	return wait
}

// liveHop is the running pump of the hop that just passed its check.
type liveHop struct {
	cancel context.CancelFunc
	done   chan error
}

func levelNote(lv string, steps int) string {
	if steps <= 1 && (lv == "" || lv == "off") {
		return ""
	}
	if lv == "" {
		lv = "off"
	}
	return " (junk " + lv + ")"
}

func without(list []string, x string) []string {
	var out []string
	for _, v := range list {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

func errOr(err error, s string) error {
	if err == nil {
		return errors.New(s)
	}
	return err
}

// pumpMasque moves packets both ways until the session or the tunnel ends.
func pumpMasque(ctx context.Context, dev Device, t *masqueTunnel) error {
	// a write waits while the network takes nothing: the tunnel ends with ctx, and the write with it
	defer context.AfterFunc(ctx, t.Close)()
	errc := make(chan error, 1)
	if t.early != nil {
		go func() {
			select {
			case p := <-t.early:
				_ = dev.In(p)
			case <-ctx.Done():
			}
		}()
	}
	go func() {
		for {
			p, err := t.ip.ReadPacketZeroCopy(true)
			if err != nil {
				errc <- err
				return
			}
			if q := t.sizes.Load(); q != nil && q.take(p) {
				continue
			}
			if r := t.room.Load(); r > 0 {
				clampMSS(p, int(r))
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
			if r := t.room.Load(); r > 0 {
				clampMSS(p.Data, int(r))
				if no := tooBig(p.Data, int(r)); no != nil {
					p.Free()
					_ = dev.In(no)
					continue
				}
			}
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
// it up; a tunnel whose handshake goes stale, or that stops carrying requests, is moved to
// the next gateway. via is the stack of an outer tunnel (Gool, WiW) or nil; up as keepMasque.
func (s *Session) keepWG(ctx context.Context, acc *Account, peers []netip.AddrPort, dev Device, via *Stack, role string, up func(bool)) error {
	label := rolePrefix(role)
	if len(peers) == 0 {
		return errors.New("no WireGuard gateway to try")
	}
	profiles := wgProfiles(s.cfg.AWG, s.cfg.Noize)
	level := "wg" // what its disguise levels are remembered under
	if via != nil {
		// nobody looks inside another tunnel: no disguise there, one attempt per gateway
		profiles = []wgProfile{{name: "plain"}}
	}
	// the handshake goes through the user's config, and the data too unless it can leave it (configwg.go)
	helped := s.helper != nil && via == nil
	leave := helped && s.helper.mode != helperAll
	noMoves, shortMoves := 0, 0
	shake := ctx // of the first round
	if helped {
		// the user's choice of Amnezia, and no other junk of ours: nobody on the way sees it as such
		profiles, level = wgProfiles(s.cfg.AWG, ""), "wg/config"
		if last := loadMemory(s.cfg.Accounts).Last[s.memKey()]; s.helper.mode == helperAuto && last.Level == wayWhole && time.Since(time.Unix(last.At, 0)) < wayFresh {
			logf("wireguard: it did not leave this config the last time; all of it goes through it")
			leave = false
		}
		var end context.CancelCauseFunc
		shake, end = context.WithCancelCause(ctx)
		asked := make(chan struct{})
		go func(ctx context.Context) {
			defer close(asked)
			switch err := carriesUDP(ctx, s.helper.h); {
			case errors.Is(err, errNoUDP):
				end(err)
			case err == nil:
				s.found(func(w *Why) { w.ConfigUDP = "yes" })
			}
		}(shake)
		defer func() { end(nil); <-asked }()
	}
	// where the data goes by the own line, when not to the gateway of the handshake; and the Cloudflare site both
	// are at (sites.go)
	given, lines, met := peers, map[netip.AddrPort]netip.AddrPort{}, map[netip.AddrPort]string{}
	looked := false // for such sites, since it last lived
	if last := loadMemory(s.cfg.Accounts).Last[s.memKey()]; leave && last.Line != "" && peers[0].String() == last.Gateway {
		if ap, err := netip.ParseAddrPort(last.Line); err == nil {
			lines[peers[0]] = ap
		}
	}
	// the device's id in every packet from the handshake on, unless the gateways do not answer to that
	hasID, idWorks := leave && acc.ClientIDBytes() != nil && !s.cfg.StampClientID, false
	idKey := levelKey("wg/id", map[bool]string{true: "team", false: "personal"}[s.team])
	withID := hasID
	if lv, ok := loadMemory(s.cfg.Accounts).Levels[idKey]; ok && time.Since(time.Unix(lv.At, 0)) < wayFresh {
		withID = false
	}
	// settle ends the attempts to leave the config: the data goes through it (true), or the session fails.
	settle := func() bool {
		if s.helper.mode != helperAuto {
			return false
		}
		logf("wireguard: it works only through the config, which stays on")
		leave, peers = false, given
		clear(lines)
		clear(met)
		return true
	}
	room := func() int { // of the phone's packets inside another tunnel; 0: no limit
		r := int(s.outerRoom.Load())
		switch {
		case role != "inner":
			return 0
		case r > 0 && s.nat64.IsValid():
			return (r - (wholeRoom - nat64Room)) &^ 15
		case r > 0:
			return insideWG(r)
		case s.nat64.IsValid():
			return nat64Room
		}
		return 0
	}
	connected := false
	start := 0
	failRounds := 0
	wait := time.Duration(s.cfg.PeerWait) * time.Second
rounds:
	for ctx.Err() == nil {
		var stays error
		var w *wgTunnel
		var cb *configBind
		var peer netip.AddrPort
		var trace *Trace
		var errs peerErrors
		mem := loadMemory(s.cfg.Accounts)
	search:
		for i := 0; i < len(peers); i++ {
			peer = peers[(start+i)%len(peers)]
			steps := profiles
			// (Amnezia was asked for: that a gateway once took only plain WireGuard is no reason to start with that)
			if lv, ok := mem.Levels[levelKey(level, peer.String())]; ok && len(profiles) > 1 && (!helped || lv.Level != "plain") {
				steps = orderProfiles(profiles, lv.Level)
			}
			if withID && leave {
				steps = withIDs(steps, idWorks)
			}
			idDeaf := false
			line, other := peer, netip.AddrPort{}
			if l := lines[peer]; l.IsValid() && l != peer && leave {
				line, other = l, l
			}
			for _, prof := range steps {
				if ctx.Err() != nil {
					return nil
				}
				prof.room = room()
				logf("%swireguard: trying %s (%s)%s", label, peer, prof.name, viaNote(other, prof.id))
				s.asks(role, peer)
				s.found(func(w *Why) { w.Met = met[peer] })
				asked := time.Now()
				var bind conn.Bind
				to := peer
				if via != nil {
					if s.nat64.IsValid() && peer.Addr().Is4() {
						to = netip.AddrPortFrom(embed64(s.nat64, peer.Addr()), peer.Port())
					}
					bind = &stackBind{st: via, v6: to.Addr().Is6()}
				}
				hctx, patience := ctx, s.innerWait(wait, role, connected, failRounds)
				if helped {
					s.helper.note("helper")
					var err error
					if cb, err = dialConfigBind(ctx, s.helper.h, peer, line); err != nil {
						if ctx.Err() != nil {
							return nil
						}
						logf("wireguard: %s", shortErr(err))
						if !connected {
							return err // the config's own fault: no gateway changes that
						}
						errs.add(peer, err)
						break search
					}
					s.helper.note("handshake")
					took := max(1, int(time.Since(asked).Milliseconds()))
					s.found(func(w *Why) { w.ConfigMS = took })
					asked = time.Now()
					bind, prof.room, to = cb, cb.room, line
					if !connected {
						hctx, patience = shake, min(patience, configWait)
					}
					if prof.id {
						patience = min(patience, idWait)
					}
				}
				ww, err := startWG(hctx, acc, to, prof, dev, bind, s.cfg.MTU, s.cfg.Keepalive, patience, prof.id || s.cfg.StampClientID)
				if err != nil {
					if cb != nil {
						cb.end()
					}
					if ctx.Err() != nil {
						return nil
					}
					if hctx.Err() != nil {
						err := context.Cause(hctx)
						logf("wireguard: %s", err)
						return err
					}
					if role == "inner" {
						s.ask.fire() // or is it the tunnel under it?
					}
					errs.add(peer, err)
					logf("%swireguard: %s", label, shortErr(err))
					idDeaf = prof.id
					continue
				}
				s.shookHands(peer, time.Since(asked))
				switch {
				case prof.id:
					idWorks = true
				case idDeaf && !idWorks:
					logf("wireguard: the gateway answers no handshake with the device's id in it")
					withID = false
					updateMemory(s.cfg.Accounts, func(m *memory) { m.Levels[idKey] = memLevel{"none", time.Now().Unix()} })
				}
				if hasID {
					s.found(func(w *Why) { w.WithID = map[bool]string{true: "yes", false: "no"}[prof.id] })
				}
				if up != nil {
					up(true)
				}
				ww.config = cb
				var tr *Trace
				if cb != nil && leave {
					cb.peer.Store(ww.peer)
					tr, err = s.leaveConfig(ctx, ww, cb)
				} else {
					if cb != nil {
						cb.peer.Store(ww.peer)
					}
					tr, err = s.wgReady(ctx, role, acc, ww)
				}
				if err != nil {
					ww.Close()
					if up != nil {
						up(false)
					}
					if ctx.Err() != nil {
						return nil
					}
					errs.add(peer, err)
					logf("%swireguard: %s: %s", label, peer, err)
					if errors.Is(err, errNoMove) {
						stays = err
						s.lineReaches(ctx, acc, line)
						if ctx.Err() != nil {
							return nil
						}
						noMoves++
						if !looked {
							looked = true
							tried := peer
							if other.IsValid() {
								tried = netip.AddrPort{} // (neither of the two was tried both ways)
							}
							pairs := s.commonSites(ctx, acc, given, prof, tried)
							if ctx.Err() != nil {
								return nil
							}
							clear(lines)
							clear(met)
							peers = given
							if len(pairs) > 0 {
								peers = nil
								for _, p := range pairs {
									peers = append(peers, p.gw)
									lines[p.gw], met[p.gw] = p.line, p.site
								}
								start = 0
								continue rounds
							}
							if !connected || s.helper.mode == helperAuto {
								break search
							}
						}
						break
					}
					if role == "inner" {
						s.ask.fire()
						if r := s.outerRoom.Load(); r > 0 && smaller(int(r)) < int(r) {
							s.outerRoom.Store(int32(smaller(int(r))))
							logf("session: smaller packets from now on: large ones may not come through the outer tunnel")
						}
						break // it shook hands: another disguise changes nothing in there
					}
					if errors.Is(err, errExit) {
						break
					}
					continue
				}
				w, trace = ww, tr
				start = (start + i) % len(peers)
				break search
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
			if !connected && role == "inner" && failRounds == 1 && !s.more {
				continue // that was the quick round: once more with the whole wait
			}
			// (a tunnel that did live on the own line gets more patience, but not for ever; none where the config
			// may carry it instead)
			if stays != nil && (!connected || noMoves >= 4 || s.helper.mode == helperAuto) {
				if !settle() {
					return stays
				}
				start, failRounds = 0, 0
				continue
			}
			if !connected {
				return fmt.Errorf("no WireGuard gateway answered: %s", errs)
			}
			s.set(func(x *Status) { x.State, x.Error = "reconnecting", errs.String() })
			if !waitCtx(ctx, time.Duration(min(failRounds, 6)*s.cfg.Reconnect)*time.Second) {
				return nil
			}
			continue
		}
		failRounds = 0
		connected = true
		detail := wgProfileDetail(w.name)
		logf("%swireguard: handshake with %s (%s)", label, peer, detail)
		if len(profiles) > 1 {
			updateMemory(s.cfg.Accounts, func(m *memory) {
				m.Levels[levelKey(level, peer.String())] = memLevel{w.name, time.Now().Unix()}
			})
		}
		apart := cb != nil && cb.apart.Load()
		if cb != nil {
			s.set(func(x *Status) {
				x.Path, x.Way = "helper", wayWhole
				if apart {
					x.Path, x.Way = "direct", wayMove
				}
				x.Stage, x.HelperOn = "", true
			})
		}
		s.mu.Lock()
		s.line = lines[peer] // (none: where the handshake was)
		s.mu.Unlock()
		s.tunnelUp(role, peer, detail, w.name, trace)
		if apart {
			noMoves, looked = 0, false
			go cb.rest(s.helper.path)
		}
		upAt := time.Now()
		kicked := make(chan kick, 1)
		wctx, wcancel := context.WithCancel(ctx)
		go s.watch(wctx, role, w.ping, func(k kick) {
			select {
			case kicked <- k:
			default:
			}
		})
		// WireGuard rekeys every two minutes; three minutes without a fresh handshake, and no
		// answer to one asked for now (a phone that slept has an old one too), means the gateway
		// is gone.
		var reason kick
	live:
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				break live
			case r := <-kicked:
				reason = r
				break live
			case <-time.After(5 * time.Second):
			}
			if lastHandshake(w.dev) > wgStale {
				if role == "inner" {
					s.ask.fire()
				}
				if !alive(ctx, w.ping) {
					reason = kick{why: "stopped answering"}
					break
				}
			}
		}
		wcancel()
		w.Close()
		if up != nil {
			up(false)
		}
		if ctx.Err() != nil {
			return nil
		}
		logf("%swireguard: %s %s; %s", label, peer, reason.why, map[bool]string{true: "again", false: "next gateway"}[reason.same])
		if apart {
			if time.Since(upAt) >= flowShort {
				shortMoves = -1 // it does live there
			} else if shortMoves >= 0 {
				if shortMoves++; shortMoves >= 2 {
					logf("wireguard: tunnels that left the config do not live")
					if s.helper.mode != helperAuto {
						return fmt.Errorf("%w: it went silent soon after, twice", errNoMove)
					}
					leave = false
				}
			}
		}
		if !reason.same {
			start++
		}
		if role != "outer" {
			s.set(func(x *Status) { x.State = "reconnecting" })
		}
	}
	return nil
}

// wgStale: a handshake older than this has no keys left.
var wgStale = 180 * time.Second

// orderProfiles puts the remembered profile first.
func orderProfiles(ps []wgProfile, first string) []wgProfile {
	var out []wgProfile
	for _, p := range ps {
		if p.name == first {
			out = append(out, p)
		}
	}
	for _, p := range ps {
		if p.name != first {
			out = append(out, p)
		}
	}
	return out
}

// layers says what the two tunnels of a two-layer session are.
type layers struct {
	outerWG  bool // else MASQUE
	outerAcc *Account
	outer    []netip.AddrPort
	outerOpt MasqueOpts
	// the inner one: "wg", "h3" or "h2", tried in this order until one connects
	kinds    []string
	innerAcc *Account
	inner    func() []netip.AddrPort // asked at each start: the one that worked last leads
}

// layers of gool, mim and wiw: an outer tunnel (MASQUE for gool and mim, WireGuard for wiw) and
// inside it WireGuard (gool, wiw) or a second MASQUE (mim) carrying the phone's traffic.
func (s *Session) layers() (l layers, err error) {
	outer, inner, innerPort := s.cfg.MasqueAccount, s.cfg.WgAccount, uint16(2408)
	l.kinds = []string{"wg"}
	outerPort := uint16(443)
	switch s.cfg.Transport {
	case "wiw":
		l.outerWG, outer, outerPort, inner = true, s.cfg.WgAccount, 2408, "wg2.json"
	case "mim":
		l.kinds, inner, innerPort = []string{"h3"}, "masque2.json", 443
	}
	if l.outerAcc, err = s.account(outer); err != nil {
		return l, err
	}
	if l.innerAcc, err = s.account(inner); err != nil {
		return l, err
	}
	if !l.outerWG {
		h2 := s.cfg.H2
		if s.helper != nil {
			h2 = s.helper.mode == helperAll
		}
		if l.outerOpt, err = s.masqueOpts(h2); err != nil {
			return l, err
		}
	}
	l.outer = s.withMemory(peerList(s.ctx, s.cfg.Peers, l.outerAcc, outerPort), false)
	l.inner = func() []netip.AddrPort {
		return s.withMemory(peerList(s.ctx, s.cfg.InnerPeers, l.innerAcc, innerPort), true)
	}
	return l, nil
}

// twoLayers runs an outer tunnel that ends in a stack of its own, and inside it the one that carries
// the phone's traffic.
func (s *Session) twoLayers(l layers) error {
	addrs, err := accountAddrs(l.outerAcc)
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
	s.outerStack = outerStack
	// the outer hop lives on a context of its own: whatever way this function returns (the inner
	// hop failing included), the outer tunnel ends with it and never keeps running unseen
	// and it outlives the session's by a moment: an inner tunnel that ends without a goodbye stays open at
	// the gateway, in the way of its device's next one
	outerCtx, outerCancel := context.WithCancel(context.WithoutCancel(s.ctx))
	defer outerCancel()
	// the outer hop's latest state, one slot: a newer up or down replaces an older one still
	// waiting, so the last change is never dropped
	upCh := make(chan bool, 1)
	upFn := func(b bool) {
		for {
			select {
			case upCh <- b:
				return
			default:
			}
			select {
			case <-upCh:
			default:
			}
		}
	}
	outerErr := make(chan error, 1)
	outerDone := make(chan struct{})
	go func() {
		defer close(outerDone)
		if l.outerWG {
			outerErr <- s.keepWG(outerCtx, l.outerAcc, l.outer, outerDev, nil, "outer", upFn)
			return
		}
		o := l.outerOpt
		if l.kinds[0] == "h3" {
			// an inner QUIC handshake packet is 1200 bytes, 1228 with its headers; the outer
			// datagram that carries it needs a packet of about 1270. 1350 fits almost any path.
			o.PacketSize = 1350
		}
		outerErr <- s.keepMasque(outerCtx, l.outerAcc, l.outer, o, outerDev, "outer", upFn)
	}()
	// whatever way this returns, the outer hop is stopped first and waited for
	inside := false
	defer func() {
		if inside {
			time.Sleep(goodbyeWait)
		}
		outerCancel()
		select {
		case <-outerDone:
		case <-time.After(4 * time.Second):
		}
	}()
	outerUp, mutes := false, 0
	for {
		// wait for the outer tunnel
		for !outerUp {
			select {
			case <-s.ctx.Done():
				return nil
			case err := <-outerErr:
				return err
			case outerUp = <-upCh:
			}
		}
		if s.cfg.NAT64 != "" {
			p, cc, mute, err := s.nat64Now(outerStack)
			switch {
			case mute && mutes < muteMost && s.ctx.Err() == nil:
				mutes++
				logf("nat64: no answer from anywhere: the outer tunnel carries nothing")
				outerUp = false
				s.mute.fire()
				continue
			case mute && s.ctx.Err() == nil:
				return fmt.Errorf("no answer through the tunnel: the outer one carries nothing (%d gateways)", mutes+1)
			case err == nil:
				logf("nat64: the inner tunnel goes through a gateway in %s", strings.ToUpper(cc))
			case s.ctx.Err() != nil:
				return nil
			case s.cfg.NAT64 != "auto":
				return err // the country asked for or nothing: never another one quietly
			default:
				logf("%v; the inner tunnel goes straight", err)
			}
			s.nat64 = p
			s.set(func(x *Status) { x.NAT64 = strings.ToUpper(cc) })
		}
		inside = true
		innerCtx, cancel := context.WithCancel(s.ctx)
		innerDone := make(chan error, 1)
		go func() {
			var err error
			peers := l.inner()
			for i, kind := range l.kinds {
				if i > 0 {
					logf("session: %s; over HTTP/2 instead", shortErr(err))
				}
				if kind == "wg" {
					err = s.keepWG(innerCtx, l.innerAcc, peers, s.dev, outerStack, "inner", nil)
				} else {
					// nobody looks inside the outer tunnel: no QUIC v2 there (it cost half of each try)
					io := MasqueOpts{H2: kind == "h2", SNI: s.cfg.SNI, Print: s.cfg.TLS, Keepalive: time.Duration(s.cfg.Keepalive) * time.Second, Via: outerStack}
					if s.outerRoom.Load() > 0 {
						io.H2 = true // QUIC's 1200-byte packets do not fit a tunnel that moved: TCP takes any size
					}
					err = s.keepMasque(innerCtx, l.innerAcc, peers, io, s.dev, "inner", nil)
				}
				if err == nil || innerCtx.Err() != nil {
					break
				}
			}
			innerDone <- err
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
			// up again already (a drop this loop did not see) counts as up, not as news to wait for
			outerUp = b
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

// tunnelUp records a hop that came up (and passed its check): the main or inner one makes the
// session ready and is remembered for next time.
func (s *Session) tunnelUp(role string, peer netip.AddrPort, detail, level string, t *Trace) {
	var gw, inner string
	s.set(func(x *Status) {
		switch role {
		case "outer":
			s.outerDetail = detail
			x.Gateway = peer.String()
			return
		case "inner":
			name := map[string]string{"gool": "Gool", "mim": "MASQUE in MASQUE", "wiw": "WireGuard in WireGuard"}[s.cfg.Transport]
			x.State, x.Inner, x.Error = "ready", peer.String(), ""
			x.Detail = name + " · " + s.outerDetail + " → " + detail
			x.Connects++
		default:
			x.State, x.Gateway, x.Error, x.Detail = "ready", peer.String(), "", detail
			x.Connects++
		}
		x.Level, x.BadAccount = level, ""
		gw, inner = x.Gateway, x.Inner
		s.why = Why{ConfigMS: s.why.ConfigMS, ConfigUDP: s.why.ConfigUDP} // what comes after this is another story
	})
	if role == "outer" {
		return
	}
	s.noteTrace(t)
	if t != nil {
		logf("session: verified — exit %s %s %s, %d ms", t.IP, t.Colo, t.Loc, t.RTT)
	}
	if s.helper != nil {
		s.rememberWay(gw, inner)
		return
	}
	if *s.cfg.Remember {
		updateMemory(s.cfg.Accounts, func(m *memory) {
			m.Last[s.memKey()] = memLast{Gateway: gw, Inner: inner, Level: level, At: time.Now().Unix()}
		})
	}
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

// parsePrefix reads a CIDR or a bare address.
func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}
