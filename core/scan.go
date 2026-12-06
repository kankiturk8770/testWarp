package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"

	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sort"

	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// ScanReq asks for the gateways of one kind that answer from this network.
type ScanReq struct {
	// wg (WireGuard handshake), h3 (QUIC handshake with the MASQUE key) or h2 (TLS over TCP)
	Kind string `json:"kind"`
	// turbo, balanced (default), thorough, or ironclad (thorough, then a real tunnel and a
	// request through it for the best ones)
	Mode     string `json:"mode,omitempty"`
	Accounts string `json:"accounts"`
	// the account file in Accounts; default wg.json / masque.json
	Account string `json:"account,omitempty"`
	// "a.b.c" (a /24) or CIDRs; default the kind's own ranges
	Prefixes []string `json:"prefixes,omitempty"`
	Ports    []int    `json:"ports,omitempty"`
	// exact ip:port targets, scanned first
	Targets []string `json:"targets,omitempty"`
	// seconds for the whole scan, gateways kept, and probes at once
	Budget      int  `json:"budget,omitempty"`
	Keep        int  `json:"keep,omitempty"`
	Concurrency int  `json:"concurrency,omitempty"`
	V6          bool `json:"v6,omitempty"`
	// stamp a team's client id (wg)
	StampClientID bool `json:"stamp_client_id,omitempty"`
	// Only: probe exactly Targets (no pool check, no padding): the app's stage 2 (0.19.0)
	Only bool `json:"only,omitempty"`
	// Tries: handshakes per target until one answers (default 1); WaitMs: each one's wait
	Tries  int `json:"tries,omitempty"`
	WaitMs int `json:"wait_ms,omitempty"`
	// Quiet: no log lines and no claim on CancelScan (many small probes next to a running scan)
	Quiet bool `json:"quiet,omitempty"`
}

// ScanHit is one gateway that answered.
type ScanHit struct {
	Endpoint string `json:"endpoint"`
	RTT      int    `json:"rtt_ms"`
	// set by ironclad: where a real request through it came out
	Colo   string `json:"colo,omitempty"`
	Loc    string `json:"loc,omitempty"`
	Proven bool   `json:"proven,omitempty"`
}

// The default pools (the personal WARP account's; the app sends each scan its own pool in
// Prefixes/Ports, the Zero Trust ones 162.159.193.0/24 and 162.159.197.0/24 included). A scan never
// leaves the pool it was given: WireGuard never wanders into MASQUE's range, nor the other way.
var (
	ScanPrefixesWG = []string{"162.159.192.0/24", "162.159.195.0/24", "162.159.204.0/24",
		"188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
		"8.6.112.0/24", "8.34.208.0/24", "8.35.211.0/24", "8.39.125.0/24", "8.47.69.0/24"}
	// Cloudflare's 54 WireGuard ports, the ones the gateways answer best on first
	ScanPortsWG = []int{2408, 500, 1701, 4500, 1387, 3854, 7156,
		854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988,
		1002, 1010, 1014, 1018, 1070, 1074, 1180, 1843, 2371, 2506, 3138, 3476, 3581, 4177, 4198, 4233,
		5279, 5956, 7103, 7152, 7281, 7559, 8319, 8742, 8854, 8886}
	ScanPrefixesMasque = []string{"162.159.198.0/24"}
	ScanPortsMasque    = []int{443, 500, 1701, 4500, 4443, 8443, 8095}
	// WARP's IPv6 gateways
	ScanV6 = []string{"2606:4700:103::1", "2606:4700:103::2", "2606:4700:d0::a29f:c001", "2606:4700:d1::a29f:c001"}
)

type scanPlan struct {
	tries   int
	targets int
	wait    time.Duration
	conc    int
	budget  time.Duration
	keep    int
}

func planFor(mode string) scanPlan {
	switch mode {
	case "turbo":
		return scanPlan{targets: 200, wait: 1000 * time.Millisecond, conc: 64, budget: 12 * time.Second, keep: 6}
	case "thorough", "ironclad":
		return scanPlan{targets: 2000, wait: 2000 * time.Millisecond, conc: 96, budget: 90 * time.Second, keep: 12}
	}
	return scanPlan{targets: 600, wait: 1500 * time.Millisecond, conc: 64, budget: 35 * time.Second, keep: 8}
}

var scanCancel struct {
	sync.Mutex
	f context.CancelFunc
}

// CancelScan ends a running scan; it returns what it found so far.
func CancelScan() {
	scanCancel.Lock()
	if scanCancel.f != nil {
		scanCancel.f()
	}
	scanCancel.Unlock()
}

// Scan probes gateways concurrently within its time budget and returns those that answered,
// fastest first.
func Scan(ctx context.Context, r ScanReq) ([]ScanHit, error) {
	p := planFor(r.Mode)
	if r.Budget > 0 {
		p.budget = time.Duration(r.Budget) * time.Second
	}
	if r.Keep > 0 {
		p.keep = r.Keep
	}
	if r.Concurrency > 0 {
		p.conc = r.Concurrency
	}
	if r.WaitMs > 0 {
		p.wait = time.Duration(r.WaitMs) * time.Millisecond
	}
	if r.Tries > 1 {
		p.tries = r.Tries
	}
	ctx, cancel := context.WithTimeout(ctx, p.budget)
	defer cancel()
	if !r.Quiet {
		scanCancel.Lock()
		scanCancel.f = cancel
		scanCancel.Unlock()
	}
	logf := logf
	if r.Quiet {
		logf = func(string, ...any) {}
	}

	file := r.Account
	if file == "" {
		file = map[bool]string{true: "wg.json", false: "masque.json"}[r.Kind == "wg"]
	}
	acc, err := LoadAccount(filepath.Join(r.Accounts, file))
	if err != nil {
		return nil, err
	}
	targets, err := scanTargets(r, p.targets)
	if err != nil {
		return nil, err
	}
	logf("scan %s (%s): %d targets, %d at once, %s", r.Kind, orDefault(r.Mode, "balanced"), len(targets), p.conc, p.budget)
	var hits []ScanHit
	switch r.Kind {
	case "wg":
		hits, err = scanWG(ctx, acc, targets, p, r.StampClientID)
	case "h3":
		hits, err = scanMasque(ctx, acc, targets, p, false)
	case "h2":
		hits, err = scanMasque(ctx, acc, targets, p, true)
	default:
		return nil, fmt.Errorf("unknown scan kind %q", r.Kind)
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].RTT < hits[j].RTT })
	if r.Mode == "ironclad" && len(hits) > 0 {
		hits = proveHits(context.Background(), r.Kind, acc, hits, p.keep)
	}
	if len(hits) > p.keep*4 {
		hits = hits[:p.keep*4]
	}
	logf("scan %s: %d gateways answered", r.Kind, len(hits))
	return hits, nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// scanTargets: the exact targets, then .1 of every range on the main ports, then random
// addresses and ports of the ranges up to n.
func scanTargets(r ScanReq, n int) ([]netip.AddrPort, error) {
	prefixes, ports := r.Prefixes, r.Ports
	if len(prefixes) == 0 {
		prefixes = map[bool][]string{true: ScanPrefixesWG, false: ScanPrefixesMasque}[r.Kind == "wg"]
	}
	if len(ports) == 0 {
		ports = map[bool][]int{true: ScanPortsWG, false: ScanPortsMasque}[r.Kind == "wg"]
	}
	var nets []netip.Prefix
	for _, s := range prefixes {
		s = strings.TrimSpace(s)
		if strings.Count(s, ".") == 2 && !strings.Contains(s, "/") {
			s += ".0/24"
		}
		pf, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("prefix %q: %w", s, err)
		}
		nets = append(nets, pf.Masked())
	}
	out := []netip.AddrPort{}
	seen := map[netip.AddrPort]bool{}
	add := func(a netip.AddrPort) {
		if a.IsValid() && !seen[a] && currentOutbound().allows(a.Addr()) {
			seen[a] = true
			out = append(out, a)
		}
	}
	inPool := func(a netip.Addr) bool {
		for _, pf := range nets {
			if pf.Contains(a) {
				return true
			}
		}
		return false
	}
	if r.Only {
		for _, t := range r.Targets {
			if a, err := netip.ParseAddrPort(strings.TrimSpace(t)); err == nil {
				add(a)
			}
		}
		return out, nil
	}
	for _, t := range r.Targets {
		// an IPv4 target outside the scan's own pool is never probed (the pools stay apart)
		if a, err := netip.ParseAddrPort(strings.TrimSpace(t)); err == nil && (!a.Addr().Is4() || inPool(a.Addr())) {
			add(a)
		}
	}
	main := ports
	if len(main) > 4 {
		main = main[:4]
	}
	for _, pf := range nets {
		first := pf.Addr().Next()
		for _, port := range main {
			add(netip.AddrPortFrom(first, uint16(port)))
		}
	}
	if r.V6 {
		for _, s := range ScanV6 {
			for _, port := range main {
				add(netip.AddrPortFrom(netip.MustParseAddr(s), uint16(port)))
			}
		}
	}
	for guard := 0; len(out) < n && guard < n*20 && len(nets) > 0; guard++ {
		pf := nets[randInt(len(nets))]
		add(netip.AddrPortFrom(randomIn(pf), uint16(ports[randInt(len(ports))])))
	}
	return out, nil
}

func randInt(n int) int {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

// randomIn picks an address of a prefix other than its network and broadcast ones.
func randomIn(p netip.Prefix) netip.Addr {
	a := p.Addr().AsSlice()
	host := a[len(a)-4:]
	bits := p.Bits() - (len(a)-4)*8
	if bits < 0 {
		bits = 0
	}
	v := binary.BigEndian.Uint32(host)
	free := 32 - bits
	if free <= 1 {
		return p.Addr()
	}
	span := uint32(1)<<free - 2
	off := uint32(randInt(int(span))) + 1
	binary.BigEndian.PutUint32(host, v|off)
	out, _ := netip.AddrFromSlice(a)
	return out
}

// scanWG sends one handshake initiation to every target from one socket, spaced a little,
// and keeps the targets whose answer decrypts.
func scanWG(ctx context.Context, acc *Account, targets []netip.AddrPort, p scanPlan, stamp bool) ([]ScanHit, error) {
	priv, peer, err := acc.WgKeys()
	if err != nil {
		return nil, err
	}
	var cid []byte
	if stamp {
		cid = acc.ClientIDBytes()
	}
	conns := map[bool]*net.UDPConn{}
	for _, v6 := range []bool{false, true} {
		network := map[bool]string{false: "udp4", true: "udp6"}[v6]
		c, err := net.ListenUDP(network, nil)
		if err != nil {
			continue
		}
		_ = c.SetReadBuffer(udpBuffer())
		conns[v6] = c
		defer c.Close()
	}
	type pending struct {
		h    *wgHello
		to   netip.AddrPort
		sent time.Time
	}
	var mu sync.Mutex
	waiting := map[uint32]*pending{}
	var hits []ScanHit
	for _, c := range conns {
		c := c
		go func() {
			buf := make([]byte, 1500)
			for {
				n, _, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				idx, ok := answerFor(buf[:n])
				if !ok {
					continue
				}
				mu.Lock()
				pd := waiting[idx]
				if pd != nil && pd.h.check(buf[:n]) {
					delete(waiting, idx)
					hits = append(hits, ScanHit{Endpoint: pd.to.String(), RTT: int(time.Since(pd.sent).Milliseconds())})
				}
				mu.Unlock()
			}
		}()
	}
	// spacing: all targets sent within about a third of the budget, at least 2 ms apart
	gap := 2 * time.Millisecond
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		c := conns[t.Addr().Is6() && !t.Addr().Is4In6()]
		if c == nil {
			continue
		}
		h, err := newWGHello(priv, peer, cid)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		waiting[h.sender] = &pending{h: h, to: t, sent: time.Now()}
		mu.Unlock()
		_, _ = c.WriteToUDPAddrPort(h.Packet, t)
		if !waitCtx(ctx, gap) {
			break
		}
	}
	waitCtx(ctx, p.wait)
	mu.Lock()
	defer mu.Unlock()
	return append([]ScanHit(nil), hits...), nil
}

// scanMasque makes a real handshake with the account's pinned key to every target, p.conc at
// a time: QUIC for HTTP/3, TLS over TCP for HTTP/2.
func scanMasque(ctx context.Context, acc *Account, targets []netip.AddrPort, p scanPlan, h2 bool) ([]ScanHit, error) {
	alpn := http3.NextProtoH3
	if h2 {
		alpn = "h2"
	}
	tlsConf, err := masqueTLS(acc, "", alpn)
	if err != nil {
		return nil, err
	}
	var tr *quic.Transport
	if !h2 {
		u, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, err
		}
		_ = u.SetReadBuffer(udpBuffer())
		tr = &quic.Transport{Conn: u, ConnectionIDLength: 20}
		defer tr.Close()
	}
	var mu sync.Mutex
	var hits []ScanHit
	gate := make(chan struct{}, p.conc)
	var wg sync.WaitGroup
	var tried atomic.Int32
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		select {
		case gate <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(t netip.AddrPort) {
			defer wg.Done()
			defer func() { <-gate }()
			tried.Add(1)
			for try := 0; try < max(1, p.tries); try++ {
				if rtt, ok := masqueOnce(ctx, tr, tlsConf, t, p.wait, h2); ok {
					mu.Lock()
					hits = append(hits, ScanHit{Endpoint: t.String(), RTT: rtt})
					mu.Unlock()
					return
				}
				if ctx.Err() != nil {
					return
				}
			}
		}(t)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	return append([]ScanHit(nil), hits...), nil
}

// masqueOnce is one real handshake to t: QUIC v1 for HTTP/3, TLS over TCP for HTTP/2.
func masqueOnce(ctx context.Context, tr *quic.Transport, tlsConf *tls.Config, t netip.AddrPort, wait time.Duration, h2 bool) (int, bool) {
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	start := time.Now()
	var err error
	if h2 {
		var raw net.Conn
		raw, err = dialTCP(dctx, []netip.AddrPort{t})
		if err == nil {
			var tc net.Conn
			tc, _, err = tlsClient(dctx, raw, tlsConf, nil, nil)
			if tc != nil {
				_ = tc.Close()
			}
			_ = raw.Close()
		}
	} else {
		var qc *quic.Conn
		qc, err = tr.Dial(dctx, net.UDPAddrFromAddrPort(t), tlsConf.Clone(), &quic.Config{HandshakeIdleTimeout: wait, Versions: []quic.Version{quic.Version1}})
		if err == nil {
			_ = qc.CloseWithError(0, "")
		}
	}
	if err != nil {
		return 0, false
	}
	return int(time.Since(start).Milliseconds()), true
}

// proveHits brings a real tunnel up through the best gateways and sends a request through
// each: only those that carry it stay first, with where they came out.
func proveHits(ctx context.Context, kind string, acc *Account, hits []ScanHit, keep int) []ScanHit {
	var proven, rest []ScanHit
	for i, h := range hits {
		if i >= keep*2 || len(proven) >= keep {
			rest = append(rest, hits[i:]...)
			break
		}
		ap, err := netip.ParseAddrPort(h.Endpoint)
		if err != nil {
			continue
		}
		t, err := throughOne(ctx, kind, acc, ap)
		if err != nil {
			logf("scan: %s did not carry a request: %s", h.Endpoint, shortErr(err))
			continue
		}
		h.Proven, h.Colo, h.Loc, h.RTT = true, t.Colo, t.Loc, t.RTT
		proven = append(proven, h)
	}
	sort.Slice(proven, func(i, j int) bool { return proven[i].RTT < proven[j].RTT })
	return append(proven, rest...)
}

// throughOne is a short-lived tunnel to one gateway and one request through it.
func throughOne(ctx context.Context, kind string, acc *Account, ap netip.AddrPort) (*Trace, error) {
	addrs, err := accountAddrs(acc)
	if err != nil {
		return nil, err
	}
	st, err := NewStack(addrs, 1280, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err != nil {
		return nil, err
	}
	dev := newStackDevice(st)
	defer dev.Close()
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	switch kind {
	case "wg":
		w, err := startWG(cctx, acc, ap, wgProfile{name: "plain"}, dev, nil, 1280, 20, 5*time.Second, false)
		if err != nil {
			return nil, err
		}
		defer w.Close()
	default:
		t, err := dialMasque(cctx, acc, ap, MasqueOpts{H2: kind == "h2", Keepalive: 20 * time.Second}, 6*time.Second)
		if err != nil {
			return nil, err
		}
		defer t.Close()
		go func() { _ = pumpMasque(cctx, dev, t) }()
	}
	return traceVia(cctx, st.DialContext, nil, 8*time.Second)
}

// ProbeThrough brings a short tunnel up to one gateway with the account in file and sends one
// request through it: where it came out (the city of an anycast address can only be learnt
// this way). awg, for WireGuard, is the disguise to use.
func ProbeThrough(ctx context.Context, file, kind, endpoint string, awg *AWG) (*Trace, error) {
	acc, err := LoadAccount(file)
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return nil, err
	}
	if kind == "wg" && awg != nil {
		addrs, err := accountAddrs(acc)
		if err != nil {
			return nil, err
		}
		st, err := NewStack(addrs, 1280, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
		if err != nil {
			return nil, err
		}
		dev := newStackDevice(st)
		defer dev.Close()
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		var w *wgTunnel
		for _, prof := range wgProfiles(awg, "") {
			if w, err = startWG(cctx, acc, ap, prof, dev, nil, 1280, 20, 5*time.Second, false); err == nil {
				break
			}
		}
		if w == nil {
			return nil, err
		}
		defer w.Close()
		return traceVia(cctx, st.DialContext, nil, 8*time.Second)
	}
	return throughOne(ctx, kind, acc, ap)
}
