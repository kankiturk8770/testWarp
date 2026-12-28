package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"math"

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
	// Stoppable: a quiet scan CancelScan still ends (a stage of the scan the user can stop)
	Stoppable bool `json:"stoppable,omitempty"`
	// Rate: probes a second for the whole scan (0: 28); Adaptive moves it between 8 and 40 by the
	// timeouts it sees. Stage 2 of the app asks about 11 a second for one key: Cloudflare's flood
	// guard drops a key's handshakes that come faster.
	Rate     float64 `json:"rate,omitempty"`
	Adaptive bool    `json:"adaptive,omitempty"`
	// GiveUp: a MASQUE scan ends early once this many targets in a row gave no answer (the rest of
	// a /24 after its live head, 0.20.1); 0 asks every target
	GiveUp int `json:"give_up,omitempty"`
	// Enough: the scan ends a moment after this many gateways answered (a connect that waits for it
	// needs a few, not all); 0 waits for every target
	Enough int `json:"enough,omitempty"`
	// AWG: Amnezia's signature and junk packets before each WireGuard handshake (a disguised scan)
	AWG *AWG `json:"awg,omitempty"`
}

// ScanResult is what a scan found and how it was paced.
type ScanResult struct {
	Hits []ScanHit `json:"hits"`
	// probes sent, the pace at the end, and how many times it had to slow down
	Sent      int     `json:"sent"`
	Rate      float64 `json:"rate"`
	Slowdowns int     `json:"slowdowns"`
	// Cut: Enough ended the scan, so a target without an answer may only not have been waited for
	Cut bool `json:"cut,omitempty"`
}

// ScanHit is one gateway that answered (a handshake response, or a WireGuard cookie reply: the
// gateway is up and under load).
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
	// giveUp: a MASQUE scan ends once this many targets in a row (as they finish) gave no answer; 0 never
	giveUp int
}

func planFor(mode string) scanPlan {
	switch mode {
	case "turbo":
		return scanPlan{targets: 200, wait: 1000 * time.Millisecond, conc: 24, budget: 12 * time.Second, keep: 6}
	case "thorough", "ironclad":
		return scanPlan{targets: 2000, wait: 2000 * time.Millisecond, conc: 32, budget: 90 * time.Second, keep: 12}
	}
	return scanPlan{targets: 600, wait: 1500 * time.Millisecond, conc: 24, budget: 35 * time.Second, keep: 8}
}

// scanCancel holds the scans CancelScan may end: every visible scan and the quiet ones that
// asked to be stoppable (the app's later stages of the same scan).
var scanCancel struct {
	sync.Mutex
	next int
	live map[int]context.CancelFunc
}

func claimScan(cancel context.CancelFunc) (release func()) {
	scanCancel.Lock()
	defer scanCancel.Unlock()
	if scanCancel.live == nil {
		scanCancel.live = map[int]context.CancelFunc{}
	}
	id := scanCancel.next
	scanCancel.next++
	scanCancel.live[id] = cancel
	return func() {
		scanCancel.Lock()
		delete(scanCancel.live, id)
		scanCancel.Unlock()
	}
}

// CancelScan ends the running scans; each returns what it found so far.
func CancelScan() {
	scanCancel.Lock()
	for _, f := range scanCancel.live {
		f()
	}
	scanCancel.Unlock()
}

// scanProgress is the running (not quiet) scan's numbers, for the app's progress bar while the
// one call that runs it blocks.
var scanProgress struct {
	running  atomic.Bool
	total    atomic.Int64
	sent     atomic.Int64
	answered atomic.Int64
	rate     atomic.Uint64 // float64 bits
}

// ScanProgress says how far the running scan is.
func ScanProgress() map[string]any {
	return map[string]any{
		"running":  scanProgress.running.Load(),
		"total":    scanProgress.total.Load(),
		"sent":     scanProgress.sent.Load(),
		"answered": scanProgress.answered.Load(),
		"rate":     math.Float64frombits(scanProgress.rate.Load()),
	}
}

// scanCount keeps one scan's numbers, and the shared progress when it is the visible scan.
type scanCount struct {
	shown    bool
	sent     atomic.Int64
	answered atomic.Int64
	// after enough answers, stop ends the scan (cut) in enoughGrace
	enough int64
	stop   func()
	cut    atomic.Bool
}

// enoughGrace: how long the others may still answer once enough did (a nearer one may be among them).
const enoughGrace = 700 * time.Millisecond

func (c *scanCount) send() {
	c.sent.Add(1)
	if c.shown {
		scanProgress.sent.Add(1)
	}
}

func (c *scanCount) answer() {
	if n := c.answered.Add(1); n == c.enough && c.stop != nil {
		time.AfterFunc(enoughGrace, func() { c.cut.Store(true); c.stop() })
	}
	if c.shown {
		scanProgress.answered.Add(1)
	}
}

// Scan probes gateways within its time budget, paced, and returns those that answered,
// fastest first.
func Scan(ctx context.Context, r ScanReq) (ScanResult, error) {
	p := planFor(r.Mode)
	if r.Budget > 0 {
		p.budget = time.Duration(r.Budget) * time.Second
	}
	if r.Keep > 0 {
		p.keep = r.Keep
	}
	if r.Concurrency > 0 {
		p.conc = min(r.Concurrency, 128)
	}
	if r.WaitMs > 0 {
		p.wait = time.Duration(r.WaitMs) * time.Millisecond
	}
	p.tries = max(r.Tries, 1)
	p.giveUp = max(r.GiveUp, 0)
	ctx, cancel := context.WithTimeout(ctx, p.budget)
	defer cancel()
	count := &scanCount{shown: !r.Quiet, enough: int64(r.Enough), stop: cancel}
	if !r.Quiet || r.Stoppable {
		defer claimScan(cancel)()
	}
	if !r.Quiet {
		scanProgress.sent.Store(0)
		scanProgress.answered.Store(0)
		scanProgress.running.Store(true)
		defer scanProgress.running.Store(false)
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
		return ScanResult{}, err
	}
	targets, err := scanTargets(ctx, r, p.targets)
	if err != nil {
		return ScanResult{}, err
	}
	pc := newPacer(r.Rate, r.Adaptive)
	if !r.Quiet {
		scanProgress.total.Store(int64(len(targets)))
		scanProgress.rate.Store(math.Float64bits(pc.Rate()))
		pc.onChange = func(rate, usual float64) {
			scanProgress.rate.Store(math.Float64bits(rate))
			logf("scan %s: pacing now %.1f/s (usual timeouts %d%%)", r.Kind, rate, int(usual*100))
		}
	}
	logf("scan %s (%s): %d targets, %d waiting at once, %.0f/s, %s", r.Kind, orDefault(r.Mode, "balanced"), len(targets), p.conc, pc.Rate(), p.budget)
	var hits []ScanHit
	switch r.Kind {
	case "wg":
		hits, err = scanWG(ctx, acc, targets, p, r, pc, count)
	case "h3":
		hits, err = scanMasque(ctx, acc, targets, p, false, pc, count)
	case "h2":
		hits, err = scanMasque(ctx, acc, targets, p, true, pc, count)
	default:
		return ScanResult{}, fmt.Errorf("unknown scan kind %q", r.Kind)
	}
	if err != nil {
		return ScanResult{}, err
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].RTT < hits[j].RTT })
	if r.Mode == "ironclad" && len(hits) > 0 {
		hits = proveHits(ctx, r.Kind, acc, hits, p.keep)
	}
	if !r.Only && len(hits) > p.keep*4 {
		hits = hits[:p.keep*4]
	}
	logf("scan %s: %d gateways answered of %d probed", r.Kind, len(hits), count.sent.Load())
	return ScanResult{Hits: hits, Sent: int(count.sent.Load()), Rate: pc.Rate(), Slowdowns: pc.slowdowns(), Cut: count.cut.Load()}, nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// scanTargets: the exact targets, then .1 of every range on the main ports, then random
// addresses and ports of the ranges up to n.
func scanTargets(ctx context.Context, r ScanReq, n int) ([]netip.AddrPort, error) {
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
	ob := outboundOf(ctx)
	add := func(a netip.AddrPort) {
		if a.IsValid() && !seen[a] && ob.allows(a.Addr()) {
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
				add(netip.AddrPortFrom(a.Addr().Unmap(), a.Port()))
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
	// the personal account's IPv6 gateways only for a scan of the default pools: a scan given
	// its own pool (a Zero Trust team's, the ranges the user left on) never gets them mixed in
	if r.V6 && len(r.Prefixes) == 0 {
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

// randomIn picks an address of a prefix other than its network and broadcast ones (in the last
// 32 bits; a prefix wider than that, or a single address, gives its own address).
func randomIn(p netip.Prefix) netip.Addr {
	a := p.Addr().AsSlice()
	host := a[len(a)-4:]
	bits := p.Bits() - (len(a)-4)*8
	if bits < 0 {
		bits = 0
	}
	free := 32 - bits
	if free <= 1 || free >= 32 {
		return p.Addr()
	}
	v := binary.BigEndian.Uint32(host)
	span := uint32(1)<<free - 2
	off := uint32(randInt(int(span))) + 1
	binary.BigEndian.PutUint32(host, v|off)
	out, _ := netip.AddrFromSlice(a)
	return out
}

// scanWG sends real handshake initiations, paced, with at most p.conc waiting for an answer
// at once (each for p.wait, up to p.tries times), and keeps the targets whose answer decrypts
// with our keys (or whose cookie reply is sealed for our initiation). With a disguise, Amnezia's
// packets go first, spaced a little.
func scanWG(ctx context.Context, acc *Account, targets []netip.AddrPort, p scanPlan, r ScanReq, pc *pacer, count *scanCount) ([]ScanHit, error) {
	priv, peer, err := acc.WgKeys()
	if err != nil {
		return nil, err
	}
	var cid []byte
	if r.StampClientID {
		cid = acc.ClientIDBytes()
	}
	prober, err := newWGProber(priv, peer, cid)
	if err != nil {
		return nil, err
	}
	awg, err := newAWGSender(r.AWG)
	if err != nil {
		return nil, err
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
		done chan struct{}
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
				if pd != nil && prober.check(pd.h, buf[:n]) {
					delete(waiting, idx)
					hits = append(hits, ScanHit{Endpoint: pd.to.String(), RTT: max(1, int(time.Since(pd.sent).Milliseconds()))})
					close(pd.done)
				}
				mu.Unlock()
			}
		}()
	}
	gate := make(chan struct{}, max(p.conc, 1))
	var wg sync.WaitGroup
	// one attempt: Amnezia's packets, the initiation, then its answer or its time
	attempt := func(c *net.UDPConn, t netip.AddrPort) (answered bool, err error) {
		h, err := prober.hello()
		if err != nil {
			return false, err
		}
		for _, j := range awg.packets() {
			_, _ = c.WriteToUDPAddrPort(j, t)
			if !waitCtx(ctx, time.Millisecond) {
				return false, nil
			}
		}
		pd := &pending{h: h, to: t, sent: time.Now(), done: make(chan struct{})}
		mu.Lock()
		waiting[h.sender] = pd
		mu.Unlock()
		count.send()
		_, _ = c.WriteToUDPAddrPort(h.Packet, t)
		timer := time.NewTimer(p.wait)
		defer timer.Stop()
		select {
		case <-pd.done:
			return true, nil
		case <-timer.C:
		case <-ctx.Done():
		}
		mu.Lock()
		delete(waiting, h.sender)
		mu.Unlock()
		select {
		case <-pd.done:
			return true, nil // it came in just now
		default:
			return false, nil
		}
	}
	var failed error
	var failOnce sync.Once
	for _, t := range targets {
		c := conns[t.Addr().Is6() && !t.Addr().Is4In6()]
		if c == nil {
			continue
		}
		select {
		case gate <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil || !pc.wait(ctx) {
			if ctx.Err() == nil {
				<-gate
			}
			break
		}
		wg.Add(1)
		go func(t netip.AddrPort) {
			defer wg.Done()
			defer func() { <-gate }()
			for try := 0; try < p.tries; try++ {
				if try > 0 && !pc.wait(ctx) {
					return
				}
				ok, err := attempt(c, t)
				if err != nil {
					failOnce.Do(func() { failed = err })
					return
				}
				if ctx.Err() != nil {
					return // cut short: not an outcome
				}
				pc.report(ok)
				if ok {
					count.answer()
					return
				}
			}
		}(t)
	}
	wg.Wait()
	if failed != nil {
		return nil, failed
	}
	mu.Lock()
	defer mu.Unlock()
	return append([]ScanHit(nil), hits...), nil
}

// scanMasque makes a real handshake with the account's pinned key to every target, paced, p.conc
// at a time: QUIC for HTTP/3 (one shared socket and transport for the whole scan), TLS over TCP
// for HTTP/2 (and the gateway must pick h2). One device certificate serves every handshake. Only
// a gateway that proves it holds the key Cloudflare gave this account counts, so what stage 1
// keeps is what a tunnel can use.
func scanMasque(ctx context.Context, acc *Account, targets []netip.AddrPort, p scanPlan, h2 bool, pc *pacer, count *scanCount) ([]ScanHit, error) {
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
		// the transport does not close a socket it was given: the scan does, or every scan
		// would leave one open (too many open files after a few)
		defer u.Close()
		_ = u.SetReadBuffer(udpBuffer())
		tr = &quic.Transport{Conn: u, ConnectionIDLength: 20}
		defer tr.Close()
	}
	var mu sync.Mutex
	var hits []ScanHit
	// silent: targets in a row (as they finish) that gave no answer; p.giveUp of them end the scan
	ctx, giveUp := context.WithCancel(ctx)
	defer giveUp()
	silent := 0
	gate := make(chan struct{}, max(p.conc, 1))
	var wg sync.WaitGroup
	for _, t := range targets {
		select {
		case gate <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil || !pc.wait(ctx) {
			if ctx.Err() == nil {
				<-gate
			}
			break
		}
		wg.Add(1)
		go func(t netip.AddrPort) {
			defer wg.Done()
			defer func() { <-gate }()
			for try := 0; try < p.tries; try++ {
				if try > 0 && !pc.wait(ctx) {
					return
				}
				count.send()
				rtt, ok := masqueOnce(ctx, tr, tlsConf, t, p.wait, h2)
				if ctx.Err() != nil {
					return
				}
				pc.report(ok)
				if ok {
					count.answer()
					mu.Lock()
					hits = append(hits, ScanHit{Endpoint: t.String(), RTT: rtt})
					silent = 0
					mu.Unlock()
					return
				}
			}
			mu.Lock()
			silent++
			if p.giveUp > 0 && silent >= p.giveUp {
				giveUp()
			}
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	return append([]ScanHit(nil), hits...), nil
}

// masqueOnce is one real handshake to t: QUIC v1 for HTTP/3, TLS over TCP for HTTP/2 (whose
// gateway must pick h2).
func masqueOnce(ctx context.Context, tr *quic.Transport, tlsConf *tls.Config, t netip.AddrPort, wait time.Duration, h2 bool) (int, bool) {
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	start := time.Now()
	if h2 {
		raw, err := dialTCP(dctx, []netip.AddrPort{t})
		if err != nil {
			return 0, false
		}
		defer raw.Close()
		tc, alpn, err := tlsClient(dctx, raw, tlsConf, nil, nil)
		if err != nil {
			return 0, false
		}
		_ = tc.Close()
		if alpn != "h2" {
			return 0, false
		}
		return max(1, int(time.Since(start).Milliseconds())), true
	}
	qc, err := tr.Dial(dctx, net.UDPAddrFromAddrPort(t), tlsConf.Clone(), &quic.Config{HandshakeIdleTimeout: wait, Versions: []quic.Version{quic.Version1}})
	if err != nil {
		return 0, false
	}
	_ = qc.CloseWithError(0, "")
	return max(1, int(time.Since(start).Milliseconds())), true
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
// this way). awg, for WireGuard, is the disguise to use, and level the profile that passed on
// this network before (tried first); each profile gets 3 s for its handshake.
func ProbeThrough(ctx context.Context, file, kind, endpoint string, awg *AWG, level string) (*Trace, error) {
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
		profiles := wgProfiles(awg, "")
		if level != "" {
			profiles = orderProfiles(profiles, level)
		}
		var w *wgTunnel
		for _, prof := range profiles {
			if w, err = startWG(ctx, acc, ap, prof, dev, nil, 1280, 20, probeProfileWait, false); err == nil || ctx.Err() != nil {
				break
			}
		}
		if w == nil {
			if err == nil {
				err = ctx.Err()
			}
			return nil, err
		}
		defer w.Close()
		return traceVia(ctx, st.DialContext, nil, 8*time.Second)
	}
	return throughOne(ctx, kind, acc, ap)
}

// probeProfileWait is the handshake time of one disguise profile in a probe.
const probeProfileWait = 3 * time.Second
