package core

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Routes says what of the phone's traffic does not go through the tunnel: a destination blocked goes
// nowhere, a direct one leaves by the phone's own line (a bank that refuses foreign addresses, the
// printer at home). Blocked is looked at first; everything else is the tunnel's.
//
// The idea (and the way rules are written) is Aether's; there a proxy is told the names. Here only
// packets come, so a direct name is answered with an address of our own (198.18.0.0/15, a range that
// belongs to nobody on the internet): whatever goes to that address is for that name and no other, even
// when both live on one server. Without rules none of this exists, and with rules a packet for the
// tunnel costs one look at its destination.
type Routes struct {
	// example.com (and its subdomains), full:name, keyword:word, 10.0.0.0/8, 1.2.3.4, port:25,
	// port:3000-3010, private
	Direct []string `json:"direct,omitempty"`
	Block  []string `json:"block,omitempty"`
	// the resolvers of the phone's own network, for the direct names
	LineDNS []string `json:"line_dns,omitempty"`
	// the phone's other questions leave by the own line too («DNS outside the tunnel»)
	DNSOut bool `json:"dns_out,omitempty"`
}

// RouteDNS is the DNS server the phone is given with routes: it is this file. (A well-known one in its
// place would make Android and Chrome encrypt their questions to it, and no name would be seen.)
var RouteDNS = netip.MustParseAddr("198.18.0.1")

var routeNet = netip.MustParsePrefix("198.18.0.0/15")

// privateNets is what «private» means.
var privateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"),
}

// ruleSet is one side (block or direct) of the rules, read.
type ruleSet struct {
	suffix, full map[string]bool
	words        []string
	nets         []netip.Prefix
	ports        [][2]uint16
}

func (r *ruleSet) named() bool { return len(r.suffix)+len(r.full)+len(r.words) > 0 }
func (r *ruleSet) empty() bool { return !r.named() && len(r.nets)+len(r.ports) == 0 }

// parseRules reads one side; a line it cannot read is an error with the line in it.
func parseRules(lines []string) (*ruleSet, []error) {
	r := &ruleSet{suffix: map[string]bool{}, full: map[string]bool{}}
	var bad []error
	for _, line := range lines {
		s := strings.ToLower(strings.TrimSpace(line))
		if s == "" {
			continue
		}
		if err := r.add(s); err != nil {
			bad = append(bad, fmt.Errorf("route rule %q: %w", clip(s, 60), err))
		}
	}
	return r, bad
}

func (r *ruleSet) add(s string) error {
	if s == "private" {
		r.nets = append(r.nets, privateNets...)
		return nil
	}
	if p, ok := strings.CutPrefix(s, "port:"); ok {
		from, to, ranged := strings.Cut(p, "-")
		if !ranged {
			to = from
		}
		a, err1 := strconv.ParseUint(from, 10, 16)
		b, err2 := strconv.ParseUint(to, 10, 16)
		if err1 != nil || err2 != nil || a == 0 || b < a {
			return errors.New("not a port")
		}
		r.ports = append(r.ports, [2]uint16{uint16(a), uint16(b)})
		return nil
	}
	if w, ok := strings.CutPrefix(s, "keyword:"); ok {
		if w == "" {
			return errors.New("no word")
		}
		r.words = append(r.words, w)
		return nil
	}
	if p, err := parsePrefix(s); err == nil {
		r.nets = append(r.nets, p)
		return nil
	}
	name, full := strings.CutPrefix(s, "full:")
	name = strings.TrimPrefix(strings.TrimPrefix(name, "*"), ".")
	if !hostName(name) {
		return errors.New("not a name, an address or a port")
	}
	if full {
		r.full[name] = true
	} else {
		r.suffix[name] = true
	}
	return nil
}

// hostName says whether s can be a domain name (its letters only; punycode for the rest).
func hostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

func (r *ruleSet) name(n string) bool {
	if r.full[n] {
		return true
	}
	for s := n; s != ""; {
		if r.suffix[s] {
			return true
		}
		_, rest, ok := strings.Cut(s, ".")
		if !ok {
			break
		}
		s = rest
	}
	for _, w := range r.words {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

func (r *ruleSet) addr(a netip.Addr) bool {
	for _, p := range r.nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (r *ruleSet) port(p uint16) bool {
	for _, x := range r.ports {
		if p >= x[0] && p <= x[1] {
			return true
		}
	}
	return false
}

// router takes the packets that are not the tunnel's out of the phone's TUN.
type router struct {
	ctx           context.Context
	block, direct *ruleSet
	names         bool // some rule is about names
	// the own line's resolvers, and where the phone's other questions go
	line   []netip.AddrPort
	dns    []netip.AddrPort
	dnsOut bool
	st     *Stack // the tunnel, for those questions
	write  func([]byte)
	doh    bool // the DoH relay answers the rest
	side   *stack.Stack
	ep     *channel.Endpoint
	// destinations refused, and bytes that went by the own line, both ways
	blocked, carried atomic.Uint64
	flows            atomic.Int32
	asking           atomic.Int32

	mu     sync.Mutex
	byName map[string]netip.Addr
	byAddr map[netip.Addr]string
	found  map[string]foundName
}

type foundName struct {
	ips []netip.Addr
	at  time.Time
}

const (
	routeFlows = 512              // open UDP flows on the own line
	routeAsk   = 64               // questions at once
	routeIdle  = 90 * time.Second // of a UDP flow
	routeTTL   = 5                // seconds; the address means nothing once the tunnel is off
	foundFresh = 5 * time.Minute
)

// newRouter reads the rules; nil when there are none. write hands a packet to the phone.
func newRouter(ctx context.Context, c *Routes, dns []string, st *Stack, doh bool, write func([]byte)) (*router, error) {
	if c == nil {
		return nil, nil
	}
	block, bad1 := parseRules(c.Block)
	direct, bad2 := parseRules(c.Direct)
	for _, err := range append(bad1, bad2...) {
		logf("%v; left out", err)
	}
	if block.empty() && direct.empty() {
		return nil, nil
	}
	r := &router{ctx: ctx, block: block, direct: direct, names: block.named() || direct.named(), dnsOut: c.DNSOut, st: st, write: write, doh: doh,
		byName: map[string]netip.Addr{}, byAddr: map[netip.Addr]string{}, found: map[string]foundName{}}
	r.dns = dnsServers(dns)
	r.line = dnsServers(append(append([]string(nil), c.LineDNS...), "1.1.1.1", "8.8.8.8"))
	if err := r.open(); err != nil {
		return nil, err
	}
	logf("route: %d rules for the own line, %d blocked; the rest goes through the tunnel", len(c.Direct)-len(bad2), len(c.Block)-len(bad1))
	return r, nil
}

func dnsServers(list []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range list {
		// Android writes an address of a link with its zone
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && !routeNet.Contains(a) {
			out = append(out, netip.AddrPortFrom(a.Unmap(), 53))
		}
	}
	return out
}

// open makes the stack that ends the phone's connections to direct destinations.
func (r *router) open() error {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	perf := perfProfile()
	for _, o := range []tcpip.SettableTransportProtocolOption{
		ptr(tcpip.TCPSACKEnabled(true)),
		ptr(tcpip.TCPModerateReceiveBufferOption(true)),
		&tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: perf.TCPDefault, Max: perf.TCPMax},
		&tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: perf.TCPDefault, Max: perf.TCPMax},
	} {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			s.Close()
			return fmt.Errorf("route stack option %T: %v", o, err)
		}
	}
	// the phone's TUN takes 1280 bytes whatever it is set to
	ep := channel.New(perf.Queue, 1280, "")
	if err := s.CreateNIC(1, ep); err != nil {
		s.Close()
		return fmt.Errorf("route stack: %v", err)
	}
	// it answers for every address
	_ = s.SetPromiscuousMode(1, true)
	_ = s.SetSpoofing(1, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 256, r.tcp).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, r.udp).HandlePacket)
	r.side, r.ep = s, ep
	go func() {
		for {
			pkt := ep.ReadContext(r.ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			r.carried.Add(uint64(v.Size()))
			r.write(v.AsSlice())
			v.Release()
			pkt.DecRef()
		}
	}()
	return nil
}

func (r *router) Close() {
	if n, b := r.carried.Load(), r.blocked.Load(); n+b > 0 {
		logf("route: %d KB went by the phone's own line, %d times blocked", n>>10, b)
	}
	r.ep.Close()
	r.side.Close()
}

// portsOf reads the protocol, the destination and its port (0: none, or a later fragment).
func portsOf(p []byte) (proto byte, dst netip.Addr, port uint16, ok bool) {
	var off int
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		off, proto = int(p[0]&15)*4, p[9]
		dst = netip.AddrFrom4([4]byte(p[16:20]))
		if uint16(p[6]&0x1f)<<8|uint16(p[7]) != 0 {
			return proto, dst, 0, true
		}
	case len(p) >= 40 && p[0]>>4 == 6:
		off, proto = 40, p[6]
		dst = netip.AddrFrom16([16]byte(p[24:40]))
	default:
		return 0, netip.Addr{}, 0, false
	}
	if (proto == 6 || proto == 17) && len(p) >= off+4 {
		port = uint16(p[off+2])<<8 | uint16(p[off+3])
	}
	return proto, dst, port, true
}

// take takes a packet of the phone's that is not the tunnel's; false leaves it.
func (r *router) take(p []byte) bool {
	proto, dst, port, ok := portsOf(p)
	if !ok {
		return false
	}
	ours := routeNet.Contains(dst)
	if proto == 17 && port == 53 && (r.names || ours) {
		if r.question(p, ours) {
			return true
		}
		if r.doh {
			return false // the DoH relay's (dns.go)
		}
	}
	switch {
	case ours: // a name of ours, or DNS over TCP to us
	case r.block.addr(dst) || (port != 0 && r.block.port(port)):
		if proto != 6 { // TCP is told so (tcp)
			r.blocked.Add(1)
			return true
		}
	case r.direct.addr(dst) || (port != 0 && r.direct.port(port)):
		if proto != 6 && proto != 17 {
			return true // a ping: no way to send one on
		}
	default:
		return false
	}
	r.carried.Add(uint64(len(p)))
	pkb := packetBuffer(p)
	defer pkb.DecRef()
	if p[0]>>4 == 4 {
		r.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	} else {
		r.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
	}
	return true
}

// ---------------------------------------------------------------- names

// question answers a DNS question about a name of the rules, and one asked of us (ours) in any case.
func (r *router) question(p []byte, ours bool) bool {
	src, dst, payload, ok := udpOf(p)
	if !ok {
		return false
	}
	var m dnsmessage.Parser
	h, err := m.Start(payload)
	if err != nil || h.Response {
		return ours
	}
	q, err := m.Question()
	if err != nil {
		return ours
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	answer := func(code dnsmessage.RCode, a netip.Addr) bool {
		if b := dnsReply(h, q, code, a); b != nil {
			r.write(udpPacketFrom(dst, src, b))
		}
		return true
	}
	switch {
	case r.block.name(name):
		r.blocked.Add(1)
		return answer(dnsmessage.RCodeNameError, netip.Addr{})
	case r.direct.name(name):
		switch q.Type {
		case dnsmessage.TypeA:
			return answer(dnsmessage.RCodeSuccess, r.addrFor(name))
		case dnsmessage.TypeAAAA, dnsmessage.Type(64), dnsmessage.Type(65): // SVCB, HTTPS: they carry addresses
			return answer(dnsmessage.RCodeSuccess, netip.Addr{})
		}
	}
	if !ours || r.doh {
		return false
	}
	if r.asking.Add(1) > routeAsk {
		r.asking.Add(-1)
		return true // dropped: the phone asks again
	}
	ask := append([]byte(nil), payload...)
	go func() {
		defer r.asking.Add(-1)
		if b, err := r.forward(ask); err == nil {
			if pkt := udpPacketFrom(dst, src, b); pkt != nil {
				r.write(pkt)
			}
		}
	}()
	return true
}

// dnsReply is an answer with the address a, or with none.
func dnsReply(h dnsmessage.Header, q dnsmessage.Question, code dnsmessage.RCode, a netip.Addr) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: code})
	b.EnableCompression()
	if b.StartQuestions() != nil || b.Question(q) != nil || b.StartAnswers() != nil {
		return nil
	}
	if a.IsValid() && b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: routeTTL}, dnsmessage.AResource{A: a.As4()}) != nil {
		return nil
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// addrFor is the address that stands for a direct name: the same one every time, as far as it goes.
func (r *router) addrFor(name string) netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a, ok := r.byName[name]; ok {
		return a
	}
	f := fnv.New32a()
	_, _ = f.Write([]byte(name))
	const size = 1 << 17
	n := f.Sum32() % size
	base := routeNet.Addr().As4()
	tries := 0
	for k := n; ; k = (k + 1) % size {
		a := netip.AddrFrom4([4]byte{base[0], base[1] + byte(k>>16), byte(k >> 8), byte(k)})
		// not .0 and .255, and not our own first addresses
		if last := byte(k); last == 0 || last == 255 || k < 256 {
			continue
		}
		if old, used := r.byAddr[a]; used {
			// all full (no phone asks that many names): the last one gives way
			if tries++; tries < 512 {
				continue
			}
			delete(r.byName, old)
		}
		r.byName[name], r.byAddr[a] = a, name
		return a
	}
}

func (r *router) nameOf(a netip.Addr) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byAddr[a]
}

// forward asks the DNS the user chose, the next server when one is silent.
func (r *router) forward(q []byte) ([]byte, error) {
	return firstOf(r.ctx, r.dns, 1500*time.Millisecond, 6*time.Second, func(ctx context.Context, server netip.AddrPort) ([]byte, error) {
		c, err := r.dialDNS(ctx, "udp", server)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		defer context.AfterFunc(ctx, func() { _ = c.Close() })()
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		b := make([]byte, dnsAnswerMax)
		for {
			n, err := c.Read(b)
			if err != nil {
				return nil, err
			}
			if n >= 12 && b[0] == q[0] && b[1] == q[1] {
				return b[:n], nil
			}
		}
	})
}

func (r *router) dialDNS(ctx context.Context, network string, server netip.AddrPort) (net.Conn, error) {
	if r.dnsOut || r.direct.addr(server.Addr()) {
		return (&net.Dialer{}).DialContext(ctx, network, server.String())
	}
	return r.st.dialAddr(ctx, network, server)
}

// firstOf asks each server, the next one stagger after the last, and returns the first good answer.
func firstOf[T any](ctx context.Context, servers []netip.AddrPort, stagger, most time.Duration, ask func(context.Context, netip.AddrPort) (T, error)) (T, error) {
	var none T
	if len(servers) == 0 {
		return none, errors.New("no DNS server")
	}
	cctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	type result struct {
		v   T
		err error
	}
	res := make(chan result, len(servers))
	started := 0
	start := func() {
		s := servers[started]
		started++
		go func() { v, err := ask(cctx, s); res <- result{v, err} }()
	}
	start()
	t := time.NewTicker(stagger)
	defer t.Stop()
	var first error
	for back := 0; back < len(servers); {
		select {
		case x := <-res:
			if x.err == nil {
				return x.v, nil
			}
			if back++; first == nil {
				first = x.err
			}
			if started < len(servers) {
				start()
			}
		case <-t.C:
			if started < len(servers) {
				start()
			}
		case <-cctx.Done():
			return none, cctx.Err()
		}
	}
	return none, first
}

// lookup finds a direct name's real addresses as the phone's own network sees them.
func (r *router) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	r.mu.Lock()
	f, ok := r.found[name]
	r.mu.Unlock()
	if ok && time.Since(f.at) < foundFresh {
		return f.ips, nil
	}
	ips, err := firstOf(ctx, r.line, 800*time.Millisecond, 6*time.Second, func(ctx context.Context, server netip.AddrPort) ([]netip.Addr, error) {
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.String())
		}}
		return res.LookupNetIP(ctx, "ip", name+".")
	})
	if err != nil {
		if ok {
			return f.ips, nil
		}
		return nil, err
	}
	r.mu.Lock()
	r.found[name] = foundName{ips, time.Now()}
	r.mu.Unlock()
	return ips, nil
}

// ---------------------------------------------------------------- connections

// target is where a flow of the phone's really goes.
func (r *router) target(ctx context.Context, id stack.TransportEndpointID) ([]netip.AddrPort, error) {
	dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	dst = dst.Unmap()
	if !routeNet.Contains(dst) {
		if r.block.addr(dst) || r.block.port(id.LocalPort) {
			r.blocked.Add(1)
			return nil, errors.New("blocked")
		}
		return []netip.AddrPort{netip.AddrPortFrom(dst, id.LocalPort)}, nil
	}
	name := r.nameOf(dst)
	if name == "" {
		return nil, errors.New("no name for this address")
	}
	if r.block.port(id.LocalPort) {
		r.blocked.Add(1)
		return nil, errors.New("blocked")
	}
	ips, err := r.lookup(ctx, name)
	if err != nil {
		return nil, err
	}
	var out []netip.AddrPort
	for _, ip := range ips {
		// never back to us
		if ip = ip.Unmap(); !routeNet.Contains(ip) && !ip.IsUnspecified() {
			out = append(out, netip.AddrPortFrom(ip, id.LocalPort))
		}
	}
	return out, nil
}

func (r *router) tcp(req *tcp.ForwarderRequest) {
	id := req.ID()
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	up, err := func() (net.Conn, error) {
		if dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice()); dst == RouteDNS && id.LocalPort == 53 && len(r.dns) > 0 {
			return r.dialDNS(ctx, "tcp", r.dns[0]) // an answer too long for UDP
		}
		to, err := r.target(ctx, id)
		if err != nil {
			return nil, err
		}
		if len(to) == 0 {
			return nil, errors.New("no address")
		}
		// the phone's own line and nothing else: not the upstream proxy the tunnel may take
		return happyEyeballs(ctx, interleave(to), func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			return dialOne(ctx, Outbound{}, a.String())
		})
	}()
	if err != nil {
		req.Complete(true) // refused, at once
		return
	}
	var wq waiter.Queue
	ep, terr := req.CreateEndpoint(&wq)
	req.Complete(terr != nil)
	if terr != nil {
		_ = up.Close()
		return
	}
	ep.SocketOptions().SetKeepAlive(true)
	c := gonet.NewTCPConn(&wq, ep)
	defer context.AfterFunc(r.ctx, func() { _ = c.Close(); _ = up.Close() })()
	join(c, up)
}

// join copies both ways until both have ended; one side's end is passed on as such.
func join(a, b net.Conn) {
	done := make(chan struct{})
	cp := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok && err == nil {
			_ = cw.CloseWrite()
		} else {
			// broken: both ends know it
			_ = dst.Close()
			_ = src.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
	_ = a.Close()
	_ = b.Close()
}

func (r *router) udp(req *udp.ForwarderRequest) bool {
	id := req.ID()
	if r.flows.Add(1) > routeFlows {
		r.flows.Add(-1)
		return true
	}
	var wq waiter.Queue
	ep, err := req.CreateEndpoint(&wq) // takes this packet
	if err != nil {
		r.flows.Add(-1)
		return true
	}
	c := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer r.flows.Add(-1)
		defer c.Close()
		ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
		to, err := r.target(ctx, id)
		cancel()
		if err != nil || len(to) == 0 {
			return
		}
		// v4 first: every line has it
		best := to[0]
		for _, t := range to {
			if t.Addr().Is4() {
				best = t
				break
			}
		}
		up, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(best))
		if err != nil {
			return
		}
		defer up.Close()
		defer context.AfterFunc(r.ctx, func() { _ = c.Close(); _ = up.Close() })()
		var last atomic.Int64
		last.Store(time.Now().UnixNano())
		cp := func(dst, src net.Conn) {
			b := getBuf()
			defer putBuf(b)
			for {
				_ = src.SetReadDeadline(time.Unix(0, last.Load()).Add(routeIdle))
				n, err := src.Read(*b)
				if err != nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < routeIdle {
						continue // the other way is alive
					}
					break
				}
				last.Store(time.Now().UnixNano())
				if _, err := dst.Write((*b)[:n]); err != nil {
					break
				}
			}
			_ = c.Close()
			_ = up.Close()
		}
		done := make(chan struct{})
		go func() { cp(up, c); close(done) }()
		cp(c, up)
		<-done
	}()
	return true
}
