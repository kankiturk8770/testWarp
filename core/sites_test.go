package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
)

// world is a small Cloudflare: gateways whose address leads to one site or another depending on where one
// comes from, and sites of several machines, each with sessions of its own. A packet with a device's id goes
// to the machine of that id, any other to the machine of its flow.
type world struct {
	port   int
	config func(port uint16) bool
	routes map[string][2]string // of a gateway: the site by the config, and by the own line
	sites  map[string]*worldSite
	// handshakes with a device's id in them get no answer
	noIDs atomic.Bool
	// by the config, by the own line: handshakes, and those with an id
	shakes, ids [2]atomic.Int64
}

type worldSite struct {
	machines []netip.AddrPort // the last is that of the id
	mu       sync.Mutex
	flows    map[netip.AddrPort]int
}

const worldMachines = 7

func newWorld(t *testing.T, config func(uint16) bool, dir string, routes map[string][2]string) *world {
	t.Helper()
	w := &world{port: freeUDPPort(t), config: config, routes: routes, sites: map[string]*worldSite{}}
	client, _ := ecdh.X25519().GenerateKey(rand.Reader)
	server, _ := ecdh.X25519().GenerateKey(rand.Reader)
	writeWGAccount(t, dir, "wg.json", client, server.PublicKey().Bytes(), w.port)
	setClientID(t, dir, []byte{7, 8, 9})
	for gw, r := range routes {
		for _, name := range r {
			if name == "" || w.sites[name] != nil {
				continue
			}
			site := &worldSite{flows: map[netip.AddrPort]int{}}
			w.sites[name] = site
			for range worldMachines {
				st, err := NewStack([]netip.Addr{netip.MustParseAddr(farIP)}, 1280, nil)
				if err != nil {
					t.Fatal(err)
				}
				serveSite(t, st, farIP, name)
				t.Cleanup(func() { st.Close() })
				port := freeUDPPort(t)
				wgServerKey(t, server, conn.NewDefaultBind(), uint16(port), st, client.PublicKey().Bytes(), nearIP)
				site.machines = append(site.machines, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)))
			}
		}
		w.listen(t, gw)
	}
	return w
}

func (w *world) gateway(ip string) string { return fmt.Sprintf("%s:%d", ip, w.port) }

func (w *world) listen(t *testing.T, gw string) {
	in, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(w.gateway(gw))))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	type leg struct{ from, machine netip.AddrPort }
	legs := map[leg]*net.UDPConn{}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := in.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			p, own := buf[:n], 1
			if w.config(from.Port()) {
				own = 0
			}
			site := w.sites[w.routes[gw][own]]
			if site == nil || len(p) < 32 || p[0] < 1 || p[0] > 4 {
				continue
			}
			id := p[1]|p[2]|p[3] != 0
			if p[0] == 1 && len(p) == 148 {
				w.shakes[own].Add(1)
				if id {
					w.ids[own].Add(1)
					if w.noIDs.Load() {
						continue
					}
				}
			}
			p[1], p[2], p[3] = 0, 0, 0
			machine := worldMachines - 1
			if !id {
				site.mu.Lock()
				m, ok := site.flows[from]
				if !ok {
					m = len(site.flows) % (worldMachines - 1)
					site.flows[from] = m
				}
				site.mu.Unlock()
				machine = m
			}
			l := leg{from, site.machines[machine]}
			out := legs[l]
			if out == nil {
				if out, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(l.machine)); err != nil {
					continue
				}
				legs[l] = out
				t.Cleanup(func() { out.Close() })
				go func() {
					back := make([]byte, 2048)
					for {
						n, err := out.Read(back)
						if err != nil {
							return
						}
						_, _ = in.WriteToUDPAddrPort(back[:n], from)
					}
				}()
			}
			_, _ = out.Write(p)
		}
	}()
}

func newWorldRig(t *testing.T, routes map[string][2]string) (*configWGRig, *world, func(*Config)) {
	r := newConfigWGRig(t)
	w := newWorld(t, r.gate.config, r.dir, routes)
	askOwnSite = func(context.Context) (*Trace, error) { return &Trace{Colo: "WEB"}, nil }
	return r, w, func(c *Config) {
		c.Peers = nil
		for i := 1; i <= len(routes); i++ {
			c.Peers = append(c.Peers, w.gateway(fmt.Sprintf("127.0.%d.1", i)))
		}
	}
}

// AWG and WG go where the config and the own line meet: at one gateway, or shaking hands at one and sending
// the data to another. The next time they go there at once.
func TestWireGuardGoesWhereBothWaysMeet(t *testing.T) {
	for _, c := range []struct {
		name     string
		routes   map[string][2]string
		gw, line string
	}{
		{"at once", map[string][2]string{"127.0.1.1": {"FRA", "FRA"}, "127.0.2.1": {"LHR", "MXP"}}, "127.0.1.1", ""},
		{"one gateway", map[string][2]string{"127.0.1.1": {"ARN", "FRA"}, "127.0.2.1": {"LHR", "MXP"}, "127.0.3.1": {"VIE", "VIE"}}, "127.0.3.1", "127.0.3.1"},
		{"two gateways", map[string][2]string{"127.0.1.1": {"ARN", "FRA"}, "127.0.2.1": {"FRA", "MXP"}}, "127.0.2.1", "127.0.1.1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, w, change := newWorldRig(t, c.routes)
			want := Status{Way: "move", Path: "direct", Detail: "WireGuard plain", Gateway: w.gateway(c.gw)}
			s, socks := r.start(t, "handshake", change)
			wants(t, s, socks, farIP, want)
			log := DrainLog()
			if c.line != "" && (!strings.Contains(log, "they meet at ") || !strings.Contains(log, "127.0.1 ARN, FRA; 127.0.2 ")) {
				t.Fatal(log)
			}
			if c.line == "" && strings.Contains(log, "sites in") {
				t.Fatal(log)
			}
			waitFor(t, "the config stays on", func() bool { return r.helper.open.Load() == 0 && !s.Status().HelperOn })
			pageComes(t, socks)
			s.Stop()
			start := time.Now()
			s, socks = r.start(t, "handshake", change)
			wants(t, s, socks, farIP, want)
			if log := DrainLog(); time.Since(start) > 2*time.Second || strings.Contains(log, "did not follow") {
				t.Fatalf("%v\n%s", time.Since(start), log)
			}
		})
	}
}

// Where the two ways meet nowhere, the reason says so, range by range; «auto» stays on the config.
func TestWireGuardWhereTheWaysMeetNowhere(t *testing.T) {
	r, w, change := newWorldRig(t, map[string][2]string{"127.0.1.1": {"ARN", "FRA"}, "127.0.2.1": {"LHR", "MXP"}, "127.0.3.1": {"ARN", ""}})
	s, _ := r.start(t, "handshake", change)
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	st := s.Status()
	y := st.Why
	if y == nil || y.Cause != causeOtherSite || y.Moves != 1 || y.WithID != "yes" || y.ConfigSite != "ARN" || y.LineSite != "FRA" || y.Met != "" || len(y.Sites) != 3 {
		t.Fatalf("%+v %+v\n%s", st, y, DrainLog())
	}
	if a, b := y.Sites[1], y.Sites[2]; a.Config != "LHR" || a.Line != "MXP" || b.Config != "ARN" || b.Line != "" {
		t.Fatalf("%+v", y.Sites)
	}
	if log := DrainLog(); !strings.Contains(log, "they meet nowhere") || !strings.Contains(log, "sites (config, own line): 127.0.1 ARN, FRA; 127.0.2 LHR, MXP; 127.0.3 ARN, -") {
		t.Fatal(log)
	}
	// the config's side is known now
	asked := w.shakes[0].Load()
	s, _ = r.start(t, "handshake", change)
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	if n := w.shakes[0].Load() - asked; n != 1 || len(s.Status().Why.Sites) != 3 || s.Status().Why.Sites[1].Config != "LHR" {
		t.Fatalf("%d handshakes by the config; %+v", n, s.Status().Why)
	}
	s, socks := r.start(t, "auto", change)
	wants(t, s, socks, farIP, Status{Way: "whole", Path: "helper", Detail: "WireGuard plain", Gateway: w.gateway("127.0.1.1")})
}

// The look at the sites says so on the screen, and a stop ends it at once.
func TestStopWhileTheSitesAreLookedUp(t *testing.T) {
	routes := map[string][2]string{"127.0.1.1": {"ARN", "FRA"}}
	for i := 2; i < 9; i++ {
		routes[fmt.Sprintf("127.0.%d.1", i)] = [2]string{} // no answer
	}
	r, _, change := newWorldRig(t, routes)
	s, _ := r.start(t, "handshake", change)
	waitFor(t, "the sites were not looked up", func() bool { return s.Status().Stage == "sites" })
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	s.Stop()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the stop took %v", d)
	}
	waitFor(t, "the config stays on", func() bool { return r.helper.open.Load() == 0 })
}

// Gateways that answer no handshake with a device's id in it: it goes without, which is remembered.
func TestWireGuardWithoutTheDevicesID(t *testing.T) {
	r, w, change := newWorldRig(t, map[string][2]string{"127.0.1.1": {"ARN", "FRA"}, "127.0.2.1": {"FRA", "FRA"}})
	w.noIDs.Store(true)
	s, _ := r.start(t, "handshake", change)
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	y := s.Status().Why
	if y == nil || y.Cause != causeSameSite || y.Moves != 2 || y.WithID != "no" || y.Met != "FRA" || y.ConfigSite != "FRA" || y.LineSite != "FRA" {
		t.Fatalf("%+v %+v\n%s", s.Status(), y, DrainLog())
	}
	asked := w.ids[0].Load()
	s, _ = r.start(t, "handshake", change)
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	if n := w.ids[0].Load(); asked != 1 || n != asked {
		t.Fatalf("%d handshakes with the id, then %d", asked, n-asked)
	}
}

// One gateway for both ways comes first, nearest first; then one for each; and none is shaken hands with twice.
func TestWhereTheWaysMeet(t *testing.T) {
	gw := func(n int) netip.AddrPort { return netip.MustParseAddrPort(fmt.Sprintf("10.0.%d.1:2408", n)) }
	row := func(n int, config, line string, ms int) SiteRow {
		r := SiteRow{Net: fmt.Sprintf("10.0.%d.0/24", n), Config: config, Line: line, configMS: ms, lineMS: ms}
		if config != "" {
			r.configGW = gw(n)
		}
		if line != "" {
			r.lineGW = gw(n)
		}
		return r
	}
	for _, c := range []struct {
		name  string
		rows  []SiteRow
		tried netip.AddrPort
		want  string
	}{
		{"nowhere", []SiteRow{row(1, "ARN", "FRA", 9), row(2, "", "MXP", 9), row(3, "LHR", "", 9)}, gw(1), "they meet nowhere"},
		{"nearest first", []SiteRow{row(1, "FRA", "FRA", 90), row(2, "VIE", "VIE", 20)}, gw(9), "they meet at VIE by 10.0.2.1:2408, FRA by 10.0.1.1:2408"},
		{"the one tried", []SiteRow{row(1, "FRA", "FRA", 9), row(2, "ARN", "MXP", 9)}, gw(1), "they meet nowhere"},
		{"no gateway twice", []SiteRow{row(1, "ARN", "FRA", 9), row(2, "FRA", "FRA", 9), row(3, "FRA", "MXP", 9)}, gw(1),
			"they meet at FRA by 10.0.2.1:2408, FRA by 10.0.3.1:2408 and 10.0.1.1:2408"},
		{"three at most", []SiteRow{row(1, "A", "A", 1), row(2, "B", "B", 2), row(3, "C", "C", 3), row(4, "D", "D", 4)}, gw(9),
			"they meet at A by 10.0.1.1:2408, B by 10.0.2.1:2408, C by 10.0.3.1:2408"},
	} {
		if got := pairsText(meet(c.rows, c.tried)); got != c.want {
			t.Errorf("%s: %s", c.name, got)
		}
	}
}

func TestSiteRanges(t *testing.T) {
	ap := netip.MustParseAddrPort
	got := siteRanges([]netip.AddrPort{ap("188.114.99.24:1387"), ap("188.114.99.9:500"), ap("188.114.99.8:500"), ap("8.47.69.117:2408"), ap("[2606:4700:d0::1]:2408")}, true)
	if len(got) != len(ScanPrefixesWG) || got[0].net.String() != "188.114.99.0/24" || len(got[0].gws) != 2 || got[1].gws[0] != ap("8.47.69.117:2408") || got[1].gws[1] != ap("8.47.69.1:2408") {
		t.Fatalf("%v", got)
	}
	// a team's range, and one gateway asked for by hand: nothing else
	if got := siteRanges([]netip.AddrPort{ap("162.159.193.10:2408"), ap("162.159.193.1:955")}, true); len(got) != 1 || len(got[0].gws) != 2 {
		t.Fatalf("%v", got)
	}
	if got := siteRanges([]netip.AddrPort{ap("188.114.99.24:1387")}, false); len(got) != 1 || len(got[0].gws) != 1 {
		t.Fatalf("%v", got)
	}
}
