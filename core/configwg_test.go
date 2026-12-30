package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
)

// wgGate is a gateway's socket that knows the packets that came through the config from the own line's.
type wgGate struct {
	conn.Bind
	config func(port uint16) bool
	// what it hears from the own line: nothing with deaf, and nothing more after so many packets with tires
	deaf  atomic.Bool
	tires atomic.Int64
	// no data of the own line's, unless the device's id (id) is in it; its handshakes are answered
	strict atomic.Bool
	id     atomic.Pointer[[3]byte]
	// by the config, by the own line: handshakes and data
	shakes, data [2]atomic.Int64
}

func (g *wgGate) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := g.Bind.Open(port)
	for i, fn := range fns {
		fns[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			for j := range n {
				ap, _ := netip.ParseAddrPort(eps[j].DstToString())
				known := false
				if p, id := packets[j][:sizes[j]], g.id.Load(); id != nil && len(p) >= 32 && p[0] >= 1 && p[0] <= 4 && [3]byte(p[1:4]) == *id {
					p[1], p[2], p[3], known = 0, 0, 0, true
				}
				own := 1
				if g.config(ap.Port()) {
					own = 0
				}
				switch p := packets[j][:sizes[j]]; {
				case len(p) == 148 && p[0] == 1:
					g.shakes[own].Add(1)
				case isData(p) && p[1]|p[2]|p[3] == 0:
					g.data[own].Add(1)
				}
				if t := g.tires.Load(); own == 1 && (g.deaf.Load() || (t > 0 && g.data[1].Load() > t)) {
					sizes[j] = 0
				}
				if p := packets[j][:sizes[j]]; own == 1 && isData(p) && g.strict.Load() {
					if !known {
						sizes[j] = 0
					}
				}
			}
			return n, err
		}
	}
	return fns, p, err
}

// setClientID gives the rig's account the id Cloudflare gives a device.
func setClientID(t *testing.T, dir string, id []byte) {
	t.Helper()
	acc, err := LoadAccount(filepath.Join(dir, "wg.json"))
	if err != nil {
		t.Fatal(err)
	}
	acc.ClientID = base64.StdEncoding.EncodeToString(id)
	if err := acc.Save(filepath.Join(dir, "wg.json")); err != nil {
		t.Fatal(err)
	}
}

type configWGRig struct {
	dir    string
	helper *socksHelper
	gate   *wgGate
	port   int
}

func newConfigWGRig(t *testing.T) *configWGRig {
	t.Helper()
	oldAsk, oldAskWait, oldRest, oldLine := udpAsk, udpAskWait, configRest, askOwnSite
	udpAsk, udpAskWait, configRest = []netip.AddrPort{udpEchoServer(t)}, time.Second, 600*time.Millisecond
	r := &configWGRig{dir: t.TempDir(), helper: newSocksHelper(t), port: freeUDPPort(t)}
	r.gate = &wgGate{Bind: conn.NewDefaultBind(), config: func(p uint16) bool { _, ok := r.helper.relays.Load(int(p)); return ok }}
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pub := wgServerBind(t, r.gate, uint16(r.port), farStack(t), priv.PublicKey().Bytes(), nearIP)
	writeWGAccount(t, r.dir, "wg.json", priv, pub, r.port)
	t.Cleanup(func() { udpAsk, udpAskWait, configRest, askOwnSite = oldAsk, oldAskWait, oldRest, oldLine })
	return r
}

func (r *configWGRig) gateway() string { return fmt.Sprintf("127.0.0.1:%d", r.port) }

func (r *configWGRig) start(t *testing.T, mode string, change func(*Config)) (*Session, string) {
	t.Helper()
	socks := freeTCPAddr(t)
	c := Config{Transport: "wg", Accounts: r.dir, TunFd: -1, Socks: socks, Peers: []string{r.gateway()}, Remember: ptr(true),
		VerifyURLs: []string{"http://" + farIP + "/cdn-cgi/trace"}, Reconnect: 1,
		Helper: &HelperCfg{Config: "socks5://u:p@" + r.helper.addr, Mode: mode}}
	if change != nil {
		change(&c)
	}
	raw, _ := jsonMarshal(c)
	DrainLog()
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s, socks
}

func pageComes(t *testing.T, socks string) {
	t.Helper()
	long := strings.Repeat("x", 6000)
	if got := getFrom(t, socks, farIP, long); got != "hello /"+long {
		t.Fatalf("got %d bytes", len(got))
	}
}

// AWG and WG by themselves: the handshake through the config, the traffic by the own line, the config off;
// and on for a moment when a new key is due.
func TestWireGuardLeavesTheConfig(t *testing.T) {
	disguise := &AWG{Jc: 3, Jmin: 20, Jmax: 40, I: []string{"<r 60>"}}
	for _, c := range []struct {
		name, mode, detail string
		awg                *AWG
	}{
		{"WG", "", "WireGuard plain", nil},
		{"AWG", "auto", "Amnezia · full disguise", disguise},
	} {
		t.Run(c.name, func(t *testing.T) {
			slept := fakeSleep(t)
			r := newConfigWGRig(t)
			// «plain» worked once: no reason to give the user something else than Amnezia
			updateMemory(r.dir, func(m *memory) {
				m.Levels[levelKey("wg/config", r.gateway())] = memLevel{"plain", time.Now().Unix()}
			})
			start := time.Now()
			s, socks := r.start(t, c.mode, func(x *Config) { x.AWG = c.awg })
			st := waitReady(t, s)
			if st.Way != "move" || st.Path != "direct" || st.Detail != c.detail || st.Gateway != r.gateway() || !st.HelperOn || time.Since(start) > 2*time.Second {
				t.Fatalf("after %v: %+v\n%s", time.Since(start), st, DrainLog())
			}
			pageComes(t, socks)
			waitFor(t, "the config stays on", func() bool { return r.helper.open.Load() == 0 && !s.Status().HelperOn })
			by := r.gate.data[0].Load()
			pageComes(t, socks)
			g := r.gate
			if g.shakes[0].Load() == 0 || g.shakes[1].Load() != 0 || g.data[0].Load() != by || by > 3 || g.data[1].Load() < 10 {
				t.Fatalf("handshakes %d by the config and %d by the own line, data %d and %d", g.shakes[0].Load(), g.shakes[1].Load(), g.data[0].Load(), g.data[1].Load())
			}
			if log := DrainLog(); !strings.Contains(log, "the config is off") || !strings.Contains(log, "on your own line in") {
				t.Fatal(log)
			}
			m := loadMemory(r.dir)
			for k, l := range m.Last {
				if !strings.HasPrefix(k, "country/wg/") || l.Level != wayMove || l.Gateway != r.gateway() {
					t.Fatalf("remembered %+v", m.Last)
				}
			}
			// a new key: what WireGuard does every two minutes, asked for by the phone waking up
			time.Sleep(time.Until(start.Add(5500 * time.Millisecond)))
			had, all := g.shakes[0].Load(), r.helper.all.Load()
			slept.Add(int64(time.Hour))
			waitFor(t, "no new handshake through the config", func() bool { return g.shakes[0].Load() > had })
			waitFor(t, "the config stays on after it", func() bool { return r.helper.open.Load() == 0 })
			pageComes(t, socks)
			if r.helper.all.Load() != all+1 || g.shakes[1].Load() != 0 || s.Status().Connects != 1 || s.Status().HelperOn {
				t.Fatalf("%d connections to the config for one handshake; %+v\n%s", r.helper.all.Load()-all, s.Status(), DrainLog())
			}
			s.Stop()
			waitFor(t, "connections to the config are left", func() bool { return r.helper.open.Load() == 0 })
		})
	}
}

// A gateway that hears nothing from the own line: «handshake» says so soon, «auto» goes on through the config
// and does not try again the next time.
func TestWireGuardThatCannotLeave(t *testing.T) {
	t.Run("handshake", func(t *testing.T) {
		r := newConfigWGRig(t)
		r.gate.deaf.Store(true)
		askOwnSite = func(context.Context) (*Trace, error) { return &Trace{Colo: "OWN"}, nil }
		start := time.Now()
		s, _ := r.start(t, "handshake", nil)
		waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
		st := s.Status()
		if st.Code != "HANDOFF_FAILED" || time.Since(start) > 6*time.Second {
			t.Fatalf("after %v: %+v\n%s", time.Since(start), st, DrainLog())
		}
		if log := DrainLog(); !strings.Contains(log, "the gateway did not follow to your own line") || !strings.Contains(log, "cause: line_deaf: main hop: 1 gateways asked") {
			t.Fatal(log)
		}
		if w := st.Why; w == nil || w.Cause != causeLineDeaf || w.LineMS != -1 || w.Moves != 1 || w.Sent == 0 || w.Own != 0 || w.BackMS == 0 || w.ConfigMS == 0 || w.ConfigUDP != "yes" || w.LineSite != "OWN" {
			t.Fatalf("%+v", w)
		}
	})
	// the line is open, and the session made elsewhere is not taken: at another site, or at the same one
	for site, cause := range map[string]string{"FRA": causeOtherSite, "TST": causeSameSite, "": causeNotTaken} {
		t.Run("strict "+site, func(t *testing.T) {
			old := apartWait
			apartWait = 500 * time.Millisecond
			defer func() { apartWait = old }()
			r := newConfigWGRig(t)
			r.gate.strict.Store(true)
			askOwnSite = func(context.Context) (*Trace, error) { return &Trace{Colo: site}, nil }
			s, _ := r.start(t, "handshake", nil)
			waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
			st := s.Status()
			if w := st.Why; st.Code != "HANDOFF_FAILED" || w == nil || w.Cause != cause || w.LineMS <= 0 || w.Moves != 1 || w.WithID != "" || w.Tried != 1 || w.Shook != 1 || w.ConfigSite != "TST" || w.LineSite != site {
				t.Fatalf("%+v %+v\n%s", st, w, DrainLog())
			}
		})
	}
	// as one that wants the device's id in the packets would
	t.Run("with the id", func(t *testing.T) {
		old := apartWait
		apartWait = 500 * time.Millisecond
		defer func() { apartWait = old }()
		r := newConfigWGRig(t)
		r.gate.strict.Store(true)
		r.gate.id.Store(&[3]byte{7, 8, 9})
		setClientID(t, r.dir, []byte{7, 8, 9})
		s, socks := r.start(t, "handshake", nil)
		wants(t, s, socks, farIP, Status{Way: "move", Path: "direct", Detail: "WireGuard plain", Gateway: r.gateway()})
		pageComes(t, socks)
		if s.Status().Why != nil || !strings.Contains(DrainLog(), "on your own line in") {
			t.Fatalf("%+v", s.Status())
		}
	})
	t.Run("auto", func(t *testing.T) {
		r := newConfigWGRig(t)
		r.gate.deaf.Store(true)
		want := Status{Way: "whole", Path: "helper", Detail: "WireGuard plain", Gateway: r.gateway()}
		s, socks := r.start(t, "auto", nil)
		wants(t, s, socks, farIP, want)
		// the config's connection ends: the tunnel stays, over a new one
		all := r.helper.all.Load()
		r.helper.cut()
		waitFor(t, "the config does not come back", func() bool { return r.helper.all.Load() > all })
		wants(t, s, socks, farIP, want)
		if st := s.Status(); st.Connects != 1 || !st.HelperOn {
			t.Fatalf("%+v\n%s", st, DrainLog())
		}
		s.Stop()
		start := time.Now()
		s, socks = r.start(t, "auto", nil)
		wants(t, s, socks, farIP, want)
		if d := time.Since(start); d > 2*time.Second || !strings.Contains(DrainLog(), "it did not leave this config the last time") {
			t.Fatalf("tried again (%v)", d)
		}
	})
	t.Run("all", func(t *testing.T) {
		r := newConfigWGRig(t)
		s, socks := r.start(t, "all", nil)
		wants(t, s, socks, farIP, Status{Way: "whole", Path: "helper", Detail: "WireGuard plain", Gateway: r.gateway()})
		if n := r.gate.data[1].Load() + r.gate.shakes[1].Load(); n != 0 {
			t.Fatalf("%d packets went by the own line", n)
		}
	})
}

// Tunnels that left the config and go silent there, twice, are no way to live.
func TestWireGuardThatTiresOfTheOwnLine(t *testing.T) {
	r := newConfigWGRig(t)
	r.gate.tires.Store(30)
	s, socks := r.start(t, "auto", func(c *Config) { c.Health, c.VerifyWait = 1, 1 })
	waitReady(t, s)
	pageComes(t, socks)
	waitFor(t, "it does not stay on the config in the end", func() bool {
		if st := s.Status(); st.Path == "helper" && st.State == "ready" {
			return true
		}
		return false
	})
	pageComes(t, socks)
}

// A tunnel that lived on the own line and then never gets there again ends the session after a while, and says why.
func TestWireGuardThatNeverGetsBackToTheOwnLine(t *testing.T) {
	old, oldGap, oldShake := apartWait, lineGap, siteShake
	apartWait, lineGap, siteShake = 400*time.Millisecond, 100*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { apartWait, lineGap, siteShake = old, oldGap, oldShake }) // (after the session's end)
	r := newConfigWGRig(t)
	s, socks := r.start(t, "handshake", func(c *Config) { c.Health, c.VerifyWait = 1, 1 })
	waitReady(t, s)
	pageComes(t, socks)
	r.gate.deaf.Store(true)
	waitFor(t, "it goes on for ever", func() bool { return s.Status().State == "failed" })
	if st := s.Status(); st.Code != "HANDOFF_FAILED" || st.Why == nil || st.Why.Cause != causeLineDeaf {
		t.Fatalf("%+v\n%s", st, DrainLog())
	}
}

// A config without UDP is told of, not the gateways: AWG and WG cannot go through it.
func TestConfigWithoutUDP(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*configWGRig, *Config)
		most time.Duration
	}{
		{"refuses", func(r *configWGRig, _ *Config) { r.helper.noUDP.Store(true) }, time.Second},
		{"loses it", func(r *configWGRig, _ *Config) { r.helper.mute.Store(true) }, 2 * time.Second},
		{"http", func(r *configWGRig, c *Config) { c.Helper.Config = "http://u:p@" + r.helper.addr }, time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newConfigWGRig(t)
			start := time.Now()
			s, _ := r.start(t, "auto", func(x *Config) { c.set(r, x) })
			waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
			cause := causeUDPDropped
			if c.name == "http" {
				cause = causeUDPKind
			}
			if w := s.Status().Why; w == nil || w.Cause != cause || w.ConfigUDP != "no" {
				t.Fatalf("%+v", w)
			}
			if st := s.Status(); st.Code != "HELPER_NO_UDP" || !strings.Contains(st.ErrorFa, "UDP") || time.Since(start) > c.most {
				t.Fatalf("after %v: %+v\n%s", time.Since(start), st, DrainLog())
			}
		})
	}
	t.Run("a gateway that does not answer is another matter", func(t *testing.T) {
		r := newConfigWGRig(t)
		old := configWait
		configWait = 700 * time.Millisecond
		defer func() { configWait = old }()
		s, _ := r.start(t, "auto", func(x *Config) { x.Peers = []string{net.JoinHostPort("127.0.0.1", fmt.Sprint(freeUDPPort(t)))} })
		waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
		if w := s.Status().Why; w == nil || w.Cause != causeSilent || w.ConfigUDP != "yes" || w.Tried != 1 || w.Shook != 0 || w.ConfigMS == 0 {
			t.Fatalf("%+v", w)
		}
		if st := s.Status(); st.Code == "HELPER_NO_UDP" || !strings.Contains(st.Error, "no WireGuard gateway answered") {
			t.Fatalf("%+v", st)
		}
	})
}
