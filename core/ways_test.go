package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// teamAccount saves a Zero Trust team's MASQUE device, which has one tunnel at a time.
func teamAccount(t *testing.T, dir, peerKey, v4 string) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	a := &Account{Kind: "masque", ID: "z", Token: "t", Team: "x", PrivateKey: base64.StdEncoding.EncodeToString(der), PeerPublic: peerKey, V4: v4}
	const name = "team-x-masque.json"
	if err := a.Save(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	oneTunnel.Lock()
	oneTunnel.of = map[string]func(){string(pub): nil}
	oneTunnel.Unlock()
	t.Cleanup(func() { oneTunnel.Lock(); oneTunnel.of = nil; oneTunnel.Unlock() })
	return name
}

// innerWeb is the check page behind the inner tunnel.
const innerWeb = "10.8.0.1"

// wants checks a session that is up, and that whole pages come through it.
func wants(t *testing.T, s *Session, socks, ip string, want Status) {
	t.Helper()
	st := waitReady(t, s)
	if st.Way != want.Way || st.Path != want.Path || st.Detail != want.Detail || st.Gateway != want.Gateway || st.Outer != want.Outer || st.Inner != "" || st.Stage != "" {
		t.Fatalf("status %+v\nwant %+v\n%s", st, want, DrainLog())
	}
	long := strings.Repeat("x", 6000)
	if got := getFrom(t, socks, ip, long); got != "hello /"+long {
		t.Fatalf("got %d bytes", len(got))
	}
}

// WireGuard and Amnezia cannot move, so they run inside a personal HTTP/3 tunnel that did.
func TestCountryUnderWireGuard(t *testing.T) {
	disguise := &AWG{Jc: 3, Jmin: 20, Jmax: 40, I: []string{"<r 60>"}}
	for _, c := range []struct {
		name, mode, detail string
		awg                *AWG
		small              bool
	}{
		{"plain", "", "WireGuard plain", nil, false},
		{"amnezia", "auto", "Amnezia · full disguise", disguise, false},
		{"small packets", "", "WireGuard plain", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newHandoffRig(t)
			if c.small {
				r.gw.max.Store(1230)
			}
			gool := layersOn(t, r, "gool")
			s, socks := r.start(t, c.mode, func(x *Config) {
				gool(x)
				x.Transport, x.Peers, x.InnerPeers, x.AWG, x.Helper.Outer = "wg", x.InnerPeers, nil, c.awg, []string{r.peer.String()}
			})
			wants(t, s, socks, innerWeb, Status{Way: "under", Path: "direct", Detail: c.detail, Gateway: farIP + ":2408", Outer: r.peer.String()})
			waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
			m := loadMemory(r.dir)
			if m.Last["country/wg"].Gateway != farIP+":2408" || m.Last[outerMem].Gateway != r.peer.String() || len(m.Last["wg"].Gateway) != 0 {
				t.Fatalf("remembered %+v", m.Last)
			}
		})
	}
	// the config carries it all: asked for, or because nothing moves
	for _, mode := range []string{"all", "auto"} {
		t.Run("through the config, "+mode, func(t *testing.T) {
			r := newHandoffRig(t)
			r.gw.block.Store(true)
			r.webOnFirst(t)
			s, socks := r.start(t, mode, func(x *Config) {
				x.Transport, x.Peers, x.Helper.Outer = "wg", []string{farIP + ":2408"}, []string{r.peer.String()}
				x.VerifyURLs = []string{"http://" + innerWeb + "/cdn-cgi/trace"}
			})
			wants(t, s, socks, innerWeb, Status{Way: "under", Path: "helper", Detail: "WireGuard plain", Gateway: farIP + ":2408", Outer: r.boot.String()})
		})
	}
}

// swapMasque makes the inner account of layersOn("mim") the session's own, and the rig's the one under it.
func swapMasque(t *testing.T, r *handoffRig) {
	t.Helper()
	a, err1 := LoadAccount(filepath.Join(r.dir, "masque.json"))
	b, err2 := LoadAccount(filepath.Join(r.dir, "masque2.json"))
	if err1 != nil || err2 != nil || a.Save(filepath.Join(r.dir, "masque2.json")) != nil || b.Save(filepath.Join(r.dir, "masque.json")) != nil {
		t.Fatal(err1, err2)
	}
}

func TestCountryUnderHTTP2(t *testing.T) {
	r := newHandoffRig(t)
	mim := layersOn(t, r, "mim")
	swapMasque(t, r)
	s, socks := r.start(t, "auto", func(c *Config) {
		mim(c)
		c.Transport, c.H2, c.Peers, c.InnerPeers, c.Helper.Outer = "masque", true, c.InnerPeers, nil, []string{r.peer.String()}
	})
	wants(t, s, socks, innerWeb, Status{Way: "under", Path: "direct", Detail: "MASQUE HTTP/2", Gateway: farIP + ":443", Outer: r.peer.String()})
	waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
}

// 0.21.1 on a phone: with a team's device in both tunnels, the handshake of the second ended the first,
// and itself with it, every time.
func TestCountryOfATeamDevice(t *testing.T) {
	setup := func(t *testing.T) (*handoffRig, func(*Config)) {
		r := newHandoffRig(t)
		name := teamAccount(t, r.dir, oneCert.key, nearIP)
		return r, func(c *Config) { c.MasqueAccount, c.Remember = name, ptr(true) }
	}
	t.Run("move", func(t *testing.T) {
		r, team := setup(t)
		s, socks := r.start(t, "auto", team)
		wants(t, s, socks, farIP, Status{Way: "move", Path: "direct", Detail: "MASQUE HTTP/3", Gateway: r.peer.String()})
		if m := loadMemory(r.dir).Last["country/masque/team"]; m.Level != "move" || m.Gateway != r.peer.String() {
			t.Fatalf("remembered %+v", m)
		}
	})
	t.Run("whole", func(t *testing.T) {
		r, team := setup(t)
		r.gw.block.Store(true)
		s, socks := r.start(t, "auto", func(c *Config) { team(c); c.Helper.Outer = []string{r.peer.String()} })
		wants(t, s, socks, farIP, Status{Way: "whole", Path: "helper", Detail: "MASQUE HTTP/2", Gateway: r.boot.String()})
		if m := loadMemory(r.dir).Last["country/masque/team"]; m.Level != "" {
			t.Fatalf("the way through the config is no way to start with: %+v", m)
		}
	})
	t.Run("handshake only", func(t *testing.T) {
		r, team := setup(t)
		r.gw.block.Store(true)
		s, _ := r.start(t, "handshake", func(c *Config) { team(c); c.Helper.Outer = []string{r.peer.String()} })
		start := time.Now()
		waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
		// two ways of 4.8 s: the question where the own line comes out costs nothing on top
		if st := s.Status(); st.Code != "HANDOFF_FAILED" || !strings.Contains(st.Error, "the config's TST, yours OWN") || time.Since(start) > 12*time.Second {
			t.Fatalf("after %v: status %+v", time.Since(start), st)
		}
	})
	// the team's gateway answers only from inside a tunnel that has moved
	t.Run("under", func(t *testing.T) {
		r := newHandoffRig(t)
		mim := layersOn(t, r, "mim")
		name := teamAccount(t, r.dir, oneCert.key, "10.8.0.2")
		change := func(c *Config) {
			mim(c)
			c.Transport, c.MasqueAccount, c.Peers, c.InnerPeers, c.Helper.Outer = "masque", name, c.InnerPeers, nil, []string{r.peer.String()}
		}
		s, socks := r.start(t, "handshake", change)
		want := Status{Way: "under", Path: "direct", Detail: "MASQUE HTTP/2", Gateway: farIP + ":443", Outer: r.peer.String()}
		wants(t, s, socks, innerWeb, want)
		s.Stop()
		// the way that worked leads next time
		start := time.Now()
		DrainLog()
		s, socks = r.start(t, "handshake", change)
		wants(t, s, socks, innerWeb, want)
		if l := DrainLog(); strings.Contains(l, "way «") {
			t.Fatalf("another way was tried first (%v)\n%s", time.Since(start), l)
		}
	})
}

func TestWaysOf(t *testing.T) {
	for _, c := range []struct {
		transport string
		h2, team  bool
		mode      string
		want      string
	}{
		{"masque", false, false, "handshake", "[{move handshake}]"},
		{"masque", false, false, "auto", "[{move auto}]"},
		{"masque", false, true, "handshake", "[{move handshake} {under handshake}]"},
		{"masque", false, true, "auto", "[{move handshake} {under handshake} {whole all}]"},
		{"masque", true, false, "auto", "[{under handshake} {whole all}]"},
		{"masque", true, true, "all", "[{whole all}]"},
		{"wg", false, true, "auto", "[{under auto}]"},
		{"gool", false, false, "all", "[{ all}]"},
	} {
		if got := fmt.Sprint(waysOf(c.transport, c.h2, c.team, c.mode)); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

// A first tunnel that is lost is told of at once, is no reason to give up on the config, and says why.
func TestFirstTunnelLost(t *testing.T) {
	r := newHandoffRig(t)
	// the session's own device may have one tunnel: what 0.21.1 did with a team's
	acc, _ := LoadAccount(filepath.Join(r.dir, "masque.json"))
	key, _ := acc.MasqueKey()
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	oneTunnel.Lock()
	oneTunnel.of = map[string]func(){string(pub): nil}
	oneTunnel.Unlock()
	t.Cleanup(func() { oneTunnel.Lock(); oneTunnel.of = nil; oneTunnel.Unlock() })
	start := time.Now()
	s, _ := r.start(t, "handshake", nil)
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	if st := s.Status(); st.Code != "HELPER_FAILED" || !strings.Contains(st.Error, errBootLost.Error()) || time.Since(start) > 5*time.Second {
		t.Fatalf("%v: %+v\n%s", time.Since(start), st, DrainLog())
	}
}

// 0.21.1 on a phone: closing the phone's TUN ended the session's context before its error was kept, so
// the screen said something else 65 seconds later.
func TestAFailureWithATunIsTold(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	dir := t.TempDir()
	_, key := serverCert(t)
	masqueAccount(t, dir, "masque.json", key)
	raw, _ := jsonMarshal(Config{Transport: "masque", Accounts: dir, TunFd: fds[0], PeerWait: 1,
		Peers: []string{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freeUDPPort(t))).String()}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	select {
	case <-s.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("did not give up")
	}
	if st := s.Status(); st.State != "failed" || st.Code != "HANDSHAKE_TIMEOUT" {
		t.Fatalf("status %+v", st)
	}
}

// Cloudflare no longer knows the device: the account's file is told, so the app can make it anew.
func TestRefusedAccountIsNamed(t *testing.T) {
	for _, team := range []string{"", "x"} {
		acc := &Account{Team: team, file: "masque.json"}
		err := refused(acc, fmt.Errorf("tls: %w", errUnknownDevice))
		s := &Session{}
		s.noteRefused(err)
		if want := map[string]string{"": "masque.json", "x": ""}[team]; s.Status().BadAccount != want || ErrCode(err) != "DEVICE_UNKNOWN" {
			t.Fatalf("%q: %+v, %v", team, s.Status(), err)
		}
	}
}
