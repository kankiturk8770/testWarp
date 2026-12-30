package core

import (
	"context"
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
	if st.Way != want.Way || st.Path != want.Path || st.Detail != want.Detail || st.Gateway != want.Gateway || st.Inner != "" || st.Stage != "" {
		t.Fatalf("status %+v\nwant %+v\n%s", st, want, DrainLog())
	}
	long := strings.Repeat("x", 6000)
	if got := getFrom(t, socks, ip, long); got != "hello /"+long {
		t.Fatalf("got %d bytes", len(got))
	}
}

// M-H2 is one TCP connection: the config carries all of it where that is allowed, and where it is not the
// reason is told at once, without a try.
func TestHTTP2StaysOnTheConfig(t *testing.T) {
	r := newHandoffRig(t)
	s, socks := r.start(t, "auto", func(c *Config) { c.H2 = true })
	wants(t, s, socks, farIP, Status{Way: "whole", Path: "helper", Detail: "MASQUE HTTP/2", Gateway: r.boot.String()})
	s.Stop()
	start := time.Now()
	s, _ = r.start(t, "handshake", func(c *Config) { c.H2 = true })
	waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
	if st := s.Status(); st.Code != "HANDOFF_TCP" || !strings.Contains(st.ErrorFa, "TCP") || time.Since(start) > time.Second || st.Why == nil || st.Why.Cause != causeTCP {
		t.Fatalf("after %v: %+v", time.Since(start), st)
	}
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
		s, socks := r.start(t, "auto", team)
		wants(t, s, socks, farIP, Status{Way: "whole", Path: "helper", Detail: "MASQUE HTTP/2", Gateway: r.boot.String()})
		if m := loadMemory(r.dir).Last["country/masque/team"]; m.Level != "" {
			t.Fatalf("the way through the config is no way to start with: %+v", m)
		}
	})
	t.Run("handshake only", func(t *testing.T) {
		r, team := setup(t)
		r.gw.block.Store(true)
		askOwnSite = func(context.Context) (*Trace, error) { return &Trace{Colo: "OWN"}, nil } // (the rig puts the real one back)
		s, _ := r.start(t, "handshake", team)
		start := time.Now()
		waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
		// a line on which nothing comes back is no better with the next gateway
		if st := s.Status(); st.Code != "HANDOFF_FAILED" || !strings.Contains(st.Error, "the config's TST, yours OWN") || time.Since(start) > 6*time.Second {
			t.Fatalf("after %v: status %+v", time.Since(start), st)
		}
		if w := s.Status().Why; w == nil || w.Cause != causeLineMute || w.Moves == 0 || w.Sent == 0 || w.Own != 0 || w.Shook == 0 || w.ConfigSite != "TST" || w.LineSite != "OWN" || w.LineMS != 0 {
			t.Fatalf("%+v", w)
		}
	})
}

func TestWaysOf(t *testing.T) {
	for _, c := range []struct {
		transport string
		h2        bool
		mode      string
		want      string
	}{
		{"masque", false, "handshake", "[{move handshake}]"},
		{"masque", false, "auto", "[{move handshake} {whole all}]"},
		{"masque", true, "handshake", "[]"},
		{"masque", true, "auto", "[{whole all}]"},
		{"masque", true, "all", "[{whole all}]"},
		{"wg", false, "handshake", "[{move handshake}]"},
		{"wg", false, "auto", "[{move auto}]"},
		{"wg", false, "all", "[{whole all}]"},
		{"gool", false, "all", "[{ all}]"},
	} {
		if got := fmt.Sprint(waysOf(c.transport, c.h2, c.mode)); got != c.want {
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
	if st := s.Status(); st.Code != "HELPER_FAILED" || !strings.Contains(st.Error, errBootLost.Error()) || time.Since(start) > 5*time.Second || st.Why.Cause != causeConfReset {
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
	if st := s.Status(); st.State != "failed" || st.Code != "HANDSHAKE_TIMEOUT" || st.Why == nil || st.Why.Cause != causeSilent || st.Why.Tried != 1 {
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
