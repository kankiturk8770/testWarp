package core

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 0.23.0 on a phone: a tunnel that had just moved answered one small question and then nothing, not even a
// ping, on seven of ten tries; it went well when the first tunnel (the one through the config) belonged to
// another device, or the device had been quiet for minutes. Two tunnels of a session never share one now.
func TestCountryWithADeviceForEachTunnel(t *testing.T) {
	for _, c := range []struct {
		name, ip string
		layers   string // whose inner gateway the rig has
		swap     bool
		change   func(*Config, *handoffRig)
		want     Status
	}{
		{"M-H3", farIP, "", false, nil, Status{Way: "move", Detail: "MASQUE HTTP/3"}},
		{"AWG", innerWeb, "gool", false, func(x *Config, r *handoffRig) {
			x.Transport, x.Peers, x.InnerPeers = "wg", x.InnerPeers, nil
		}, Status{Way: "under", Detail: "WireGuard plain"}},
		{"M-H2", innerWeb, "mim", true, func(x *Config, r *handoffRig) {
			x.Transport, x.H2, x.Peers, x.InnerPeers = "masque", true, x.InnerPeers, nil
		}, Status{Way: "under", Detail: "MASQUE HTTP/2"}},
		{"Gool", innerWeb, "gool", false, nil, Status{Detail: "Gool · MASQUE HTTP/3 → WireGuard plain"}},
		{"MiM", innerWeb, "mim", false, nil, Status{Detail: "MASQUE in MASQUE · MASQUE HTTP/3 → MASQUE HTTP/2"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newHandoffRig(t)
			shareTheWayBack(t)
			masqueAccount(t, r.dir, personalFirst, oneCert.key)
			var layered func(*Config)
			if c.layers != "" {
				layered = layersOn(t, r, c.layers)
			}
			if c.swap {
				swapMasque(t, r)
			}
			s, socks := r.start(t, "handshake", func(x *Config) {
				x.Helper.Outer = []string{r.peer.String()}
				if layered != nil {
					layered(x)
				}
				if c.change != nil {
					c.change(x, r)
				}
			})
			st := waitReady(t, s)
			if st.Way != c.want.Way || st.Detail != c.want.Detail || st.Path != "direct" {
				t.Fatalf("status %+v\n%s", st, DrainLog())
			}
			long := strings.Repeat("x", 6000)
			if got := getFrom(t, socks, c.ip, long); got != "hello /"+long {
				t.Fatalf("got %d bytes", len(got))
			}
			waitFor(t, "the helper stays connected", func() bool { return r.helper.open.Load() == 0 })
		})
	}
}

// What tunnel stays open at the gateway after it has ended here stands in the way of the device's next one:
// every tunnel says goodbye, the inner one while the outer still carries it, and one that did not live on
// the own line by the way it came.
func TestEveryTunnelSaysGoodbye(t *testing.T) {
	gone := func(t *testing.T, r *handoffRig, files ...string) {
		t.Helper()
		end := time.Now().Add(1500 * time.Millisecond)
		for _, f := range files {
			for tunnelsOf(t, filepath.Join(r.dir, f)) != 0 {
				if time.Now().After(end) {
					t.Fatalf("%s: %d tunnels left at the gateway\n%s", f, tunnelsOf(t, filepath.Join(r.dir, f)), DrainLog())
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	t.Run("two layers", func(t *testing.T) {
		for _, kind := range []string{"MASQUE HTTP/3", "MASQUE HTTP/2"} {
			r := newHandoffRig(t)
			mim := layersOn(t, r, "mim")
			s, _ := r.start(t, "handshake", func(c *Config) {
				mim(c)
				if kind == "MASQUE HTTP/3" {
					c.Helper = nil // the inner one is HTTP/3 only in a tunnel that did not move
				}
			})
			if st := waitReady(t, s); !strings.HasSuffix(st.Detail, "→ "+kind) {
				t.Fatalf("status %+v", st)
			}
			if tunnelsOf(t, filepath.Join(r.dir, "masque2.json")) != 1 {
				t.Fatal("no inner tunnel at the gateway")
			}
			start := time.Now()
			s.Stop()
			if d := time.Since(start); d > time.Second {
				t.Fatalf("the end took %v", d)
			}
			gone(t, r, "masque.json", "masque2.json")
		}
	})
	t.Run("not moved", func(t *testing.T) {
		r := newHandoffRig(t)
		masqueAccount(t, r.dir, personalFirst, oneCert.key)
		r.gw.block.Store(true)
		s, _ := r.start(t, "handshake", nil)
		waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
		gone(t, r, "masque.json", personalFirst)
	})
}

// A flow on the own line that takes the first packets and is silent then is no way to live on: the
// connection goes on to another one while the first tunnel still stands.
func TestMoveLeavesASocketThatGoesSilent(t *testing.T) {
	r := newHandoffRig(t)
	masqueAccount(t, r.dir, personalFirst, oneCert.key)
	oldBudget, oldSilent := moveBudget, moveSilent
	moveBudget, moveSilent = 8*time.Second, 700*time.Millisecond
	t.Cleanup(func() { moveBudget, moveSilent = oldBudget, oldSilent })
	q := &quietFlows{flows: 1, packets: 3, seen: map[string]int{}}
	r.gw.quiet.Store(q)
	s, socks := r.start(t, "handshake", nil)
	if st := waitReady(t, s); st.Path != "direct" {
		t.Fatalf("status %+v", st)
	}
	if got := getViaSocks(t, socks, "q"); got != "hello /q" {
		t.Fatalf("got %q", got)
	}
	if l := DrainLog(); strings.Count(l, "went silent") != 1 {
		t.Fatalf("log:\n%s", l)
	}
	if r.helper.all.Load() != 1 {
		t.Fatalf("%d connections through the helper", r.helper.all.Load())
	}
}
