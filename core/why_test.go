package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// What the config's server does wrong is told apart, by AWG's way through it (UDP) and by MASQUE's (TCP).
func TestCauseOfAConfig(t *testing.T) {
	old := bootBudget
	bootBudget = 1500 * time.Millisecond
	oldDial := configDial
	configDial = 1500 * time.Millisecond
	t.Cleanup(func() { bootBudget, configDial = old, oldDial })
	serve := func(f func(net.Conn)) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); f(c) }()
			}
		}()
		return l.Addr().String()
	}
	silent := serve(func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	cut := serve(func(c net.Conn) { _, _ = c.Read(make([]byte, 100)) })
	web := serve(func(c net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
		}
	})
	id := "11111111-2222-3333-4444-555555555555"
	r := newHandoffRig(t)
	w := newConfigWGRig(t)
	for name, c := range map[string]struct{ config, cause string }{
		"nobody":    {"vless://" + id + "@" + freeTCPAddr(t) + "?security=tls&sni=a.example", causeConfRefused},
		"silent":    {"vless://" + id + "@" + silent + "?security=tls&sni=a.example", causeConfSilent},
		"cut":       {"vless://" + id + "@" + cut + "?security=tls&sni=a.example", causeConfReset},
		"websocket": {"vless://" + id + "@" + web + "?type=ws&path=/x&security=none", causeConfHTTP},
		"password":  {"socks5://u:wrong@" + r.helper.addr, causeConfAuth},
	} {
		t.Run(name, func(t *testing.T) {
			for _, start := range []func() *Session{
				func() *Session {
					s, _ := r.start(t, "", func(x *Config) { x.Helper.Config, x.Helper.Boot = c.config, []string{r.boot.String()} })
					return s
				},
				func() *Session {
					s, _ := w.start(t, "", func(x *Config) { x.Helper.Config = c.config })
					return s
				},
			} {
				s := start()
				waitFor(t, "no failure", func() bool { return s.Status().State == "failed" })
				st := s.Status()
				if st.Code != "HELPER_FAILED" || st.Why == nil || st.Why.Cause != c.cause || st.Why.Said == "" || strings.Contains(st.Why.Said, "127.0.0.1") || strings.Contains(st.Why.Said, "helper") {
					t.Fatalf("%s: %+v %+v\n%s", st.Code, st.Error, st.Why, DrainLog())
				}
				s.Stop()
			}
		})
	}
}

// The app's patience may end before the session's: what is known so far is there all the time, and a tunnel
// that is up leaves none of it to the next failure.
func TestCauseWhileConnecting(t *testing.T) {
	r := newHandoffRig(t)
	s, _ := r.start(t, "", func(c *Config) {
		c.Helper = nil
		c.Peers = []string{netip.AddrPortFrom(r.peer.Addr(), uint16(freeUDPPort(t))).String(), r.peer.String()}
		c.PeerWait, c.Health, c.VerifyWait, c.Reconnect = 1, 1, 1, 1
	})
	waitFor(t, "nothing told", func() bool {
		st := s.Status()
		return st.State == "connecting" && st.Why != nil && st.Why.Cause == causeSilent && st.Why.Tried == 1
	})
	if st := waitReady(t, s); st.Why != nil || s.why.Tried != 0 {
		t.Fatalf("%+v %+v", st, s.why)
	}
}
