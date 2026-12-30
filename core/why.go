package core

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// Why is what a session measured about a connection that does not come up, and Cause the one thing it comes
// down to. No protocol gives its place to another one: the user is told, exactly, what went wrong (the app
// says it in Persian, «چرا وصل نشد»; the log has it in English).
type Why struct {
	Cause string `json:"cause,omitempty"`
	// Hop: main, or of a two-layer tunnel outer, inner
	Hop string `json:"hop,omitempty"`
	// gateways that were asked, those that shook hands, the last one, and how long its handshake took
	Tried   int    `json:"tried,omitempty"`
	Shook   int    `json:"shook,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	ShakeMS int    `json:"shake_ms,omitempty"`
	// with a country: how long the way through the config took to open, whether it carries UDP (yes, no; for
	// AWG and WG), and the Cloudflare sites it and the phone's own line reach
	ConfigMS   int    `json:"config_ms,omitempty"`
	ConfigUDP  string `json:"config_udp,omitempty"`
	ConfigSite string `json:"config_site,omitempty"`
	LineSite   string `json:"line_site,omitempty"`
	// leaving the config: how often it was tried; packets sent by the own line, what came by it (and how much
	// of that was large) and what still came by the config; whether the device's id was in the packets from
	// the handshake on (yes, or no: the gateway answers no handshake that has it)
	Moves    int    `json:"moves,omitempty"`
	Sent     int    `json:"sent,omitempty"`
	Own      int    `json:"own,omitempty"`
	OwnLarge int    `json:"own_large,omitempty"`
	Via      int    `json:"via,omitempty"`
	WithID   string `json:"with_id,omitempty"`
	// the Cloudflare sites by address range, once they were looked up; Met: they meet somewhere, and there it was
	// tried too
	Sites []SiteRow `json:"sites,omitempty"`
	Met   string    `json:"met,omitempty"`
	// the same tunnel, back on the config: how long a real request took (0: no answer, or not asked)
	BackMS int `json:"back_ms,omitempty"`
	// a WireGuard handshake of the own line's with the same gateway: how long it took, -1 no answer, 0 not asked
	LineMS int `json:"line_ms,omitempty"`
	// Said is what the config's server (or the network on the way to it) said, without its address
	Said string `json:"said,omitempty"`

	seen, shook map[netip.AddrPort]bool
}

// The causes.
const (
	causeTCP         = "tcp"          // one TCP connection, which ends where it began
	causeUDPKind     = "udp_kind"     // this kind of config has no UDP
	causeUDPDropped  = "udp_dropped"  // its server drops UDP
	causeOtherSite   = "other_site"   // the own line reaches another Cloudflare site, which does not know the session
	causeSameSite    = "same_site"    // the same one, and it does not take the session either
	causeNotTaken    = "not_taken"    // no answer by the own line; the sites are not known
	causeLineDeaf    = "line_deaf"    // the own line gets no WireGuard answer of these gateways at all
	causeLineMute    = "line_mute"    // the same for QUIC
	causeSmallOnly   = "small_only"   // only small packets came by the own line
	causeHalf        = "half"         // the gateway goes on by the config
	causeMovedDead   = "moved_dead"   // it answers there and carries nothing
	causeOwnDied     = "own_died"     // it did live there, and not for long
	causeSilent      = "silent"       // no gateway answered a handshake
	causeNoTraffic   = "no_traffic"   // a handshake, and then nothing
	causeOffline     = "offline"      // the phone has no network
	causeConfDNS     = "conf_dns"     // the config's server: its name does not resolve
	causeConfRefused = "conf_refused" // nobody listens there
	causeConfSilent  = "conf_silent"  // no answer in time
	causeConfReset   = "conf_reset"   // the connection was cut
	causeConfTLS     = "conf_tls"     // its certificate is not good
	causeConfReality = "conf_reality" // REALITY did not recognise the config
	causeConfAuth    = "conf_auth"    // id, password or cipher
	causeConfHTTP    = "conf_http"    // its web server answered something else
	causeConfWorker  = "conf_worker"  // it sits behind Cloudflare, or keeps WARP's addresses closed
	causeConfFar     = "conf_far"     // it works, and no gateway answered through it
	causeConfOther   = "conf_other"
)

// found adds to what is known.
func (s *Session) found(f func(*Why)) {
	s.mu.Lock()
	f(&s.why)
	s.mu.Unlock()
}

// asks counts a gateway a hop turns to; what is known of the hop before goes.
func (s *Session) asks(role string, gw netip.AddrPort) {
	s.found(func(w *Why) {
		if w.Hop != role || w.seen == nil {
			w.Hop, w.Tried, w.Shook, w.ShakeMS = role, 0, 0, 0
			w.seen, w.shook = map[netip.AddrPort]bool{}, map[netip.AddrPort]bool{}
		}
		w.seen[gw] = true
		w.Tried, w.Gateway = len(w.seen), gw.String()
	})
}

func (s *Session) shookHands(gw netip.AddrPort, took time.Duration) {
	s.found(func(w *Why) { w.shakes(gw, took) })
}

func (w *Why) shakes(gw netip.AddrPort, took time.Duration) {
	if w.shook != nil {
		w.shook[gw] = true
		w.Shook, w.ShakeMS = len(w.shook), max(1, int(took.Milliseconds()))
	}
}

// left counts one attempt to leave the config.
func (w *Why) left(sent int64, own, via *wayCount) {
	w.Moves++
	w.Sent += int(sent)
	w.Own += int(own.all.Load())
	w.OwnLarge += int(own.large.Load())
	w.Via += int(via.all.Load())
}

// sitesWait is how long a session that failed waits to hear which Cloudflare sites its two ways reach.
const sitesWait = 1200 * time.Millisecond

// explain is what a session that failed with err tells about it.
func (s *Session) explain(ctx context.Context, err error) Why {
	s.mu.Lock()
	p := s.helper
	s.mu.Unlock()
	if p != nil && errors.Is(err, errNoMove) {
		p.own.look(ctx)
		select {
		case <-p.own.done:
		case <-time.After(sitesWait):
		case <-ctx.Done():
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.why
	w.seen, w.shook = nil, nil
	if p != nil {
		if t := p.place.Load(); t != nil {
			w.ConfigSite = t.Colo
		}
		select {
		case <-p.own.done:
			if p.own.t != nil {
				w.LineSite = p.own.t.Colo
			}
		default:
		}
	}
	// (the own line's was asked of a web address; what its range says is nearer the truth)
	if gw, err := netip.ParseAddrPort(w.Gateway); err == nil {
		for _, r := range w.Sites {
			if netip.MustParsePrefix(r.Net).Contains(gw.Addr()) {
				w.ConfigSite, w.LineSite = cmp.Or(r.Config, w.ConfigSite), cmp.Or(r.Line, w.LineSite)
			}
		}
	}
	if w.Met != "" {
		w.ConfigSite, w.LineSite = w.Met, w.Met
	}
	w.Cause = w.causeOf(err, p)
	return w
}

// sofar is what is known while it still connects: the app's own patience may end before the session's.
func (w Why) sofar() *Why {
	w.seen, w.shook = nil, nil
	w.Cause = causeSilent
	if w.Shook > 0 {
		w.Cause = causeNoTraffic
	}
	return &w
}

func (w *Why) causeOf(err error, p *helperPlan) string {
	msg := err.Error()
	has := func(xs ...string) bool {
		for _, x := range xs {
			if strings.Contains(msg, x) {
				return true
			}
		}
		return false
	}
	switch {
	case errors.Is(err, errTCPStays):
		return causeTCP
	case errors.Is(err, errNoUDP):
		w.ConfigUDP = "no"
		if p != nil && p.h.Kind == "http" {
			return causeUDPKind
		}
		return causeUDPDropped
	case p != nil && (errors.Is(err, errHelper) || errors.Is(err, errBootLost)):
		in := err
		for he := (*helperError)(nil); errors.As(in, &he); in = he.err {
			msg = he.msg // the innermost: what its server did, not what came of it
		}
		w.Said = clip(strings.TrimPrefix(msg, "helper "+p.h.Label()+": "), 200)
		return configCause(err)
	case errors.Is(err, errNoMove):
		return w.stayCause(err)
	case has("network is unreachable", "no route to host"):
		return causeOffline
	case errors.Is(err, errUnknownDevice), errors.Is(err, errWrongKey), errors.Is(err, errExit),
		has("unknown certificate", "bad certificate", "certificate required", "not a Cloudflare gateway", "exit location", "nat64: "):
		return "" // the error's own code says it
	case w.Shook > 0:
		return causeNoTraffic
	case w.Tried > 0:
		return causeSilent
	}
	return ""
}

// stayCause is why a connection did not leave the config.
func (w *Why) stayCause(err error) string {
	quic := w.LineMS == 0 // the own line's WireGuard was not asked
	switch {
	case strings.Contains(err.Error(), "went silent soon after"):
		return causeOwnDied
	case !quic && w.LineMS < 0:
		return causeLineDeaf
	case !quic && w.LineSite != "" && w.ConfigSite != "":
		if w.LineSite == w.ConfigSite {
			return causeSameSite
		}
		return causeOtherSite
	case !quic:
		return causeNotTaken
	case errors.Is(err, errLineMute) || w.Own == 0:
		return causeLineMute
	case strings.Contains(err.Error(), "carries no traffic"):
		return causeMovedDead
	case w.OwnLarge == 0:
		return causeSmallOnly
	}
	return causeHalf
}

// configCause is why the way through the config did not open.
func configCause(err error) string {
	msg := strings.ToLower(err.Error())
	has := func(xs ...string) bool {
		for _, x := range xs {
			if strings.Contains(msg, x) {
				return true
			}
		}
		return false
	}
	var he *helperError
	var de *net.DNSError
	var (
		hostErr x509.HostnameError
		caErr   x509.UnknownAuthorityError
		certErr x509.CertificateInvalidError
		ne      net.Error
	)
	switch {
	case has("a worker config?", "keeps their addresses"):
		return causeConfWorker
	case errors.As(err, &he) && he.far:
		// (a server nobody reaches has no gateway behind it either)
		if in := (*helperError)(nil); errors.As(he.err, &in) {
			return configCause(in)
		}
		return causeConfFar
	case errors.As(err, &de), has("only resolves to a blocked address"):
		return causeConfDNS
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), has("network is unreachable"):
		return causeOffline
	case errors.Is(err, syscall.ECONNREFUSED), has("connection refused"):
		return causeConfRefused
	case has("reality: "):
		return causeConfReality
	case has("refused the password", "does not decrypt", "authentication", "username", "password", "not for this request", "answered version"):
		return causeConfAuth
	case errors.As(err, &hostErr), errors.As(err, &caErr), errors.As(err, &certErr), has("certificate", "x509"):
		return causeConfTLS
	case has("the server answered", "websocket: ", "grpc: ", "http/2 for xhttp"):
		return causeConfHTTP
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout(), has("timeout", "deadline exceeded", "did not answer", "in time"):
		return causeConfSilent
	case errors.Is(err, syscall.ECONNRESET), has("connection reset", "eof", "broken pipe", errBootLost.Error()):
		return causeConfReset
	}
	return causeConfOther
}

// String is the log's line.
func (w Why) String() string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	if w.Tried > 0 {
		add("%s hop: %d gateways asked (the last %s), %d shook hands", w.Hop, w.Tried, w.Gateway, w.Shook)
	}
	if w.Shook > 0 {
		add("the handshake took %d ms", w.ShakeMS)
	}
	if w.ConfigMS > 0 || w.ConfigUDP != "" {
		add("the config: open in %d ms, UDP %s, Cloudflare site %s", w.ConfigMS, orDash(w.ConfigUDP), orDash(w.ConfigSite))
	}
	if w.Moves > 0 {
		add("your own line, %d times: %d packets sent, %d came by it (%d large), %d by the config%s", w.Moves, w.Sent, w.Own, w.OwnLarge, w.Via,
			map[string]string{"yes": ", the device's id in every packet", "no": ", without the device's id (a handshake with it has no answer)"}[w.WithID])
	}
	if w.BackMS > 0 {
		add("the same tunnel by the config answers in %d ms", w.BackMS)
	}
	if w.LineMS > 0 {
		add("your own line's handshake with that gateway: %d ms, site %s", w.LineMS, orDash(w.LineSite))
	} else if w.LineMS < 0 {
		add("your own line's handshake with that gateway: no answer")
	}
	switch {
	case w.Met != "":
		add("both ways meet at %s, tried there too", w.Met)
	case len(w.Sites) > 0:
		add("sites (config, own line): %s", sitesText(w.Sites))
	}
	if w.Said != "" {
		add("said: %s", w.Said)
	}
	if len(out) == 0 {
		return orDash(w.Cause)
	}
	return orDash(w.Cause) + ": " + strings.Join(out, "; ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// lineTries and lineGap: how often the own line asks a gateway, and how long it waits each time.
const lineTries = 3

var lineGap = 450 * time.Millisecond

// lineShake makes one WireGuard handshake with gw by the phone's own line: how long it took, or -1. It is for
// a tunnel that is closed already: the gateway keeps one session of a device.
func lineShake(ctx context.Context, acc *Account, gw netip.AddrPort) int {
	priv, peer, err := acc.WgKeys()
	if err != nil {
		return -1
	}
	prober, err := newWGProber(priv, peer, nil)
	if err != nil {
		return -1
	}
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(gw))
	if err != nil {
		return -1
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	asked := map[uint32]*wgHello{}
	start, buf := time.Now(), make([]byte, 1500)
	for range lineTries {
		h, err := prober.hello()
		if err != nil {
			return -1
		}
		asked[h.sender] = h
		_, _ = c.Write(h.Packet) // (refused: an answer of the network's; it is asked again)
		end := time.Now().Add(lineGap)
		_ = c.SetReadDeadline(end)
		for {
			n, err := c.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					return -1
				}
				if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
					break
				}
				if !waitCtx(ctx, time.Until(end)) {
					return -1
				}
				break
			}
			idx, ok := answerFor(buf[:n])
			if h := asked[idx]; ok && h != nil && (prober.check(h, buf[:n])) {
				return max(1, int(time.Since(start).Milliseconds()))
			}
		}
	}
	return -1
}
