package core

import (
	"errors"
	"net/netip"
	"time"
)

// A country chosen with the user's own server (Helper), for every protocol. Only a QUIC connection can
// be handed from the server to the user's own line (handoff.go), and Cloudflare decides the country by
// where a handshake comes from, so each protocol has its own ways there:
//
//	move   MASQUE over HTTP/3: the handshake goes through the server, then the connection moves to the
//	       own line.
//	under  AWG, WG and MASQUE over HTTP/2: WireGuard makes a new handshake every two minutes and TCP
//	       cannot move at all, so a second, personal HTTP/3 tunnel is moved to the own line first and
//	       the protocol runs inside it. Its handshakes then come out of that tunnel, in the country.
//	whole  MASQUE over HTTP/2 through the server, all the way (mode «all», or «auto» as the last way).
//
// Gool and MiM are two tunnels already: their outer one moves.
const (
	wayMove  = "move"
	wayUnder = "under"
	wayWhole = "whole"
)

// way is one way, and the helper's mode in it.
type way struct{ name, mode string }

// waysOf are the ways of a protocol, in the order they are tried. A Zero Trust device has one tunnel at
// a time, so its «move» may not work where a personal one's does, and it has «under» behind it.
func waysOf(transport string, h2, team bool, mode string) []way {
	switch {
	case transport == "gool" || transport == "mim":
		return []way{{"", mode}}
	case transport == "wg":
		return []way{{wayUnder, mode}}
	case mode == helperAll:
		return []way{{wayWhole, mode}}
	case !h2 && !team:
		return []way{{wayMove, mode}} // «auto» goes over to the whole tunnel by itself
	}
	var out []way
	if !h2 {
		out = append(out, way{wayMove, helperHandshake})
	}
	out = append(out, way{wayUnder, helperHandshake})
	if mode == helperAuto {
		out = append(out, way{wayWhole, helperAll})
	}
	return out
}

// wayFresh is how long the way that worked last is tried first.
const wayFresh = 24 * time.Hour

// outerMem names the remembered gateway of the tunnel under the chosen protocol.
const outerMem = "country/outer"

// runWays goes through the ways of the session's protocol until one connects; that one is kept until
// the session ends.
func (s *Session) runWays(dev Device) error {
	base := s.helper
	ways := waysOf(s.cfg.Transport, s.cfg.H2, s.team, base.mode)
	if last := loadMemory(s.cfg.Accounts).Last[s.memKey()]; time.Since(time.Unix(last.At, 0)) < wayFresh {
		for i, w := range ways {
			if i > 0 && w.name == last.Level {
				ways = append([]way{w}, append(append([]way(nil), ways[:i]...), ways[i+1:]...)...)
				break
			}
		}
	}
	for i, w := range ways {
		p, more := base.with(w.mode), i+1 < len(ways)
		p.note = func(stage string) { s.set(func(x *Status) { x.Stage = stage }) }
		s.mu.Lock()
		s.helper, s.way, s.more = p, w, more
		s.st.Way, s.st.Path, s.st.Outer = w.name, "", ""
		s.mu.Unlock()
		err := s.runWay(w, dev)
		p.Release()
		if err == nil || s.ctx.Err() != nil || !more || errors.Is(err, errHelper) {
			return err
		}
		logf("own country: way «%s» failed (%s); now «%s»", w.name, shortErr(err), ways[i+1].name)
	}
	return nil
}

func (s *Session) runWay(w way, dev Device) error {
	switch w.name {
	case wayMove, wayWhole:
		if w.name == wayMove && s.team {
			// the first tunnel is a personal one: with the team's own device in both, the second
			// handshake ended the first tunnel, and itself with it (0.21.1 on a phone, every time)
			if acc, err := s.account(personalMasque); err == nil {
				s.helper.acc = acc
			} else {
				logf("own country: no personal account for the first tunnel (%s)", shortErr(err))
			}
		}
		return s.mainMasque(dev, w.mode == helperAll)
	case wayUnder:
		l, err := s.under()
		if err != nil {
			return err
		}
		return s.twoLayers(l)
	}
	l, err := s.layers()
	if err != nil {
		return err
	}
	return s.twoLayers(l)
}

// the personal MASQUE accounts
const (
	personalMasque  = "masque.json"
	personalMasque2 = "masque2.json"
)

// under is the chosen protocol, with its own account, inside a personal HTTP/3 tunnel.
func (s *Session) under() (l layers, err error) {
	inner, port, outer := s.cfg.MasqueAccount, uint16(443), personalMasque
	switch {
	case s.cfg.Transport == "wg":
		l.kinds, inner, port = []string{"wg"}, s.cfg.WgAccount, 2408
	default:
		l.kinds = []string{"h2"} // for M-H3 too: QUIC does not fit in a tunnel that moved (room.go)
	}
	if inner == outer {
		outer = personalMasque2 // two tunnels, two devices
	}
	if l.innerAcc, err = s.account(inner); err != nil {
		return l, err
	}
	if l.outerAcc, err = s.account(outer); err != nil {
		return l, err
	}
	if l.outerOpt, err = s.masqueOpts(s.helper.mode == helperAll); err != nil {
		return l, err
	}
	given := s.cfg.Helper.Outer
	if len(given) == 0 {
		given = masqueBase(l.outerAcc)
	}
	l.outer = s.few(s.lastFirst(peerList(s.ctx, given, l.outerAcc, 443), loadMemory(s.cfg.Accounts).Last[outerMem].Gateway))
	l.inner = func() []netip.AddrPort {
		return s.few(s.withMemory(peerList(s.ctx, s.cfg.Peers, l.innerAcc, port), false))
	}
	return l, nil
}

// few keeps a way short when another one waits behind it.
func (s *Session) few(peers []netip.AddrPort) []netip.AddrPort {
	if s.more && len(peers) > 2 {
		return peers[:2]
	}
	return peers
}

// rememberWay keeps what worked: the way, its gateways (never one the user's server chose), and the
// gateway under the chosen protocol.
func (s *Session) rememberWay(gw, inner string) {
	st := s.Status()
	updateMemory(s.cfg.Accounts, func(m *memory) {
		now := time.Now().Unix()
		if s.way.name == wayUnder && st.Path == "direct" {
			m.Last[outerMem] = memLast{Gateway: st.Outer, At: now}
		}
		if !*s.cfg.Remember || (s.way.name != wayUnder && st.Path != "direct") {
			return
		}
		m.Last[s.memKey()] = memLast{Gateway: gw, Inner: inner, Level: s.way.name, At: now}
	})
}

// refusedError: Cloudflare does not know the device of an account any more. Its file is told only for a
// personal account (a team's has the team's name in it), which the app can make anew by itself.
type refusedError struct {
	file string
	err  error
}

func (e *refusedError) Error() string { return e.err.Error() }
func (e *refusedError) Unwrap() error { return e.err }

func refused(acc *Account, err error) error {
	if !errors.Is(err, errUnknownDevice) || acc.Team != "" {
		return err
	}
	return &refusedError{file: acc.file, err: err}
}

func (s *Session) noteRefused(err error) {
	var r *refusedError
	if errors.As(err, &r) {
		s.set(func(x *Status) { x.BadAccount = r.file })
	}
}
