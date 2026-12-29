package core

import (
	"errors"
	"io/fs"
	"net/netip"
	"slices"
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

// waysOf are the ways of a protocol, in the order they are tried.
func waysOf(transport string, h2 bool, mode string) []way {
	switch {
	case transport == "gool" || transport == "mim":
		return []way{{"", mode}}
	case transport == "wg":
		return []way{{wayUnder, mode}}
	case mode == helperAll:
		return []way{{wayWhole, mode}}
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
	ways := waysOf(s.cfg.Transport, s.cfg.H2, base.mode)
	if last := loadMemory(s.cfg.Accounts).Last[s.memKey()]; time.Since(time.Unix(last.At, 0)) < wayFresh {
		for i, w := range ways {
			if i > 0 && w.name == last.Level {
				ways = append([]way{w}, append(append([]way(nil), ways[:i]...), ways[i+1:]...)...)
				break
			}
		}
	}
	var before error
	for i, w := range ways {
		p, more := base.with(w.mode), i+1 < len(ways)
		p.note = func(stage string) { s.set(func(x *Status) { x.Stage = stage }) }
		p.path = func(path string) {
			s.set(func(x *Status) {
				if x.Path != "" {
					x.Path = path
				}
			})
		}
		s.mu.Lock()
		s.helper, s.way, s.more = p, w, more
		s.st.Way, s.st.Path, s.st.Outer = w.name, "", ""
		s.mu.Unlock()
		err := s.runWay(w, dev)
		p.Release()
		if before != nil && errors.Is(err, fs.ErrNotExist) {
			logf("own country: no account for the way «%s»", w.name)
			err = before // this says why; a way that was never open does not
		}
		if err == nil || s.ctx.Err() != nil || !more || errors.Is(err, errHelper) {
			return err
		}
		before = err
		logf("own country: way «%s» failed (%s); now «%s»", w.name, shortErr(err), ways[i+1].name)
	}
	return nil
}

func (s *Session) runWay(w way, dev Device) error {
	switch w.name {
	case wayMove, wayWhole:
		s.helper.acc = s.firstAcc(s.cfg.MasqueAccount)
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
	s.helper.acc = s.firstAcc(l.outerAcc.file, l.innerAcc.file)
	return s.twoLayers(l)
}

// firstAcc is the account of the first tunnel: a personal device none of the session's other tunnels
// (used) has. With one device in both, the second handshake of a team's ended the first tunnel, and itself
// with it (0.21.1 on a phone, every time). A personal device was suspected of the same in 0.23.0; 0.23.1, with
// a device for each tunnel, showed that it was something else (move.go), but one tunnel for each device stays
// the simplest thing to rely on.
func (s *Session) firstAcc(used ...string) *Account {
	for _, f := range []string{personalFirst, personalMasque2, personalMasque} {
		if slices.Contains(used, f) {
			continue
		}
		if acc, err := s.account(f); err == nil {
			return acc
		}
	}
	logf("own country: no device of its own for the first tunnel")
	return nil
}

// the personal MASQUE accounts
const (
	personalMasque  = "masque.json"
	personalMasque2 = "masque2.json"
	personalFirst   = "masque3.json" // the first tunnel's of a country, and of nothing else
)

// under is the chosen protocol, with its own account, inside a personal HTTP/3 tunnel.
func (s *Session) under() (l layers, err error) {
	// the device that is seldom in use otherwise: MASQUE's first may have had a tunnel a moment ago
	inner, port, outer := s.cfg.MasqueAccount, uint16(443), personalMasque2
	switch {
	case s.cfg.Transport == "wg":
		l.kinds, inner, port = []string{"wg"}, s.cfg.WgAccount, 2408
	default:
		l.kinds = []string{"h2"} // for M-H3 too: QUIC does not fit in a tunnel that moved (room.go)
	}
	if l.innerAcc, err = s.account(inner); err != nil {
		return l, err
	}
	if l.outerAcc, err = s.account(outer); err != nil {
		if inner == personalMasque {
			return l, err // two tunnels, two devices
		}
		if l.outerAcc, err = s.account(personalMasque); err != nil {
			return l, err
		}
	}
	s.helper.acc = s.firstAcc(l.outerAcc.file, l.innerAcc.file)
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
