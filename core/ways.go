package core

import (
	"errors"
	"net/netip"
	"slices"
	"time"
)

// A country chosen with the user's own server (Helper). Cloudflare decides it by where a handshake comes
// from, so every protocol shakes hands through the server, by itself, and then does without it when it can:
//
//	M-H3       a QUIC connection moves to the own line (handoff.go).
//	AWG, WG    the data goes by the own line, the handshake of every two minutes through the server
//	           (configwg.go).
//	M-H2       is one TCP connection, which ends where it began: all of it goes through the server.
//	Gool, MiM  their outer tunnel, M-H3, moves.
//
// Mode «handshake» is that and nothing else, «auto» lets the server carry it all when it does not work, and in
// «all» it does from the start.
const (
	wayMove  = "move"
	wayWhole = "whole"
)

// way is one way, and the helper's mode in it.
type way struct{ name, mode string }

// errTCPStays is what HTTP/2 is told in mode «handshake».
var errTCPStays = errors.New("handoff: MASQUE over HTTP/2 is a TCP connection, which cannot leave the config")

// waysOf are the ways of a protocol, in the order they are tried.
func waysOf(transport string, h2 bool, mode string) []way {
	switch {
	case transport == "gool" || transport == "mim":
		return []way{{"", mode}}
	case mode == helperAll:
		return []way{{wayWhole, mode}}
	case transport == "wg":
		return []way{{wayMove, mode}} // in «auto» it stays on the config by itself, with the same handshake
	case h2 && mode == helperAuto:
		return []way{{wayWhole, helperAll}}
	case h2:
		return nil
	case mode == helperAuto:
		return []way{{wayMove, helperHandshake}, {wayWhole, helperAll}}
	}
	return []way{{wayMove, helperHandshake}}
}

// wayFresh is how long the way that worked last is tried first.
const wayFresh = 24 * time.Hour

// runWays goes through the ways of the session's protocol until one connects; that one is kept until
// the session ends.
func (s *Session) runWays(dev Device) error {
	base := s.helper
	ways := waysOf(s.cfg.Transport, s.cfg.H2, base.mode)
	if len(ways) == 0 {
		return errTCPStays
	}
	// a personal connection that did not move today may move tomorrow, and nothing is shorter; a team's
	// gateways that do not let go stay so
	if last := loadMemory(s.cfg.Accounts).Last[s.memKey()]; s.team && len(ways) > 1 && last.Level == ways[1].name && time.Since(time.Unix(last.At, 0)) < wayFresh {
		ways[0], ways[1] = ways[1], ways[0]
	}
	for i, w := range ways {
		p, more := base.with(w.mode), i+1 < len(ways)
		p.found = s.found
		p.note = func(stage string) { s.set(func(x *Status) { x.Stage = stage }) }
		p.path = func(path string, on bool) {
			s.set(func(x *Status) {
				if x.Path != "" {
					x.Path, x.HelperOn = path, on
				}
			})
		}
		s.mu.Lock()
		s.helper, s.way, s.more = p, w, more
		s.st.Way, s.st.Path, s.st.HelperOn = w.name, "", false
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
	switch {
	case s.cfg.Transport == "wg":
		return s.mainWG(dev)
	case w.name != "":
		s.helper.acc = s.firstAcc(s.cfg.MasqueAccount)
		return s.mainMasque(dev, w.mode == helperAll)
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

// few keeps a way short when another one waits behind it.
func (s *Session) few(peers []netip.AddrPort) []netip.AddrPort {
	if s.more && len(peers) > 2 {
		return peers[:2]
	}
	return peers
}

// rememberWay keeps what worked: the way and its gateways (of MASQUE never one the user's server chose).
func (s *Session) rememberWay(gw, inner string) {
	st := s.Status()
	level, wg := s.way.name, s.cfg.Transport == "wg"
	if wg && st.Path == "helper" {
		level = wayWhole
	}
	if !*s.cfg.Remember || (!wg && st.Path != "direct") {
		return
	}
	line := ""
	if s.line.IsValid() && level == wayMove {
		line = s.line.String()
	}
	updateMemory(s.cfg.Accounts, func(m *memory) {
		m.Last[s.memKey()] = memLast{Gateway: gw, Inner: inner, Level: level, Line: line, At: time.Now().Unix()}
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
