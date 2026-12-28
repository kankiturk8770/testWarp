package core

import "time"

// sniPool are ordinary names on Cloudflare's own network that a filter has little reason to block
// (the gateway does not read the name; only the path does). The first is the usual one.
var sniPool = []string{defaultSNI, "cdnjs.cloudflare.com", "imagedelivery.net", "static.cloudflareinsights.com",
	"developers.cloudflare.com", "blog.cloudflare.com", "speed.cloudflare.com", "dash.cloudflare.com"}

// flowShort: a tunnel that dropped sooner than this was probably cut by its look, not by the network.
const flowShort = 45 * time.Second

// flowPick chooses how each attempt of a MASQUE hop looks on the wire: the name in its handshake and
// whether its UDP flow opens like a call. Three attempts of four look the usual way (or the way that
// passed on this phone before); the fourth tries another look, so a network that blocks the usual
// one is still passed. What the user set by hand is never changed.
type flowPick struct {
	dir, key  string
	pickSNI   bool
	pickOpen  bool
	usualSNI  string
	base      memFlow
	n         int
	remembers bool
}

func (s *Session) newFlowPick(o MasqueOpts) *flowPick {
	f := &flowPick{dir: s.cfg.Accounts, key: s.memKey(), remembers: *s.cfg.Remember}
	if o.Via != nil {
		return f // inside another tunnel nobody looks
	}
	f.pickSNI = o.SNI == "" && s.team() == ""
	f.pickOpen = !o.H2 && (o.Opener == "" || o.Opener == "auto")
	f.usualSNI = defaultSNI
	f.base = loadMemory(f.dir).Flows[f.key]
	return f
}

// team is the Zero Trust team of the session's MASQUE account ("" for a personal one). A team's
// gateways do read the name, so it stays theirs.
func (s *Session) team() string {
	acc, err := LoadAccount(s.accountFile(s.cfg.MasqueAccount))
	if err != nil {
		return ""
	}
	return acc.Team
}

func (f *flowPick) next(o MasqueOpts) MasqueOpts {
	n := f.n
	f.n++
	if f.pickSNI {
		o.SNI, o.Trial = f.base.SNI, true
		if n%4 == 3 {
			names := without(sniPool, orText(f.base.SNI, f.usualSNI))
			o.SNI = names[n/4%len(names)]
		}
	}
	if f.pickOpen {
		o.Opener = orText(f.base.Opener, "stun")
		if n%4 == 3 {
			o.Opener = map[string]string{"stun": "off", "off": "stun"}[o.Opener]
		}
	}
	return o
}

// won remembers the look that passed; the usual one needs no memory.
func (f *flowPick) won(o MasqueOpts) {
	if !f.pickSNI && !f.pickOpen {
		return
	}
	now := memFlow{}
	if f.pickSNI && o.SNI != f.usualSNI {
		now.SNI = o.SNI
	}
	if f.pickOpen && o.Opener != "stun" {
		now.Opener = o.Opener
	}
	if now == (memFlow{SNI: f.base.SNI, Opener: f.base.Opener}) {
		return
	}
	f.base = now
	if !f.remembers {
		return
	}
	updateMemory(f.dir, func(m *memory) {
		if now == (memFlow{}) {
			delete(m.Flows, f.key)
			return
		}
		now.At = time.Now().Unix()
		m.Flows[f.key] = now
	})
}

// lost is told of a tunnel that came up and was cut soon after: the next attempt looks different.
func (f *flowPick) lost() {
	f.n += 3 - f.n%4
}

func orText(a, b string) string {
	if a == "" {
		return b
	}
	return a
}
