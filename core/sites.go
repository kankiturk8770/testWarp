package core

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
)

// A WireGuard session lives on one machine of one Cloudflare site. Inside a site any packet finds that machine
// by the three-byte client id Cloudflare gave the device (its posts «WARP: technical challenges» and
// «Unimog»): the id has to be in the handshake already, and in all that follows. Between sites nothing of the
// kind is known, and on a phone nothing came of it: 0.23.3 and 0.23.4, configs that reached Stockholm and
// London, a line that reached Frankfurt, not one answer at 19 gateways.
//
// So AWG and WG can do without the config when both ways end at the same site. Which one that is depends on
// the range of the gateway's address (the same config reached London by one and Amsterdam by another), so
// every range is asked, both ways, and the tunnel is made where they meet.

// SiteRow is one of WARP's address ranges and the Cloudflare site it leads to, through the config and by the
// phone's own line; empty: no answer.
type SiteRow struct {
	Net    string `json:"net"`
	Config string `json:"config,omitempty"`
	Line   string `json:"line,omitempty"`

	configGW, lineGW netip.AddrPort
	configMS, lineMS int
}

// sitePair is where to shake hands through the config and where to send the data by the own line, so that both
// end at one site.
type sitePair struct {
	gw, line netip.AddrPort
	site     string
}

var (
	// how long one range may take, its handshake alone, and all of them together
	siteWait    = 4 * time.Second
	siteShake   = 1300 * time.Millisecond
	sitesBudget = 7 * time.Second
	// questions of one device too close to each other are dropped by a gateway
	siteGap = 120 * time.Millisecond
)

const (
	siteWorkers = 5
	sitePairs   = 3 // tried at most
	// the config's side stays as it is for long; the own line's is asked every time (another network)
	siteFresh = 24 * time.Hour
)

// memSite is what the config reached by one range.
type memSite struct {
	Site    string `json:"site"`
	Gateway string `json:"gateway"`
	At      int64  `json:"at"`
}

type siteRange struct {
	net netip.Prefix
	gws []netip.AddrPort // two at most
}

// siteRanges are the ranges of peers, and with all the rest of WARP's when peers are of those.
func siteRanges(peers []netip.AddrPort, all bool) []siteRange {
	var out []siteRange
	add := func(ap netip.AddrPort) {
		pf, err := ap.Addr().Prefix(24)
		if err != nil || !ap.Addr().Is4() {
			return
		}
		i := slices.IndexFunc(out, func(r siteRange) bool { return r.net == pf })
		if i < 0 {
			out, i = append(out, siteRange{net: pf}), len(out)
		}
		if r := &out[i]; len(r.gws) < 2 && !slices.Contains(r.gws, ap) {
			r.gws = append(r.gws, ap)
		}
	}
	for _, p := range peers {
		add(p)
	}
	var pool []netip.Prefix
	warp := false
	for _, s := range ScanPrefixesWG {
		pf := netip.MustParsePrefix(s)
		pool = append(pool, pf)
		warp = warp || slices.ContainsFunc(peers, func(p netip.AddrPort) bool { return pf.Contains(p.Addr()) })
	}
	if all && warp { // (a team's gateways are one range, and its device belongs there)
		for _, pf := range pool {
			a := pf.Addr().As4()
			for _, x := range []struct {
				host byte
				port uint16
			}{{1, 2408}, {7, 500}} {
				a[3] = x.host
				add(netip.AddrPortFrom(netip.AddrFrom4(a), x.port))
			}
		}
	}
	return out
}

// wgSite brings a short tunnel up to gw, through the config h or (nil) by the own line, and asks where it
// comes out.
func wgSite(ctx context.Context, acc *Account, gw netip.AddrPort, prof wgProfile, h *Helper, urls []string) (*Trace, error) {
	ctx, cancel := context.WithTimeout(ctx, siteWait)
	defer cancel()
	addrs, err := accountAddrs(acc)
	if err != nil {
		return nil, err
	}
	st, err := NewStack(addrs, 1280, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err != nil {
		return nil, err
	}
	dev := newStackDevice(st)
	defer dev.Close()
	var bind conn.Bind
	prof.room = 0
	if h != nil {
		cb, err := dialConfigBind(ctx, h, gw, gw)
		if err != nil {
			return nil, err
		}
		defer cb.end()
		bind, prof.room = cb, cb.room
	}
	// (without the device's id: with it, all of a site's tunnels would meet on one machine)
	w, err := startWG(ctx, acc, gw, prof, dev, bind, 1280, 20, siteShake, false)
	if err != nil {
		return nil, err
	}
	defer w.Close()
	return traceVia(ctx, st.DialContext, urls, siteWait)
}

// commonSites asks every range of WARP's, both ways, which Cloudflare site it leads to, and tells where the two
// ways meet: nearest first, and one gateway for both before one for each. tried is a gateway that was tried
// already, both ways.
func (s *Session) commonSites(ctx context.Context, acc *Account, peers []netip.AddrPort, prof wgProfile, tried netip.AddrPort) []sitePair {
	s.helper.note("sites")
	ranges := siteRanges(peers, len(s.cfg.Peers) != 1) // (one gateway asked for: nowhere else)
	rows := make([]SiteRow, len(ranges))
	known := loadMemory(s.cfg.Accounts).Sites[s.memKey()]
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, sitesBudget)
	defer cancel()
	var mu sync.Mutex // rows
	put := func(i int, config bool, gw netip.AddrPort, site string, ms int) {
		mu.Lock()
		defer mu.Unlock()
		r := &rows[i]
		if config {
			r.Config, r.configGW, r.configMS = site, gw, ms
		} else {
			r.Line, r.lineGW, r.lineMS = site, gw, ms
		}
		if r.Config != "" && r.Config == r.Line && !ranges[i].net.Contains(tried.Addr()) {
			cancel() // found: the rest does not matter
		}
	}
	var all sync.WaitGroup
	side := func(config bool, todo []int) {
		var h *Helper
		if config {
			h = s.helper.h
		}
		room, last := make(chan struct{}, siteWorkers), time.Time{}
		for _, i := range todo {
			select {
			case room <- struct{}{}:
			case <-cctx.Done():
				return
			}
			if !waitCtx(cctx, time.Until(last.Add(siteGap))) {
				return
			}
			last = time.Now()
			all.Go(func() {
				defer func() { <-room }()
				for _, gw := range ranges[i].gws {
					tr, err := wgSite(cctx, acc, gw, prof, h, s.cfg.VerifyURLs)
					if err == nil {
						put(i, config, gw, tr.Colo, tr.RTT)
					}
					if err == nil || cctx.Err() != nil {
						return
					}
				}
			})
		}
	}
	var ask, own []int
	for i, r := range ranges {
		rows[i].Net = r.net.String()
		own = append(own, i)
		if k, ok := known[rows[i].Net]; ok && time.Since(time.Unix(k.At, 0)) < siteFresh {
			if gw, err := netip.ParseAddrPort(k.Gateway); err == nil {
				rows[i].Config, rows[i].configGW = k.Site, gw
				continue
			}
		}
		ask = append(ask, i)
	}
	logf("wireguard: which Cloudflare site do the config and your own line both reach? %d address ranges", len(ranges))
	all.Go(func() { side(false, own) })
	all.Go(func() { side(true, ask) })
	all.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if *s.cfg.Remember && len(ask) > 0 {
		updateMemory(s.cfg.Accounts, func(m *memory) {
			k := m.Sites[s.memKey()]
			if k == nil {
				k = map[string]memSite{}
				m.Sites[s.memKey()] = k
			}
			for _, i := range ask {
				if r := rows[i]; r.Config != "" {
					k[r.Net] = memSite{Site: r.Config, Gateway: r.configGW.String(), At: time.Now().Unix()}
				}
			}
		})
	}
	pairs := meet(rows, tried)
	s.found(func(w *Why) { w.Sites = rows })
	logf("wireguard: sites in %d ms (config, own line): %s; %s", time.Since(start).Milliseconds(), sitesText(rows), pairsText(pairs))
	return pairs
}

// meet finds the sites both ways reach; no gateway is shaken hands with twice.
func meet(rows []SiteRow, tried netip.AddrPort) []sitePair {
	var out []sitePair
	near := slices.Clone(rows)
	slices.SortStableFunc(near, func(a, b SiteRow) int { return a.lineMS + a.configMS - b.lineMS - b.configMS })
	for _, r := range near {
		if r.Config != "" && r.Config == r.Line && !netip.MustParsePrefix(r.Net).Contains(tried.Addr()) {
			out = append(out, sitePair{gw: r.configGW, line: r.configGW, site: r.Config})
		}
	}
	// one gateway to shake hands with and another for the data
	for _, a := range near {
		i := slices.IndexFunc(near, func(b SiteRow) bool { return b.Line != "" && b.Line == a.Config && b.Net != a.Net })
		if i >= 0 && !slices.ContainsFunc(out, func(p sitePair) bool { return p.gw == a.configGW || p.site == a.Config && p.gw != p.line }) {
			out = append(out, sitePair{gw: a.configGW, line: near[i].lineGW, site: a.Config})
		}
	}
	return out[:min(len(out), sitePairs)]
}

func sitesText(rows []SiteRow) string {
	var out []string
	for _, r := range rows {
		out = append(out, fmt.Sprintf("%s %s, %s", strings.TrimSuffix(r.Net, ".0/24"), orDash(r.Config), orDash(r.Line)))
	}
	return strings.Join(out, "; ")
}

func pairsText(pairs []sitePair) string {
	if len(pairs) == 0 {
		return "they meet nowhere"
	}
	var out []string
	for _, p := range pairs {
		if p.gw == p.line {
			out = append(out, fmt.Sprintf("%s by %s", p.site, p.gw))
		} else {
			out = append(out, fmt.Sprintf("%s by %s and %s", p.site, p.gw, p.line))
		}
	}
	return "they meet at " + strings.Join(out, ", ")
}
