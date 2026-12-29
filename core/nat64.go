package core

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Gool's exit country without a server of one's own. Gool's inner WireGuard tunnel starts from the
// outer one, so Cloudflare gives it an exit where the outer one came out. A public NAT64 gateway in
// between changes that: it carries IPv6 packets to IPv4 addresses, and Cloudflare sees the inner
// handshake come from the gateway's own country. WireGuard is encrypted end to end, so the gateway
// sees nothing of the traffic. The gateways are run by volunteers for everybody (nat64.net and
// others); one that is down is noticed before it is used.
var nat64Exits = map[string][]string{
	"nl": {"2a00:1098:2b:0:0:1::/96"},
	"gb": {"2a00:1098:2c:0:0:5::/96"},
	"fi": {"2a01:4f9:c010:3f02:64::/96"},
	"us": {"2602:fc59:11:64::/96", "2602:fc59:b0:64::/96"},
}

var (
	// a gateway works when an address everybody knows answers through it
	nat64Check = netip.MustParseAddrPort("1.1.1.1:443")
	nat64Wait  = 4 * time.Second
)

var errNAT64 = errors.New("nat64: no gateway answered")

// embed64 is an IPv4 address behind a NAT64 prefix (RFC 6052, /96).
func embed64(p netip.Prefix, a netip.Addr) netip.Addr {
	b, v4 := p.Addr().As16(), a.Unmap().As4()
	copy(b[12:], v4[:])
	return netip.AddrFrom16(b)
}

// checkNAT64 reads the setting: a country, auto (whichever answers) or off.
func checkNAT64(setting string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(setting))
	if s == "" || s == "off" || s == "auto" || nat64Exits[s] != nil {
		return strings.TrimSuffix(s, "off"), nil
	}
	return "", fmt.Errorf("config: nat64 %q (nl, gb, fi, us, auto or off)", setting)
}

// pickNAT64 finds a gateway that works right now, asked through the outer tunnel (st), all at once.
// The answer is the fastest; the country is the one asked for.
func pickNAT64(ctx context.Context, st *Stack, setting string) (netip.Prefix, string, error) {
	type cand struct {
		p  netip.Prefix
		cc string
	}
	var list []cand
	for cc, ps := range nat64Exits {
		if setting != "auto" && setting != cc {
			continue
		}
		for _, p := range ps {
			list = append(list, cand{netip.MustParsePrefix(p), cc})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].p.Addr().Less(list[j].p.Addr()) })
	cctx, cancel := context.WithTimeout(ctx, nat64Wait)
	defer cancel()
	won := make(chan cand, len(list))
	lost := make(chan struct{}, len(list))
	for _, c := range list {
		go func() {
			t, err := st.dialAddr(cctx, "tcp", netip.AddrPortFrom(embed64(c.p, nat64Check.Addr()), nat64Check.Port()))
			if err != nil {
				lost <- struct{}{}
				return
			}
			_ = t.Close()
			won <- c
		}()
	}
	for range list {
		select {
		case c := <-won:
			return c.p, c.cc, nil
		case <-lost:
		}
	}
	if ctx.Err() != nil {
		return netip.Prefix{}, "", ctx.Err()
	}
	return netip.Prefix{}, "", fmt.Errorf("%w (%s)", errNAT64, strings.ToUpper(setting))
}

// muteMost is how many outer tunnels that carry nothing are left for the next gateway before the NAT64
// gateways get the blame.
const muteMost = 2

// nat64Now is pickNAT64 on a tunnel that has just come up. When no gateway answers it says whether the
// tunnel is at fault (mute: nothing answers through it); when it is not, they are asked once more.
//
// 0.23.0 on a phone: «no gateway answered (US)» four seconds after the outer tunnel came up, and nothing
// said which of the two it was.
func (s *Session) nat64Now(st *Stack) (p netip.Prefix, cc string, mute bool, err error) {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	alive := make(chan bool, 1)
	go func() {
		_, err := traceVia(ctx, st.DialContext, nil, nat64Wait)
		alive <- err == nil
	}()
	for try := 0; ; try++ {
		p, cc, err = pickNAT64(s.ctx, st, s.cfg.NAT64)
		if err == nil || s.ctx.Err() != nil || try > 0 {
			return p, cc, false, err
		}
		select {
		case ok := <-alive:
			if ok {
				continue
			}
		case <-time.After(nat64Wait / 2):
		}
		return p, cc, true, err
	}
}

// clampMSS lowers the segment size a TCP SYN offers so that its packets fit what is left inside two
// tunnels and an IPv6 header. room is the largest IP packet that fits.
func clampMSS(p []byte, room int) {
	var tcp []byte
	head := 40
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		ihl := int(p[0]&15) * 4
		if p[9] != 6 || ihl < 20 || len(p) < ihl+20 || (binary.BigEndian.Uint16(p[6:])&0x1fff) != 0 {
			return
		}
		tcp = p[ihl:]
	case len(p) >= 60 && p[0]>>4 == 6:
		if p[6] != 6 {
			return
		}
		tcp, head = p[40:], 60
	default:
		return
	}
	if tcp[13]&2 == 0 { // not a SYN
		return
	}
	end := int(tcp[12]>>4) * 4
	if end < 20 || end > len(tcp) {
		return
	}
	for i := 20; i+1 < end; {
		switch tcp[i] {
		case 0:
			return
		case 1:
			i++
			continue
		}
		n := int(tcp[i+1])
		if n < 2 || i+n > end {
			return
		}
		if tcp[i] == 2 && n == 4 {
			old, want := binary.BigEndian.Uint16(tcp[i+2:]), uint16(room-head)
			if old <= want {
				return
			}
			binary.BigEndian.PutUint16(tcp[i+2:], want)
			// RFC 1624: the checksum changes by the difference of the changed bytes. The value may
			// stand on an odd offset, where its bytes count swapped.
			a, b := old, want
			if i%2 == 1 {
				a, b = a<<8|a>>8, b<<8|b>>8
			}
			sum := uint32(^binary.BigEndian.Uint16(tcp[16:])) + uint32(^a) + uint32(b)
			for sum > 0xffff {
				sum = sum>>16 + sum&0xffff
			}
			binary.BigEndian.PutUint16(tcp[16:], ^uint16(sum))
			return
		}
		i += n
	}
}

// nat64Room is the largest packet inside Gool's inner tunnel that needs no cutting on its way through
// a NAT64 gateway: 1280 less an IPv6 header, UDP and WireGuard.
const nat64Room = 1280 - 40 - 8 - 32
