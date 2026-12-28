package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ECH: the Encrypted Client Hello keys Cloudflare publishes for its shared front name, found
// in the HTTPS record of that name (cloudflare-ech.com unless another is asked for). Asked
// by DNS-over-HTTPS (Cloudflare's resolver by address, so no lookup is needed first, or the
// server the user gave), then plain DNS; kept for half an hour.
var echCache struct {
	sync.Mutex
	m map[string]echEntry
}

type echEntry struct {
	list []byte
	at   time.Time
}

const echDefaultName = "cloudflare-ech.com"

// ECHOpts picks where the keys come from.
type ECHOpts struct {
	Domain string `json:"domain,omitempty"`
	// https://host/dns-query (DoH) or ip[:port] (plain DNS); empty: 1.1.1.1 both ways
	DNS string `json:"dns,omitempty"`
}

// echMiss is how long a name whose keys were not found is not asked again.
const echMiss = 60 * time.Second

// echConfigs returns the ECH keys of o's name (nil when none are found). dial, when set, carries
// the DoH questions (inside a tunnel). The cache is never locked while the network is asked: two
// connections that need keys at once both ask, and the first answer is kept.
func echConfigs(ctx context.Context, o ECHOpts, dial func(ctx context.Context, network, addr string) (net.Conn, error)) []byte {
	name := strings.TrimSuffix(strings.TrimSpace(o.Domain), ".")
	if name == "" {
		name = echDefaultName
	}
	key := name + "|" + o.DNS
	echCache.Lock()
	e, ok := echCache.m[key]
	echCache.Unlock()
	if ok && e.list != nil && time.Since(e.at) < 30*time.Minute {
		return e.list
	}
	if ok && e.list == nil && time.Since(e.at) < echMiss {
		return nil // looked for a moment ago and not found
	}
	q, err := dnsQuery(name+".", dnsmessage.TypeHTTPS)
	if err != nil {
		return nil
	}
	var list []byte
	for _, ask := range dnsAskers(o.DNS, dial) {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ans, err := ask(cctx, q)
		cancel()
		if err != nil {
			continue
		}
		if list = echFromAnswer(ans); list != nil {
			break
		}
	}
	if list == nil && ctx.Err() != nil {
		return nil // the caller gave up: not a finding about the name
	}
	echCache.Lock()
	if echCache.m == nil {
		echCache.m = map[string]echEntry{}
	}
	echCache.m[key] = echEntry{list, time.Now()}
	echCache.Unlock()
	if list == nil {
		logf("ech: no keys found for %s; connecting without it", name)
	}
	return list
}

func dnsQuery(name string, t dnsmessage.Type) ([]byte, error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(id[0])<<8 | uint16(id[1]), RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: t, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	return b.Finish()
}

type dnsAsker func(context.Context, []byte) ([]byte, error)

// dohNames: the names public resolvers by address answer to.
var dohNames = map[string]string{"1.1.1.1": "cloudflare-dns.com", "1.0.0.1": "cloudflare-dns.com",
	"8.8.8.8": "dns.google", "8.8.4.4": "dns.google", "9.9.9.9": "dns.quad9.net"}

// dnsAskers: the user's server, or Cloudflare's by DoH and then plain DNS. dial, when set,
// carries the DoH ones (plain DNS over UDP never goes through it, so it is left out then).
func dnsAskers(server string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) []dnsAsker {
	server = strings.TrimSpace(server)
	switch {
	case server == "" && dial != nil:
		return []dnsAsker{dohAsker("https://1.1.1.1/dns-query", dial), dohAsker("https://1.0.0.1/dns-query", dial)}
	case server == "":
		return []dnsAsker{dohAsker("https://1.1.1.1/dns-query", nil), dohAsker("https://1.0.0.1/dns-query", nil), udpAsker("1.1.1.1:53")}
	case strings.HasPrefix(server, "https://"):
		return []dnsAsker{dohAsker(server, dial)}
	default:
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		return []dnsAsker{udpAsker(server)}
	}
}

// dohAsker asks a DoH server (RFC 8484, POST). dial, when set, carries it (inside a tunnel).
func dohAsker(u string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) dnsAsker {
	return func(ctx context.Context, q []byte) ([]byte, error) {
		pu, err := url.Parse(u)
		if err != nil {
			return nil, err
		}
		port := uint16(443)
		if ps := pu.Port(); ps != "" {
			p, err := strconv.Atoi(ps)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("doh url %s: bad port", u)
			}
			port = uint16(p)
		}
		t := httpsTarget{Host: pu.Hostname(), Port: port, Dial: dial}
		if ip, err := netip.ParseAddr(pu.Hostname()); err == nil {
			t.Addr = netip.AddrPortFrom(ip, port)
			// Cloudflare's resolver by address answers to its own name
			t.Host = dohNames[ip.String()]
			if t.Host == "" {
				t.Host = ip.String()
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(q))
		if err != nil {
			return nil, err
		}
		req.Host = t.Host
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		rsp, body, err := httpsDo(ctx, t, req, 64<<10)
		if err != nil {
			return nil, err
		}
		if rsp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("doh %s", rsp.Status)
		}
		return body, nil
	}
}

// udpAsker asks a plain DNS server over UDP, and once more over TCP when the answer came cut short
// (the ECH keys can make it too large for a datagram; a cut answer has no keys in it).
func udpAsker(addr string) dnsAsker {
	udp := udpOnly(addr)
	return func(ctx context.Context, q []byte) ([]byte, error) {
		ans, err := udp(ctx, q)
		if err != nil || len(ans) < 4 || ans[2]&0x02 == 0 {
			return ans, err
		}
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return ans, nil
		}
		defer c.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			return ans, nil
		}
		var n [2]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return ans, nil
		}
		whole := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, err := io.ReadFull(c, whole); err != nil {
			return ans, nil
		}
		return whole, nil
	}
}

func udpOnly(addr string) dnsAsker {
	return func(ctx context.Context, q []byte) ([]byte, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
}

// echFromAnswer takes the "ech" parameter (key 5) out of the first HTTPS record.
func echFromAnswer(ans []byte) []byte {
	var p dnsmessage.Parser
	if _, err := p.Start(ans); err != nil {
		return nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return nil
		}
		if h.Type != dnsmessage.TypeHTTPS {
			if err := p.SkipAnswer(); err != nil {
				return nil
			}
			continue
		}
		r, err := p.HTTPSResource()
		if err != nil {
			return nil
		}
		for _, kv := range r.Params {
			if kv.Key == dnsmessage.SVCParamECH && len(kv.Value) > 0 {
				return append([]byte(nil), kv.Value...)
			}
		}
	}
}
