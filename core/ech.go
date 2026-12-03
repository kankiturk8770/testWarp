package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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

func echConfigs(ctx context.Context, o ECHOpts) []byte {
	name := strings.TrimSuffix(strings.TrimSpace(o.Domain), ".")
	if name == "" {
		name = echDefaultName
	}
	key := name + "|" + o.DNS
	echCache.Lock()
	defer echCache.Unlock()
	if e, ok := echCache.m[key]; ok && time.Since(e.at) < 30*time.Minute {
		return e.list
	}
	q, err := dnsQuery(name+".", dnsmessage.TypeHTTPS)
	if err != nil {
		return nil
	}
	for _, ask := range dnsAskers(o.DNS) {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ans, err := ask(cctx, q)
		cancel()
		if err != nil {
			continue
		}
		if list := echFromAnswer(ans); list != nil {
			if echCache.m == nil {
				echCache.m = map[string]echEntry{}
			}
			echCache.m[key] = echEntry{list, time.Now()}
			return list
		}
	}
	logf("ech: no keys found for %s; connecting without it", name)
	return nil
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

// dnsAskers: the user's server, or Cloudflare's by DoH and then plain DNS.
func dnsAskers(server string) []dnsAsker {
	server = strings.TrimSpace(server)
	switch {
	case server == "":
		return []dnsAsker{dohAsker("https://1.1.1.1/dns-query", nil), dohAsker("https://1.0.0.1/dns-query", nil), udpAsker("1.1.1.1:53")}
	case strings.HasPrefix(server, "https://"):
		return []dnsAsker{dohAsker(server, nil)}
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
		t := httpsTarget{Host: pu.Hostname(), Dial: dial}
		if ip, err := netip.ParseAddr(pu.Hostname()); err == nil {
			t.Addr = netip.AddrPortFrom(ip, 443)
			// Cloudflare's resolver by address answers to its own name
			t.Host = map[string]string{"1.1.1.1": "cloudflare-dns.com", "1.0.0.1": "cloudflare-dns.com",
				"8.8.8.8": "dns.google", "8.8.4.4": "dns.google", "9.9.9.9": "dns.quad9.net"}[ip.String()]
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

func udpAsker(addr string) dnsAsker {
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
