package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ECH: the Encrypted Client Hello keys Cloudflare publishes for its shared front name, found
// in the HTTPS record of cloudflare-ech.com. Asked once per run, by DNS-over-HTTPS to
// Cloudflare's resolver (by address, so no lookup is needed first), then plain DNS.
var echCache struct {
	sync.Mutex
	list []byte
	at   time.Time
}

const echName = "cloudflare-ech.com."

func echConfigs(ctx context.Context) []byte {
	echCache.Lock()
	defer echCache.Unlock()
	if echCache.list != nil && time.Since(echCache.at) < 30*time.Minute {
		return echCache.list
	}
	q, err := echQuery()
	if err != nil {
		return nil
	}
	for _, ask := range []func(context.Context, []byte) ([]byte, error){echDoH, echUDP} {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ans, err := ask(cctx, q)
		cancel()
		if err != nil {
			continue
		}
		if list := echFromAnswer(ans); list != nil {
			echCache.list, echCache.at = list, time.Now()
			return list
		}
	}
	logf("ech: no keys found; connecting without it")
	return nil
}

func echQuery() ([]byte, error) {
	name, err := dnsmessage.NewName(echName)
	if err != nil {
		return nil, err
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(id[0])<<8 | uint16(id[1]), RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func echDoH(ctx context.Context, q []byte) ([]byte, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "cloudflare-dns.com"}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://1.1.1.1/dns-query", bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	rsp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer rsp.Body.Close()
	return io.ReadAll(io.LimitReader(rsp.Body, 64<<10))
}

func echUDP(ctx context.Context, q []byte) ([]byte, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", "1.1.1.1:53")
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
