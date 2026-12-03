package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.org/x/net/http2"
)

// httpsTarget is where one HTTPS request goes: the name in the TLS handshake and the URL,
// and optionally a fixed address (a front IP when the name does not resolve).
type httpsTarget struct {
	Host string         // TLS name and Host header
	Addr netip.AddrPort // zero: resolve Host on the phone's network
	// the shape of our ClientHello (nil: Chrome) and the anti-filter knobs
	Print *TLSPrint
	Frag  *Frag
	ECH   []byte
	// Dial, when set, carries the connection (inside a tunnel's stack, say)
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// httpsDo sends one request over a fresh connection made the way the target asks, speaking
// HTTP/2 or HTTP/1.1, whichever the server picks. The body is read whole (at most limit).
func httpsDo(ctx context.Context, t httpsTarget, req *http.Request, limit int64) (*http.Response, []byte, error) {
	port := uint16(443)
	var raw net.Conn
	var err error
	switch {
	case t.Dial != nil && t.Addr.IsValid():
		raw, err = t.Dial(ctx, "tcp", t.Addr.String())
	case t.Dial != nil:
		raw, err = t.Dial(ctx, "tcp", net.JoinHostPort(t.Host, "443"))
	case t.Addr.IsValid():
		raw, err = dialTCP(ctx, []netip.AddrPort{t.Addr})
	default:
		raw, err = dialHostTCP(ctx, t.Host, port)
	}
	if err != nil {
		return nil, nil, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := raw
	if t.Frag != nil {
		conn = &fragConn{Conn: raw, f: *t.Frag}
	}
	cfg := &tls.Config{ServerName: t.Host, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12}
	if t.ECH != nil {
		cfg.MinVersion = tls.VersionTLS13
	}
	tc, alpn, err := tlsClient(ctx, conn, cfg, t.Print, t.ECH)
	if err != nil {
		return nil, nil, err
	}
	defer tc.Close()
	var rsp *http.Response
	if alpn == "h2" {
		cc, err := (&http2.Transport{}).NewClientConn(tc)
		if err != nil {
			return nil, nil, err
		}
		defer cc.Close()
		rsp, err = cc.RoundTrip(req)
		if err != nil {
			return nil, nil, err
		}
	} else {
		req.Header.Set("Connection", "close")
		if err := req.Write(tc); err != nil {
			return nil, nil, err
		}
		rsp, err = http.ReadResponse(bufio.NewReader(tc), req)
		if err != nil {
			return nil, nil, err
		}
	}
	defer rsp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(rsp.Body, limit))
	if err != nil {
		return nil, nil, err
	}
	return rsp, body, nil
}

// timeLeft is how long ctx still has, or d when it has no deadline.
func timeLeft(ctx context.Context, d time.Duration) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		return time.Until(dl)
	}
	return d
}

func statusErr(rsp *http.Response) error { return fmt.Errorf("http %s", rsp.Status) }
