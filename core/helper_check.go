package core

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// HelperReport is what a test of the user's config found.
type HelperReport struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"` // the config's own name (the link's #part)
	// where the config's server is, as Cloudflare sees it
	IP   string `json:"ip,omitempty"`
	Loc  string `json:"loc,omitempty"`
	Colo string `json:"colo,omitempty"`
	RTT  int    `json:"rtt_ms,omitempty"`
	// Gateway: Cloudflare's MASQUE gateways answer through it
	Gateway bool `json:"gateway"`
	// UDP: it carries UDP, which AWG and WG need
	UDP bool `json:"udp"`
	// the Cloudflare site the phone's own line reaches; the handshake moves from the config to the line
	// most surely when both reach the same one (Same), but it moved between two on a phone as well
	LineColo string `json:"line_colo,omitempty"`
	LineLoc  string `json:"line_loc,omitempty"`
	Same     bool   `json:"same"`
}

// checkURLs: Cloudflare's trace by address, then by name (a server that refuses bare addresses).
var checkURLs = []string{"https://1.1.1.1/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace"}

// CheckHelper reads a config and, with probe, tries it: which country it is in, whether Cloudflare's
// gateways answer through it, and which Cloudflare site the phone's own line reaches. The account in
// file (when there is one) is only used to know the gateways' key.
func CheckHelper(ctx context.Context, text, file string, probe bool) (*HelperReport, error) {
	h, err := ParseHelper(text)
	if err != nil {
		return nil, err
	}
	r := &HelperReport{Kind: h.Label(), Name: h.Name}
	if !probe {
		return r, nil
	}
	var wg sync.WaitGroup
	wg.Add(1)
	var line *Trace
	go func() {
		defer wg.Done()
		line, _ = lineTrace(ctx)
	}()
	defer wg.Wait()
	link, err := openHelper(ctx, h)
	if err != nil {
		logf("config test: %s", shortErr(err))
		return nil, err
	}
	defer link.Close()
	// all at once: where it is, whether a gateway answers through it, and whether UDP goes through it
	var tr *Trace
	var terr, gerr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		if gerr = gatewayThrough(ctx, link, file); gerr != nil && h.Kind == "wireguard" && gatewayOverUDP(ctx, h, file) {
			logf("config test: gateways answer through it over UDP only: %s", shortErr(gerr))
			gerr = nil
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := carriesUDP(ctx, h)
		if r.UDP = err == nil; !r.UDP {
			logf("config test: AWG and WG cannot go through it: %s", shortErr(err))
		}
	}()
	tr, terr = traceVia(ctx, link.Dial, checkURLs, 8*time.Second)
	wg.Wait()
	r.Gateway = gerr == nil
	if line != nil {
		r.LineColo, r.LineLoc = line.Colo, line.Loc
	}
	if tr != nil {
		r.IP, r.Loc, r.Colo, r.RTT = tr.IP, tr.Loc, tr.Colo, tr.RTT
	}
	r.Same = r.Colo != "" && r.Colo == r.LineColo
	logf("config test: %s is in %s (Cloudflare site %s), gateways %v; this line's site %s",
		r.Kind, orText(r.Loc, "?"), orText(r.Colo, "?"), r.Gateway, orText(r.LineColo, "?"))
	if terr != nil && gerr != nil {
		if errors.Is(gerr, errWrongKey) {
			return nil, &helperError{msg: noGateways(h), err: gerr}
		}
		if !errors.Is(terr, errHelper) {
			terr = helperErr(h, terr)
		}
		return nil, terr
	}
	if gerr != nil {
		logf("config test: no gateway answered through it: %s", shortErr(gerr))
	}
	return r, nil
}

// gatewayThrough is a TLS handshake with a gateway from the helper's machine; with an account, the
// gateway must show Cloudflare's key.
func gatewayThrough(ctx context.Context, link *helperLink, file string) error {
	acc, err := LoadAccount(file)
	if err != nil {
		acc = &Account{}
	}
	conf := &tls.Config{ServerName: defaultSNIFor(acc), NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}
	if err == nil {
		if c, err := masqueTLS(acc, "", "h2"); err == nil {
			conf = c
		}
	}
	list := checkGateways
	if list == nil {
		// every port: some servers send 443 elsewhere (0.21.1 said «no gateway» of configs that worked)
		list = bootGateways(acc)
	}
	// the next one starts while the last is still being tried
	cctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	res := make(chan error, len(list))
	for i, gw := range list {
		go func() {
			if !waitCtx(cctx, time.Duration(i)*bootStagger) {
				res <- cctx.Err()
				return
			}
			res <- func() error {
				var c net.Conn
				c, err := link.Dial(cctx, "tcp", gw.String())
				if err != nil {
					return err
				}
				defer c.Close()
				tc, alpn, err := tlsClient(cctx, c, conf, nil, nil)
				if err != nil {
					return explainTLS(err)
				}
				_ = tc.Close()
				if alpn != "h2" {
					return errors.New("gateway did not speak HTTP/2")
				}
				return nil
			}()
		}()
	}
	var worst error
	for range list {
		err := <-res
		if err == nil {
			return nil
		}
		// a wrong key says more than a silence
		if worst == nil || errors.Is(err, errWrongKey) {
			worst = err
		}
	}
	return worst
}

// gatewayOverUDP is a QUIC handshake with a gateway through the WireGuard helper h: how bareBoot goes.
func gatewayOverUDP(ctx context.Context, h *Helper, file string) bool {
	acc, err := LoadAccount(file)
	if err != nil {
		return false // without the gateways' key anyone may have answered
	}
	conf, err := masqueTLS(acc, "", http3.NextProtoH3)
	if err != nil {
		return false
	}
	link, err := openBare(ctx, h)
	if err != nil {
		return false
	}
	defer link.Close()
	pc, err := link.wg.st.ListenUDP(false)
	if err != nil {
		return false
	}
	defer pc.Close()
	tr := &quic.Transport{Conn: pc}
	defer tr.Close()
	list := checkGateways
	if list == nil {
		list = bootGateways(acc)[:3]
	}
	res := make(chan bool, len(list))
	for _, gw := range list {
		go func() { _, ok := masqueOnce(ctx, tr, conf, gw, 5*time.Second, false); res <- ok }()
	}
	for range list {
		if <-res {
			return true
		}
	}
	return false
}

// checkGateways, when set, are the gateways of a config test (tests).
var checkGateways []netip.AddrPort
