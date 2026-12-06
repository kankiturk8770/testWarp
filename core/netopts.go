package core

import (
	"context"
	"net"
)

// How one piece of work reaches the internet travels with its context: a session, a scan and a
// registration each carry their own (an upstream proxy, the address families, the API's
// anti-filter knobs), so a scan or a registration started beside a running session never changes
// the session's (0.19.0 kept them in package globals that the last caller overwrote).
type netKey struct{}

type netOpts struct {
	out Outbound
	api APIOpts
}

// WithNet returns ctx carrying how its work reaches the internet.
func WithNet(ctx context.Context, out Outbound, api APIOpts) context.Context {
	return context.WithValue(ctx, netKey{}, netOpts{out: out, api: api})
}

func netOf(ctx context.Context) netOpts {
	if ctx == nil {
		return netOpts{}
	}
	n, _ := ctx.Value(netKey{}).(netOpts)
	return n
}

// outboundOf is how ctx's work reaches the internet (straight, both families, when unset).
func outboundOf(ctx context.Context) Outbound { return netOf(ctx).out }

// apiOptsOf is how ctx's calls to the WARP API and Access are made.
func apiOptsOf(ctx context.Context) APIOpts { return netOf(ctx).api }

// withAPIDial returns ctx whose API calls go through d (a tunnel's stack).
func withAPIDial(ctx context.Context, d func(context.Context, string, string) (net.Conn, error)) context.Context {
	n := netOf(ctx)
	n.api.Dial = d
	return context.WithValue(ctx, netKey{}, n)
}
