package core

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
)

// wgHelper is the user's own WireGuard or AmneziaWG server: a tunnel ending in a stack of ours.
type wgHelper struct {
	dev *device.Device
	sd  *stackDevice
	st  *Stack
}

func openWGHelper(ctx context.Context, h *Helper) (*wgHelper, error) {
	w := h.WG
	if outboundOf(ctx).Proxy != "" {
		return nil, errors.New("wireguard is UDP and cannot go through the upstream proxy")
	}
	var to netip.Addr
	if ip, err := netip.ParseAddr(strings.Trim(h.Host, "[]")); err == nil {
		to = ip.Unmap()
	} else {
		ips, err := lookupHelper(ctx, h.Host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if !to.IsValid() || (ip.Is4() && !to.Is4()) {
				to = ip
			}
		}
	}
	mtu := w.MTU
	if mtu < 1200 || mtu > 1420 {
		mtu = 1280
	}
	dns := w.DNS
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	}
	st, err := NewStack(w.Addrs, mtu, dns)
	if err != nil {
		return nil, err
	}
	sd := newStackDevice(st)
	g := &wgHelper{dev: device.NewDevice(newDevTun(sd, mtu), conn.NewDefaultBind(), wgLogger()), sd: sd, st: st}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(w.Private))
	for _, l := range w.Extra {
		b.WriteString(l + "\n")
	}
	fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(w.Public))
	if len(w.Preshared) == 32 {
		fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(w.Preshared))
	}
	fmt.Fprintf(&b, "endpoint=%s\npersistent_keepalive_interval=20\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		netip.AddrPortFrom(to, uint16(h.Port)))
	if err := g.dev.IpcSet(b.String()); err != nil {
		g.Close()
		return nil, errors.New("wireguard did not take the config (a bad Amnezia value?)")
	}
	if err := g.dev.Up(); err != nil {
		g.Close()
		return nil, err
	}
	for end := time.Now().Add(9 * time.Second); time.Now().Before(end); {
		if handshaked(g.dev) {
			return g, nil
		}
		if !waitCtx(ctx, 100*time.Millisecond) {
			g.Close()
			return nil, ctx.Err()
		}
	}
	g.Close()
	return nil, errors.New("wireguard: the server did not answer the handshake")
}

func (g *wgHelper) Close() {
	g.dev.Close()
	_ = g.sd.Close()
}
