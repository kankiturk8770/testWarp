package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Stack is a user-space TCP/IP stack that lives at one end of a tunnel: our own
// connections (the probe, the SOCKS listener, an inner tunnel's handshakes) are made
// with it, and the packets it sends and receives are carried by the tunnel.
type Stack struct {
	s        *stack.Stack
	ep       *channel.Endpoint
	mtu      int
	resolver *net.Resolver
	ctx      context.Context
	cancel   context.CancelFunc
}

// Local ports the stack uses. In direct mode the phone's own packets and ours share the
// tunnel address, so packets that come back to these ports are ours; Android picks its
// ephemeral ports from 32768 up and never from here.
const (
	stackPortLo = 10240
	stackPortHi = 12287
)

// NewStack makes a stack with the tunnel's addresses. dns servers are asked through the
// tunnel when a name has to be looked up.
func NewStack(addrs []netip.Addr, mtu int, dns []netip.Addr) (*Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	perf := perfProfile()
	tune := []tcpip.SettableTransportProtocolOption{
		ptr(tcpip.TCPSACKEnabled(true)),
		ptr(tcpip.TCPModerateReceiveBufferOption(true)),
		&tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: perf.TCPDefault, Max: perf.TCPMax},
		&tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: perf.TCPDefault, Max: perf.TCPMax},
		ptr(tcpip.CongestionControlOption("cubic")),
		ptr(tcpip.TCPDelayEnabled(false)),
	}
	for _, o := range tune {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			s.Close()
			return nil, fmt.Errorf("netstack option %T: %v", o, err)
		}
	}
	if err := s.SetPortRange(stackPortLo, stackPortHi); err != nil {
		s.Close()
		return nil, fmt.Errorf("netstack ports: %v", err)
	}
	ep := channel.New(perf.Queue, uint32(mtu), "")
	if err := s.CreateNIC(1, ep); err != nil {
		s.Close()
		return nil, fmt.Errorf("netstack nic: %v", err)
	}
	var v4, v6 bool
	for _, a := range addrs {
		proto := ipv4.ProtocolNumber
		if a.Is6() {
			proto = ipv6.ProtocolNumber
			v6 = true
		} else {
			v4 = true
		}
		pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}
		if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
			s.Close()
			return nil, fmt.Errorf("netstack address %v: %v", a, err)
		}
	}
	if v4 {
		s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if v6 {
		s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}
	ctx, cancel := context.WithCancel(context.Background())
	st := &Stack{s: s, ep: ep, mtu: mtu, ctx: ctx, cancel: cancel}
	st.resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var last error
			for _, d := range dns {
				c, err := st.dialAddr(ctx, "udp", netip.AddrPortFrom(d, 53))
				if err == nil {
					return c, nil
				}
				last = err
			}
			if last == nil {
				last = errors.New("no dns server")
			}
			return nil, last
		},
	}
	return st, nil
}

func ptr[T any](v T) *T { return &v }

// ReadPacket blocks for the next packet the stack sends out, copies it into buf and
// returns its length.
func (st *Stack) ReadPacket(buf []byte) (int, error) {
	pkt := st.ep.ReadContext(st.ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	return copy(buf, v.AsSlice()), nil
}

// WritePacket hands one packet that came out of the tunnel to the stack.
func (st *Stack) WritePacket(p []byte) error {
	if len(p) == 0 || st.ctx.Err() != nil {
		return nil
	}
	pkb := packetBuffer(p)
	defer pkb.DecRef()
	switch p[0] >> 4 {
	case 4:
		st.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	case 6:
		st.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
	}
	return nil
}

// packetBuffer is a copy of an IP packet for a stack to take in.
func packetBuffer(p []byte) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
}

func (st *Stack) Close() error {
	st.cancel()
	st.ep.Close()
	st.s.Close()
	return nil
}

// DialContext connects through the tunnel; addr may name a host, looked up through it.
func (st *Stack) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("bad port in %q", addr)
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else {
		found, err := st.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range found {
			ips = append(ips, ip.Unmap())
		}
	}
	// v4 first: the tunnels always carry it, v6 only when the account has an address for it.
	var last error = errors.New("no address")
	for _, want4 := range []bool{true, false} {
		for _, ip := range ips {
			if ip.Is4() != want4 {
				continue
			}
			c, err := st.dialAddr(ctx, network, netip.AddrPortFrom(ip, uint16(port)))
			if err == nil {
				return c, nil
			}
			last = err
		}
	}
	return nil, last
}

func (st *Stack) dialAddr(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
	fa, proto := fullAddr(ap)
	switch network {
	case "tcp", "tcp4", "tcp6":
		return gonet.DialContextTCP(ctx, st.s, fa, proto)
	case "udp", "udp4", "udp6":
		return gonet.DialUDP(st.s, nil, &fa, proto)
	}
	return nil, fmt.Errorf("network %q not supported", network)
}

// ListenUDP opens an unconnected UDP socket inside the tunnel (an inner tunnel's transport).
func (st *Stack) ListenUDP(v6 bool) (*gonet.UDPConn, error) { return st.listenUDP(v6, 0) }

// ListenUDPPort is ListenUDP (v4) on a given local port, 0 for any.
func (st *Stack) ListenUDPPort(port uint16) (*gonet.UDPConn, error) { return st.listenUDP(false, port) }

func (st *Stack) listenUDP(v6 bool, port uint16) (*gonet.UDPConn, error) {
	proto := ipv4.ProtocolNumber
	if v6 {
		proto = ipv6.ProtocolNumber
	}
	return gonet.DialUDP(st.s, &tcpip.FullAddress{NIC: 1, Port: port}, nil, proto)
}

func fullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	proto := ipv4.ProtocolNumber
	if ap.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}, proto
}

// ownsPort says whether a packet coming out of the tunnel is for the stack (its local
// port is one the stack hands out) rather than for the phone.
func ownsPort(p []byte) bool {
	var proto byte
	var off int
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl+4 {
			return false
		}
		if frag := uint16(p[6]&0x1f)<<8 | uint16(p[7]); frag != 0 {
			return false // a later fragment carries no ports
		}
		proto, off = p[9], ihl
	case len(p) >= 44 && p[0]>>4 == 6:
		proto, off = p[6], 40
	default:
		return false
	}
	if proto != 6 && proto != 17 {
		return false
	}
	port := uint16(p[off+2])<<8 | uint16(p[off+3])
	return port >= stackPortLo && port <= stackPortHi
}

// waitCtx sleeps d unless ctx ends first.
func waitCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
