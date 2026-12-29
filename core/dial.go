package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// Outbound is how the core itself reaches the internet (gateways, the API, DoH): straight,
// or through an upstream proxy, with the address families the user allows.
type Outbound struct {
	// socks5://[user:pass@]host:port or http://[user:pass@]host:port; empty is straight
	Proxy string `json:"proxy,omitempty"`
	// v4, v6 or both (default)
	IP string `json:"ip,omitempty"`
	// Dial, when set, makes every TCP connection (from the user's helper: helper_dial.go)
	Dial func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// allows says whether an address's family may be used.
func (o Outbound) allows(a netip.Addr) bool {
	switch o.IP {
	case "v4", "4":
		return a.Unmap().Is4()
	case "v6", "6":
		return a.Is6() && !a.Is4In6()
	}
	return true
}

// filter keeps the addresses of allowed families, the order unchanged.
func (o Outbound) filter(in []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range in {
		if o.allows(a.Addr()) {
			out = append(out, a)
		}
	}
	return out
}

// heDelay is RFC 8305's "connection attempt delay": the next address starts this long after
// the last one did (or at once when it failed).
const heDelay = 250 * time.Millisecond

// interleave orders addresses v6, v4, v6, v4… (RFC 8305 §4) keeping each family's order.
func interleave(in []netip.AddrPort) []netip.AddrPort {
	var v4, v6 []netip.AddrPort
	for _, a := range in {
		if a.Addr().Unmap().Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	out := make([]netip.AddrPort, 0, len(in))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v6) {
			out = append(out, v6[i])
		}
		if i < len(v4) {
			out = append(out, v4[i])
		}
	}
	return out
}

// happyEyeballs races dial over addrs, starting one every heDelay, and returns the first
// that connects; the losers are closed.
func happyEyeballs(ctx context.Context, addrs []netip.AddrPort, dial func(context.Context, netip.AddrPort) (net.Conn, error)) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no address to connect to")
	}
	if len(addrs) == 1 {
		return dial(ctx, addrs[0])
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		c   net.Conn
		err error
	}
	results := make(chan result, len(addrs))
	started := 0
	start := func() {
		a := addrs[started]
		started++
		go func() {
			c, err := dial(ctx, a)
			results <- result{c, err}
		}()
	}
	start()
	var errs []error
	pending := 1
	timer := time.NewTimer(heDelay)
	defer timer.Stop()
	for pending > 0 || started < len(addrs) {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				cancel()
				// close any late winners
				go func(left int) {
					for ; left > 0; left-- {
						if x := <-results; x.c != nil {
							_ = x.c.Close()
						}
					}
				}(pending)
				return r.c, nil
			}
			errs = append(errs, r.err)
			if started < len(addrs) && pending == 0 {
				start()
				pending++
				timer.Reset(heDelay)
			}
		case <-timer.C:
			if started < len(addrs) {
				start()
				pending++
				timer.Reset(heDelay)
			}
		case <-ctx.Done():
			// the dials still out may yet connect: whatever they bring is closed, never leaked
			cancel()
			go func(left int) {
				for ; left > 0; left-- {
					if x := <-results; x.c != nil {
						_ = x.c.Close()
					}
				}
			}(pending)
			return nil, ctx.Err()
		}
	}
	return nil, errors.Join(errs...)
}

// dialTCP connects to one of addrs (Happy Eyeballs), through the upstream proxy when set.
func dialTCP(ctx context.Context, addrs []netip.AddrPort) (net.Conn, error) {
	o := outboundOf(ctx)
	if o.Dial != nil {
		// the helper has its own families: v4 first, which every one has
		var last error = errors.New("no address to connect to")
		for _, a := range addrs {
			c, err := o.Dial(ctx, "tcp", a.String())
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	addrs = interleave(o.filter(addrs))
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no address of the allowed family (%s)", o.IP)
	}
	return happyEyeballs(ctx, addrs, func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
		return dialOne(ctx, o, a.String())
	})
}

// dialHostTCP resolves host (on the phone's network) and connects with Happy Eyeballs.
func dialHostTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return dialTCP(ctx, []netip.AddrPort{netip.AddrPortFrom(ip.Unmap(), port)})
	}
	o := outboundOf(ctx)
	if o.Dial != nil {
		return o.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
	if o.Proxy != "" {
		// the proxy resolves the name; our resolver may be the one that is poisoned
		return dialOne(ctx, o, net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var addrs []netip.AddrPort
	for _, ip := range ips {
		addrs = append(addrs, netip.AddrPortFrom(ip.Unmap(), port))
	}
	return dialTCP(ctx, addrs)
}

func dialOne(ctx context.Context, o Outbound, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 20 * time.Second}
	if o.Proxy == "" {
		c, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
		}
		return c, err
	}
	u, err := url.Parse(o.Proxy)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	c, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy %s: %w", u.Host, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	switch u.Scheme {
	case "socks5", "socks5h", "socks":
		err = socksConnect(c, u, addr)
	case "https":
		// TLS to the proxy itself first (before 0.21.0 the password went out in the clear)
		var tc net.Conn
		if tc, _, err = tlsClient(ctx, c, &tls.Config{ServerName: u.Hostname(), NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}, nil, nil); err != nil {
			err = fmt.Errorf("upstream proxy tls: %w", err)
			break
		}
		c = tc
		err = httpConnect(c, u, addr)
	case "http":
		err = httpConnect(c, u, addr)
	default:
		err = fmt.Errorf("proxy scheme %q not supported (socks5 or http)", u.Scheme)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// socksConnect asks a SOCKS5 proxy (RFC 1928, with RFC 1929 password when given) for addr.
func socksConnect(c net.Conn, u *url.URL, addr string) error {
	_, err := socksCommand(c, u, 1, addr)
	return err
}

// errSocksCommand: the proxy signed us in, and did not do what it was asked.
var errSocksCommand = errors.New("socks proxy could not connect")

// socksCommand signs in and gives a SOCKS5 proxy one command (1: connect, 3: carry UDP) for addr; it
// returns the address the proxy names in its answer (not valid when that is a host name).
func socksCommand(c net.Conn, u *url.URL, command byte, addr string) (bound netip.AddrPort, err error) {
	methods := []byte{0}
	if u.User != nil {
		methods = []byte{0, 2}
	}
	if _, err := c.Write(append([]byte{5, byte(len(methods))}, methods...)); err != nil {
		return bound, err
	}
	var r [2]byte
	if _, err := io.ReadFull(c, r[:]); err != nil {
		return bound, err
	}
	switch r[1] {
	case 0:
	case 2:
		if u.User == nil {
			return bound, errors.New("socks proxy asked for a password none was given")
		}
		user := u.User.Username()
		pass, _ := u.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return bound, errors.New("socks proxy user name or password longer than 255 bytes")
		}
		b := []byte{1, byte(len(user))}
		b = append(b, user...)
		b = append(b, byte(len(pass)))
		b = append(b, pass...)
		if _, err := c.Write(b); err != nil {
			return bound, err
		}
		if _, err := io.ReadFull(c, r[:]); err != nil {
			return bound, err
		}
		if r[1] != 0 {
			return bound, errors.New("socks proxy refused the password")
		}
	default:
		return bound, errors.New("socks proxy wants an auth method we do not have")
	}
	host, portS, err := net.SplitHostPort(addr)
	if err != nil {
		return bound, err
	}
	port, err := strconv.Atoi(portS)
	if err != nil || port < 0 || port > 65535 || (port == 0 && command == 1) {
		return bound, fmt.Errorf("socks proxy: bad port %q", portS)
	}
	req := []byte{5, command, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			req = append(req, 1)
			a := ip.As4()
			req = append(req, a[:]...)
		} else {
			req = append(req, 4)
			a := ip.As16()
			req = append(req, a[:]...)
		}
	} else {
		if len(host) > 255 {
			return bound, errors.New("socks proxy: host name longer than 255 bytes")
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return bound, err
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return bound, err
	}
	if h[1] != 0 {
		return bound, fmt.Errorf("%w (code %d)", errSocksCommand, h[1])
	}
	skip := 0
	switch h[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return bound, err
		}
		skip = int(n[0])
	}
	a := make([]byte, skip+2)
	if _, err := io.ReadFull(c, a); err != nil {
		return bound, err
	}
	ip, _ := netip.AddrFromSlice(a[:skip])
	if h[3] == 3 {
		ip = netip.Addr{}
	}
	return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(a[skip:])), nil
}

// httpConnect asks an HTTP proxy for a CONNECT tunnel to addr.
func httpConnect(c net.Conn, u *url.URL, addr string) error {
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if u.User != nil {
		pass, _ := u.User.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)) + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		return err
	}
	// a byte at a time: when the far side speaks first, its data may come in one packet with this
	// answer, and nothing after the header may be read here
	var head []byte
	for one := make([]byte, 1); !bytes.HasSuffix(head, []byte("\r\n\r\n")); head = append(head, one[0]) {
		if len(head) > 16<<10 {
			return errors.New("http proxy: no end of the answer's header")
		}
		if _, err := io.ReadFull(c, one); err != nil {
			return err
		}
	}
	rsp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(head)), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	if rsp.StatusCode != http.StatusOK {
		return fmt.Errorf("http proxy: %s", rsp.Status)
	}
	return nil
}
