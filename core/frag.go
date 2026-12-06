package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Frag cuts the first thing written on a connection (the TLS ClientHello) into small TCP
// segments with short pauses between them, so a filter that reads the server name from one
// packet does not find it whole. Only the first write is cut; the rest flows normally.
//
// Mode "tls" cuts the ClientHello into several TLS records instead (one write: a filter that
// reassembles TCP still finds no whole record); "both" cuts into records and sends each in
// its own segment.
type Frag struct {
	SizeLo, SizeHi   int
	DelayLo, DelayHi int // milliseconds
	Mode             string
}

// ParseFrag reads "8-16" / "40" style ranges for the piece size and the pause; mode is
// tcp (default), tls or both.
func ParseFrag(size, delay string, mode ...string) (*Frag, error) {
	slo, shi, err := parseRange(size, 8, 16)
	if err != nil {
		return nil, fmt.Errorf("fragment size: %w", err)
	}
	dlo, dhi, err := parseRange(delay, 2, 10)
	if err != nil {
		return nil, fmt.Errorf("fragment delay: %w", err)
	}
	if slo < 1 || shi > 1500 || dlo < 0 || dhi > 200 {
		return nil, fmt.Errorf("fragment out of range")
	}
	f := &Frag{SizeLo: slo, SizeHi: shi, DelayLo: dlo, DelayHi: dhi, Mode: "tcp"}
	if len(mode) > 0 && mode[0] != "" {
		switch mode[0] {
		case "tcp", "tls", "both":
			f.Mode = mode[0]
		default:
			return nil, fmt.Errorf("fragment mode %q (tcp, tls or both)", mode[0])
		}
	}
	return f, nil
}

func parseRange(s string, defLo, defHi int) (int, int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return defLo, defHi, nil
	}
	a, b, found := strings.Cut(s, "-")
	lo, err := strconv.Atoi(strings.TrimSpace(a))
	if err != nil {
		return 0, 0, err
	}
	hi := lo
	if found {
		if hi, err = strconv.Atoi(strings.TrimSpace(b)); err != nil {
			return 0, 0, err
		}
	}
	if hi < lo {
		lo, hi = hi, lo
	}
	return lo, hi, nil
}

// between returns a random int in [lo, hi].
func between(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return lo + int(binary.BigEndian.Uint32(b[:])%uint32(hi-lo+1))
}

type fragConn struct {
	net.Conn
	f Frag
	// ctx ends the pauses between the pieces (a session that stops does not wait them out)
	ctx  context.Context
	done bool
}

func newFragConn(ctx context.Context, c net.Conn, f Frag) *fragConn {
	return &fragConn{Conn: c, f: f, ctx: ctx}
}

// pause waits between two pieces; false when the connection's context ended.
func (c *fragConn) pause() bool {
	d := between(c.f.DelayLo, c.f.DelayHi)
	if d <= 0 {
		return true
	}
	if c.ctx == nil {
		time.Sleep(time.Duration(d) * time.Millisecond)
		return true
	}
	return waitCtx(c.ctx, time.Duration(d)*time.Millisecond)
}

func (c *fragConn) Write(b []byte) (int, error) {
	if c.done {
		return c.Conn.Write(b)
	}
	c.done = true
	if c.f.Mode == "tls" || c.f.Mode == "both" {
		recs, ok := splitRecords(b, c.f.SizeLo, c.f.SizeHi)
		if ok {
			if c.f.Mode == "tls" {
				var all []byte
				for _, r := range recs {
					all = append(all, r...)
				}
				if _, err := c.Conn.Write(all); err != nil {
					return 0, err
				}
				return len(b), nil
			}
			for i, r := range recs {
				if _, err := c.Conn.Write(r); err != nil {
					return 0, err
				}
				if i < len(recs)-1 && !c.pause() {
					return 0, c.ctx.Err()
				}
			}
			return len(b), nil
		}
	}
	sent := 0
	for sent < len(b) {
		n := between(c.f.SizeLo, c.f.SizeHi)
		if n > len(b)-sent {
			n = len(b) - sent
		}
		w, err := c.Conn.Write(b[sent : sent+n])
		sent += w
		if err != nil {
			return sent, err
		}
		if sent < len(b) && !c.pause() {
			return sent, c.ctx.Err()
		}
	}
	return sent, nil
}

// splitRecords cuts one TLS handshake record (the ClientHello) into records of lo..hi bytes
// of payload each. ok is false when b is not a single whole handshake record.
func splitRecords(b []byte, lo, hi int) ([][]byte, bool) {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 {
		return nil, false
	}
	n := int(b[3])<<8 | int(b[4])
	if 5+n != len(b) {
		return nil, false
	}
	if lo < 1 {
		lo = 1
	}
	body := b[5:]
	var out [][]byte
	for len(body) > 0 {
		k := between(lo, hi)
		if k > len(body) {
			k = len(body)
		}
		r := make([]byte, 5+k)
		copy(r, b[:3])
		r[3], r[4] = byte(k>>8), byte(k)
		copy(r[5:], body[:k])
		out = append(out, r)
		body = body[k:]
	}
	return out, true
}
