package core

import (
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
type Frag struct {
	SizeLo, SizeHi   int
	DelayLo, DelayHi int // milliseconds
}

// ParseFrag reads "8-16" / "40" style ranges for the piece size and the pause.
func ParseFrag(size, delay string) (*Frag, error) {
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
	return &Frag{SizeLo: slo, SizeHi: shi, DelayLo: dlo, DelayHi: dhi}, nil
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
	f    Frag
	done bool
}

func (c *fragConn) Write(b []byte) (int, error) {
	if c.done {
		return c.Conn.Write(b)
	}
	c.done = true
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
		if sent < len(b) {
			if d := between(c.f.DelayLo, c.f.DelayHi); d > 0 {
				time.Sleep(time.Duration(d) * time.Millisecond)
			}
		}
	}
	return sent, nil
}
