package core

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// awgSender makes the packets Amnezia's engine sends before one handshake, for the scanner's own
// probes: the signature packets I1..I5 in the tags the engine reads (b hex bytes, c a counter,
// t the time, r random bytes; wt, a pause, is not waited by a scan), then Jc junk packets of
// Jmin..Jmax random bytes. A gateway that answers the disguised handshake is what a disguised
// tunnel will reach, so the scan and the tunnel see the same path.
type awgSender struct {
	sigs    [][]func() []byte
	jc      int
	jmin    int
	jmax    int
	counter atomic.Uint64
}

// newAWGSender reads a disguise; nil for none (or no junk at all).
func newAWGSender(a *AWG) (*awgSender, error) {
	if a == nil || (a.Jc <= 0 && len(a.I) == 0) {
		return nil, nil
	}
	s := &awgSender{jc: max(a.Jc, 0), jmin: max(a.Jmin, 1), jmax: a.Jmax}
	if s.jmax < s.jmin {
		s.jmax = s.jmin
	}
	for i, spec := range a.I {
		if i >= 5 {
			break
		}
		if spec = strings.TrimSpace(spec); spec == "" {
			continue
		}
		parts, err := s.parse(spec)
		if err != nil {
			return nil, fmt.Errorf("amnezia i%d: %w", i+1, err)
		}
		s.sigs = append(s.sigs, parts)
	}
	return s, nil
}

// parse reads one signature packet: "<b 0x0d0a><t><r 48>".
func (s *awgSender) parse(spec string) ([]func() []byte, error) {
	var out []func() []byte
	rest := spec
	for rest != "" {
		if rest[0] != '<' {
			return nil, fmt.Errorf("expected a tag at %q", rest)
		}
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return nil, fmt.Errorf("tag not closed in %q", spec)
		}
		name, param, _ := strings.Cut(strings.TrimSpace(rest[1:end]), " ")
		param = strings.TrimSpace(param)
		rest = strings.TrimSpace(rest[end+1:])
		switch name {
		case "b":
			h := strings.TrimPrefix(strings.TrimPrefix(param, "0x"), "0X")
			if len(h)%2 == 1 {
				h = "0" + h
			}
			b, err := hex.DecodeString(h)
			if err != nil || !strings.HasPrefix(strings.ToLower(param), "0x") {
				return nil, fmt.Errorf("bad hex %q", param)
			}
			out = append(out, func() []byte { return b })
		case "c":
			out = append(out, func() []byte {
				return binary.BigEndian.AppendUint64(nil, s.counter.Add(1))
			})
		case "t":
			out = append(out, func() []byte {
				return binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
			})
		case "r":
			n, err := strconv.Atoi(param)
			if err != nil || n < 0 || n > 1000 {
				return nil, fmt.Errorf("bad random size %q", param)
			}
			out = append(out, func() []byte {
				b := make([]byte, n)
				_, _ = rand.Read(b)
				return b
			})
		case "wt":
			// a pause between packets: the scanner spaces its packets itself
		default:
			return nil, fmt.Errorf("unknown tag <%s>", name)
		}
	}
	return out, nil
}

// packets are the datagrams to send before one handshake, in the engine's order.
func (s *awgSender) packets() [][]byte {
	if s == nil {
		return nil
	}
	var out [][]byte
	for _, parts := range s.sigs {
		var p []byte
		for _, f := range parts {
			p = append(p, f()...)
		}
		if len(p) > 0 {
			out = append(out, p)
		}
	}
	for i := 0; i < s.jc; i++ {
		b := make([]byte, between(s.jmin, s.jmax))
		_, _ = rand.Read(b)
		out = append(out, b)
	}
	return out
}
