package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// The helper's transports that live inside HTTP/2: gRPC's «gun» stream and XHTTP.

// streamConn makes a net.Conn of a request's body (what we send) and its answer's (what we read).
// A deadline that passes closes it: these streams have no finer way.
type streamConn struct {
	under net.Conn
	w     io.WriteCloser
	done  func() // ends the requests

	ready chan struct{} // closed when body or err is set
	body  io.ReadCloser
	err   error

	mu    sync.Mutex
	timer *time.Timer
	once  sync.Once
}

func newStreamConn(under net.Conn, w io.WriteCloser, done func()) *streamConn {
	return &streamConn{under: under, w: w, done: done, ready: make(chan struct{})}
}

// answer runs the request whose body is the way down.
func (c *streamConn) answer(cc *http2.ClientConn, req *http.Request) {
	go func() {
		rsp, err := cc.RoundTrip(req)
		if err == nil && rsp.StatusCode != http.StatusOK {
			_ = rsp.Body.Close()
			err = fmt.Errorf("the server answered %s", rsp.Status)
		}
		if err != nil {
			c.err = err
		} else {
			c.body = rsp.Body
		}
		close(c.ready)
		if err != nil {
			_ = c.Close()
		}
	}()
}

func (c *streamConn) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c *streamConn) Read(p []byte) (int, error) {
	<-c.ready
	if c.err != nil {
		return 0, c.err
	}
	return c.body.Read(p)
}

func (c *streamConn) Close() error {
	c.once.Do(func() {
		c.done()
		_ = c.w.Close()
		_ = c.under.Close()
	})
	return nil
}

func (c *streamConn) LocalAddr() net.Addr  { return c.under.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr { return c.under.RemoteAddr() }

func (c *streamConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if !t.IsZero() {
		c.timer = time.AfterFunc(time.Until(t), func() { _ = c.Close() })
	}
	return nil
}
func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

func (h *Helper) h2(c net.Conn) (*http2.ClientConn, string, error) {
	cc, err := (&http2.Transport{AllowHTTP: true, ReadIdleTimeout: 30 * time.Second, PingTimeout: 10 * time.Second}).NewClientConn(c)
	if err != nil {
		return nil, "", err
	}
	scheme := "https"
	if h.Sec == "" {
		scheme = "http"
	}
	return cc, scheme + "://" + h.hostHeader(), nil
}

// grpc opens the «Tun» stream of the service: each message is one protobuf field of bytes.
func (h *Helper) grpc(ctx context.Context, c net.Conn) (net.Conn, error) {
	cc, base, err := h.h2(c)
	if err != nil {
		return nil, err
	}
	path := "/" + url.PathEscape(h.Service) + "/Tun"
	if strings.HasPrefix(h.Service, "/") {
		// a path of the user's own: /a/b/Tun|TunMulti
		i := strings.LastIndex(h.Service, "/")
		last, _, _ := strings.Cut(h.Service[i+1:], "|")
		path = h.Service[:i] + "/" + url.PathEscape(last)
	}
	pr, pw := io.Pipe()
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, base+path, pr)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "grpc-go/1.70.0")
	s := newStreamConn(c, pw, cancel)
	s.answer(cc, req)
	return &grpcConn{streamConn: s}, nil
}

type grpcConn struct {
	*streamConn
	br   *bufio.Reader
	left int
}

func (c *grpcConn) Write(p []byte) (int, error) {
	for off := 0; off < len(p); {
		n := min(len(p)-off, 32<<10)
		field := binary.AppendUvarint([]byte{0x0a}, uint64(n))
		b := make([]byte, 5, 5+len(field)+n)
		binary.BigEndian.PutUint32(b[1:], uint32(len(field)+n))
		b = append(append(b, field...), p[off:off+n]...)
		if _, err := c.streamConn.Write(b); err != nil {
			return off, err
		}
		off += n
	}
	return len(p), nil
}

func (c *grpcConn) Read(p []byte) (int, error) {
	if c.br == nil {
		c.br = bufio.NewReaderSize(c.streamConn, 16<<10)
	}
	for c.left == 0 {
		var h [5]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(h[1:])
		if size == 0 {
			continue
		}
		tag, err := c.br.ReadByte()
		if err != nil {
			return 0, err
		}
		n, err := binary.ReadUvarint(c.br)
		if err != nil {
			return 0, err
		}
		if h[0] != 0 || tag != 0x0a || n > uint64(size) {
			return 0, errors.New("grpc: a message we cannot read")
		}
		c.left = int(n)
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.br.Read(p)
	c.left -= n
	return n, err
}

// xhttp carries the stream in HTTP requests: stream-one is one request both ways; stream-up and
// packet-up take the way down in a GET and send the way up in one long POST, or in many short ones.
func (h *Helper) xhttp(ctx context.Context, c net.Conn) (net.Conn, error) {
	cc, base, err := h.h2(c)
	if err != nil {
		return nil, err
	}
	path, query, _ := strings.Cut(h.webPath(), "?")
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	if query != "" {
		query = "?" + query
	}
	mode := strings.ToLower(h.Mode)
	if mode == "" || mode == "auto" {
		// what Xray's own client takes: reality has no CDN in front that would hold a body back
		mode = map[bool]string{true: "stream-one", false: "packet-up"}[h.Sec == "reality"]
	}
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	newReq := func(method, p string, body io.Reader) *http.Request {
		req, err := http.NewRequestWithContext(rctx, method, base+p+query, body)
		if err != nil {
			return nil
		}
		plainHeaders(req.Header)
		req.Header.Set("Referer", base+p+"?x_padding="+strings.Repeat("X", between(100, 1000)))
		return req
	}
	if newReq(http.MethodGet, path, nil) == nil {
		cancel()
		return nil, errors.New("xhttp: the path is not good")
	}
	id := fmt.Sprintf("%x", randBytes(16))
	id = id[:8] + "-" + id[8:12] + "-4" + id[13:16] + "-a" + id[17:20] + "-" + id[20:]
	switch mode {
	case "stream-one":
		pr, pw := io.Pipe()
		req := newReq(http.MethodPost, path, pr)
		req.Header.Set("Content-Type", "application/grpc")
		s := newStreamConn(c, pw, cancel)
		s.answer(cc, req)
		return s, nil
	case "stream-up":
		pr, pw := io.Pipe()
		s := newStreamConn(c, pw, cancel)
		s.answer(cc, newReq(http.MethodGet, path+id, nil))
		up := newReq(http.MethodPost, path+id, pr)
		up.Header.Set("Content-Type", "application/grpc")
		go s.post(cc, up)
		return s, nil
	case "packet-up":
		s := newStreamConn(c, nil, cancel)
		s.w = &packetUp{send: func(seq int, b []byte) {
			s.post(cc, newReq(http.MethodPost, path+id+"/"+strconv.Itoa(seq), strings.NewReader(string(b))))
		}, slots: make(chan struct{}, 8), ctx: rctx}
		s.answer(cc, newReq(http.MethodGet, path+id, nil))
		return s, nil
	}
	cancel()
	return nil, fmt.Errorf("xhttp mode %q is not supported", h.Mode)
}

// post sends one upload; an answer other than 200 ends the stream.
func (c *streamConn) post(cc *http2.ClientConn, req *http.Request) {
	rsp, err := cc.RoundTrip(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, rsp.Body)
		_ = rsp.Body.Close()
		if rsp.StatusCode == http.StatusOK {
			return
		}
	}
	_ = c.Close()
}

// packetUp sends each write as a request of its own, numbered, a few on their way at once.
type packetUp struct {
	mu    sync.Mutex
	seq   int
	send  func(seq int, b []byte)
	slots chan struct{}
	ctx   context.Context
}

func (u *packetUp) Write(p []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for off := 0; off < len(p); {
		n := min(len(p)-off, 256<<10)
		b := append([]byte(nil), p[off:off+n]...)
		select {
		case u.slots <- struct{}{}:
		case <-u.ctx.Done():
			return off, net.ErrClosed
		}
		seq := u.seq
		u.seq++
		go func() {
			defer func() { <-u.slots }()
			u.send(seq, b)
		}()
		off += n
	}
	return len(p), nil
}

func (u *packetUp) Close() error { return nil }
