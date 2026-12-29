package core

import (
	"net"
	"sync"
)

// coalesceConn joins writes that arrive while the previous one is still going out into one
// write: under load the HTTP/2 tunnel's many small frames (one per packet) leave as a few
// large TCP segments; when idle, a write goes at once, so no delay is added.
type coalesceConn struct {
	net.Conn
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	spare  []byte
	err    error
	closed bool
	limit  int
}

// coalesceLimit is how much may wait before a writer has to wait too (back pressure).
const coalesceLimit = 1 << 20

func newCoalesceConn(c net.Conn) *coalesceConn { return coalesced(c, coalesceLimit) }

func coalesced(c net.Conn, limit int) *coalesceConn {
	cc := &coalesceConn{Conn: c, limit: limit}
	cc.cond = sync.NewCond(&cc.mu)
	go cc.flusher()
	return cc
}

func (c *coalesceConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) >= c.limit && c.err == nil && !c.closed {
		c.cond.Wait()
	}
	if c.err != nil {
		return 0, c.err
	}
	if c.closed {
		return 0, net.ErrClosed
	}
	c.buf = append(c.buf, b...)
	c.cond.Broadcast()
	return len(b), nil
}

func (c *coalesceConn) flusher() {
	c.mu.Lock()
	for {
		for len(c.buf) == 0 && !c.closed {
			c.cond.Wait()
		}
		if len(c.buf) == 0 && c.closed {
			c.mu.Unlock()
			return
		}
		out := c.buf
		c.buf = c.spare[:0]
		c.cond.Broadcast()
		c.mu.Unlock()
		_, err := c.Conn.Write(out)
		c.mu.Lock()
		c.spare = out[:0]
		if err != nil {
			c.err = err
			c.closed = true
			c.cond.Broadcast()
			c.mu.Unlock()
			return
		}
		c.cond.Broadcast()
	}
}

func (c *coalesceConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.cond.Broadcast()
	c.mu.Unlock()
	return c.Conn.Close()
}
