package core

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// serveHTTPProxy answers HTTP proxy requests (CONNECT for HTTPS, plain requests for http://)
// on a loopback address and makes each connection through the tunnel's stack.
func serveHTTPProxy(ctx context.Context, addr string, st *Stack) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go httpProxyConn(ctx, c, st)
		}
	}()
	return ln, nil
}

func httpProxyConn(ctx context.Context, c net.Conn, st *Stack) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	target := req.Host
	if req.Method != http.MethodConnect {
		target = req.URL.Host
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		port := "80"
		if req.Method == http.MethodConnect || req.URL.Scheme == "https" {
			port = "443"
		}
		target = net.JoinHostPort(strings.Trim(target, "[]"), port)
	}
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	up, err := st.DialContext(dctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	// the session stopping ends the connection at once
	defer context.AfterFunc(ctx, func() { _ = c.Close(); _ = up.Close() })()
	_ = c.SetDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		if br.Buffered() > 0 {
			b, _ := br.Peek(br.Buffered())
			if _, err := up.Write(b); err != nil {
				return
			}
		}
		relay(c, up)
		return
	}
	// a plain request: sent on as an origin request; one request per connection
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Close = true
	if err := req.Write(up); err != nil {
		return
	}
	_, _ = io.Copy(c, up)
}
