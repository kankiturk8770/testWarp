package core

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

// serveSocks answers SOCKS5 CONNECT on a loopback address and makes each connection
// through the tunnel's stack. The app's own checks use it. With a password nobody else can: every app on
// a phone reaches its loopback ports, and one that found this one could learn the exit's address.
func serveSocks(ctx context.Context, addr, pass string, st *Stack) (net.Listener, error) {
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
			go socksConn(ctx, c, pass, st)
		}
	}()
	return ln, nil
}

func socksConn(ctx context.Context, c net.Conn, pass string, st *Stack) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	target, err := socksHandshake(c, pass)
	if err != nil {
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	up, err := st.DialContext(dctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}) // host unreachable
		return
	}
	defer up.Close()
	// the session stopping ends the connection at once
	defer context.AfterFunc(ctx, func() { _ = c.Close(); _ = up.Close() })()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	relay(c, up)
}

// socksHandshake reads the greeting and the request and returns the target "host:port".
func socksHandshake(c net.Conn, pass string) (string, error) {
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return "", err
	}
	if h[0] != 5 {
		return "", errors.New("not socks5")
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	// one method only, "no authentication" or the password; a client that does not offer it is told so
	method := byte(0)
	if pass != "" {
		method = 2
	}
	if !bytes.Contains(methods, []byte{method}) {
		_, _ = c.Write([]byte{5, 0xff})
		return "", errors.New("socks client offers no method we take")
	}
	if _, err := c.Write([]byte{5, method}); err != nil {
		return "", err
	}
	if pass != "" {
		if err := socksPassword(c, pass); err != nil {
			return "", err
		}
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", err
	}
	if req[1] != 1 { // CONNECT only
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", errors.New("command not supported")
	}
	var host string
	switch req[3] {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", err
		}
		host = net.IP(b[:]).String()
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", err
		}
		host = net.IP(b[:]).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return "", err
		}
		b := make([]byte, n[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", errors.New("address type not supported")
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))), nil
}

// socksPassword checks the client's name and password (RFC 1929).
func socksPassword(c net.Conn, pass string) error {
	var got [2]string
	b := make([]byte, 255)
	if _, err := io.ReadFull(c, b[:1]); err != nil {
		return err
	}
	for i := range got {
		if _, err := io.ReadFull(c, b[:1]); err != nil {
			return err
		}
		n := int(b[0])
		if _, err := io.ReadFull(c, b[:n]); err != nil {
			return err
		}
		got[i] = string(b[:n])
	}
	if subtle.ConstantTimeCompare([]byte(got[0]+"\x00"+got[1]), []byte(socksUser+"\x00"+pass)) != 1 {
		_, _ = c.Write([]byte{1, 1})
		return errors.New("socks client has another password")
	}
	_, err := c.Write([]byte{1, 0})
	return err
}

const socksUser = "kanki"

type closeWriter interface{ CloseWrite() error }

// relay copies both ways and closes each side's write half when the other ends.
func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	// give the other direction a moment to finish its last bytes, then end both
	t := time.NewTimer(5 * time.Second)
	select {
	case <-done:
	case <-t.C:
	}
	t.Stop()
	_ = a.Close()
	_ = b.Close()
}
