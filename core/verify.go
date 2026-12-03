package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Trace is what Cloudflare's trace page says about a request: where it left the network.
type Trace struct {
	IP   string `json:"ip"`
	Colo string `json:"colo"` // the data centre (IATA code: FRA, IST…)
	Loc  string `json:"loc"`  // its country (DE, TR…)
	Warp string `json:"warp"` // on / plus when it came through WARP
	RTT  int    `json:"rtt_ms"`
}

// defaultVerifyURLs: Cloudflare's trace by address (no lookup needed inside the tunnel).
// HTTPS first: plain http://1.1.1.1 now answers 301 (to https) with no trace lines in it.
var defaultVerifyURLs = []string{"https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace", "http://1.1.1.1/cdn-cgi/trace"}

// traceVia makes a real request through the tunnel (dial is the session's stack) and reads
// where it came out. A 2xx answer without trace lines (a 204 check page) counts too.
func traceVia(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), urls []string, wait time.Duration) (*Trace, error) {
	if len(urls) == 0 {
		urls = defaultVerifyURLs
	}
	var last error
	for _, u := range urls {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		t, err := traceOnce(ctx, dial, u, wait)
		if err == nil {
			return t, nil
		}
		last = err
	}
	return nil, last
}

// verifyRoots are the CAs the HTTPS check trusts: the system's (Go reads Android's
// /system/etc/security/cacerts); nil means the same. Tests put their own here.
var verifyRoots *x509.CertPool

func traceOnce(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), raw string, wait time.Duration) (*Trace, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("verify url must be http:// or https:// (%s)", raw)
	}
	host := u.Host
	if u.Port() == "" {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		host = net.JoinHostPort(u.Hostname(), port)
	}
	cctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	c, err := dial(cctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := cctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if u.Scheme == "https" {
		// a real certificate check (1.1.1.1's certificate names its address): an answer that
		// passes it came from Cloudflare through the tunnel, not from something on the way
		tc := tls.Client(c, &tls.Config{ServerName: u.Hostname(), RootCAs: verifyRoots, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(cctx); err != nil {
			return nil, err
		}
		c = tc
	}
	req, _ := http.NewRequest(http.MethodGet, raw, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Close = true
	// one round trip: from the request to the answer (the connect before it is a second one)
	start := time.Now()
	if err := req.Write(c); err != nil {
		return nil, err
	}
	rsp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		return nil, err
	}
	defer rsp.Body.Close()
	rtt := int(time.Since(start).Milliseconds())
	body, _ := io.ReadAll(io.LimitReader(rsp.Body, 8<<10))
	t := &Trace{RTT: rtt}
	if rsp.StatusCode/100 == 3 {
		// a redirect is still an answer from the far side: the tunnel carries traffic, only
		// where it came out is unknown (an unknown exit passes the exit rule)
		return t, nil
	}
	if rsp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("check page answered %s", rsp.Status)
	}
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			t.IP = v
		case "colo":
			t.Colo = v
		case "loc":
			t.Loc = v
		case "warp":
			t.Warp = v
		}
	}
	return t, nil
}

// ExitRule says where the traffic may leave Cloudflare: data centres (FRA) or countries (DE).
// An empty Allow allows all; Deny wins over Allow.
type ExitRule struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
}

// ok says whether a trace is an allowed exit; an unknown place passes (nothing to judge by).
func (r *ExitRule) ok(t *Trace) bool {
	if r == nil || t == nil || (t.Colo == "" && t.Loc == "") {
		return true
	}
	match := func(list []string) bool {
		for _, x := range list {
			x = strings.ToUpper(strings.TrimSpace(x))
			if x != "" && (x == strings.ToUpper(t.Colo) || x == strings.ToUpper(t.Loc)) {
				return true
			}
		}
		return false
	}
	if match(r.Deny) {
		return false
	}
	return len(r.Allow) == 0 || match(r.Allow)
}

var errExit = errors.New("exit location not allowed")

// ------------------------------------------------------------------- memory

// memory is what worked last on this phone: per transport the gateway (and inner one), and
// per gateway the disguise level that passed. Kept in memory.json next to the accounts.
type memory struct {
	Last   map[string]memLast  `json:"last"`
	Levels map[string]memLevel `json:"levels"`
}

type memLast struct {
	Gateway string `json:"gateway"`
	Inner   string `json:"inner,omitempty"`
	Level   string `json:"level,omitempty"`
	At      int64  `json:"at"`
}

type memLevel struct {
	Level string `json:"level"`
	At    int64  `json:"at"`
}

var memMu sync.Mutex

func memPath(dir string) string { return filepath.Join(dir, "memory.json") }

func loadMemory(dir string) memory {
	memMu.Lock()
	defer memMu.Unlock()
	return loadMemoryLocked(dir)
}

func loadMemoryLocked(dir string) memory {
	var m memory
	if raw, err := os.ReadFile(memPath(dir)); err == nil {
		_ = json.Unmarshal(raw, &m)
	}
	if m.Last == nil {
		m.Last = map[string]memLast{}
	}
	if m.Levels == nil {
		m.Levels = map[string]memLevel{}
	}
	return m
}

func updateMemory(dir string, f func(*memory)) {
	if dir == "" {
		return
	}
	memMu.Lock()
	defer memMu.Unlock()
	m := loadMemoryLocked(dir)
	f(&m)
	// forget levels nobody used for a month
	for k, v := range m.Levels {
		if time.Since(time.Unix(v.At, 0)) > 30*24*time.Hour {
			delete(m.Levels, k)
		}
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	tmp := memPath(dir) + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, memPath(dir))
	}
}

func levelKey(kind, gateway string) string { return kind + "|" + gateway }
