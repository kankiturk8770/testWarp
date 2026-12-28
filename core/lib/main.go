// Package main is the core as a shared library for Android (libkanki.so). Every call
// answers with a C string the caller hands back to kanki_free.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	core "kanki/core"
)

// Version is set at build time (-X main.Version=...).
var Version = "dev"

var (
	// mu guards session only, never held over a network call, so kanki_status never waits
	mu      sync.Mutex
	session *core.Session
	// startMu keeps one start or stop at a time
	startMu sync.Mutex
)

func init() {
	// libraries below the core print to the standard logger; the app shows our own log
	log.SetOutput(io.Discard)
}

// replyText is the JSON answer of every call, plain ASCII.
func replyText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"ok":false,"error":"encode"}`)
	}
	return asciiJSON(b)
}

// safely runs one exported call's work so that a Go panic in it becomes an error reply and a
// stack in the log, never the end of the app: a panic that leaves a cgo call kills the whole
// Android process (0.18.0: «فعال‌سازی مسیر Z» closed the app this way).
func safely(where string, f func() string) (out string) {
	defer func() {
		if p := recover(); p != nil {
			core.LogPanic(where, p)
			out = failText(core.PanicError(where, p))
		}
	}()
	return f()
}

// quietly is safely for the calls that answer nothing.
func quietly(where string, f func()) {
	defer func() {
		if p := recover(); p != nil {
			core.LogPanic(where, p)
		}
	}()
	f()
}

// asciiJSON writes every non-ASCII character as a \u escape, so the JNI side (which wants
// modified UTF-8) gets plain ASCII and Persian text arrives whole.
func asciiJSON(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		switch {
		case r < 0x80:
			sb.WriteRune(r)
		case r <= 0xffff:
			fmt.Fprintf(&sb, "\\u%04x", r)
		default:
			r -= 0x10000
			fmt.Fprintf(&sb, "\\u%04x\\u%04x", 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		}
	}
	return sb.String()
}

// cStr reads a C string; a nil pointer is the empty string.
func cStr(p *C.char) string {
	if p == nil {
		return ""
	}
	return C.GoString(p)
}

func failText(err error) string {
	return replyText(map[string]any{"ok": false, "error": err.Error(), "error_fa": core.Persian(err.Error()), "code": core.ErrCode(err)})
}

//export kanki_free
func kanki_free(p *C.char) {
	if p != nil {
		C.free(unsafe.Pointer(p))
	}
}

//export kanki_version
func kanki_version() *C.char {
	return C.CString(safely("kanki_version", func() string { return replyText(map[string]any{"version": Version}) }))
}

// kanki_crash_file makes the Go runtime write a crash it cannot recover from (a panic on another
// goroutine, a fatal error) to the file at path as well, so the app can show it after a restart.
//
//export kanki_crash_file
func kanki_crash_file(path *C.char) *C.char {
	return C.CString(safely("kanki_crash_file", func() string { return crashFileText(cStr(path)) }))
}

func crashFileText(path string) string {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return failText(err)
	}
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		_ = f.Close()
		return failText(err)
	}
	_ = f.Close() // SetCrashOutput keeps its own copy of the descriptor
	return replyText(map[string]any{"ok": true})
}

// kanki_start stops a running session and starts one from the JSON config.
//
//export kanki_start
func kanki_start(cfg *C.char) *C.char {
	return C.CString(safely("kanki_start", func() string {
		raw := []byte(cStr(cfg))
		startMu.Lock()
		defer startMu.Unlock()
		mu.Lock()
		old := session
		session = nil
		mu.Unlock()
		if old != nil {
			old.Stop()
		}
		s, err := core.Start(raw)
		if err != nil {
			return failText(err)
		}
		mu.Lock()
		session = s
		mu.Unlock()
		return replyText(map[string]any{"ok": true})
	}))
}

//export kanki_status
func kanki_status() *C.char {
	return C.CString(safely("kanki_status", func() string {
		mu.Lock()
		s := session
		mu.Unlock()
		if s == nil {
			return replyText(core.Status{State: "stopped"})
		}
		return replyText(s.Status())
	}))
}

//export kanki_stop
func kanki_stop() {
	quietly("kanki_stop", func() {
		startMu.Lock()
		defer startMu.Unlock()
		mu.Lock()
		s := session
		session = nil
		mu.Unlock()
		if s != nil {
			s.Stop()
		}
	})
}

//export kanki_log
func kanki_log() *C.char {
	return C.CString(safely("kanki_log", func() string { return jniText(core.DrainLog()) }))
}

// jniText is text JNI's NewStringUTF takes whole: valid UTF-8 of at most three bytes a
// character (it wants modified UTF-8), anything else a «?». A byte cut in the middle of a
// character (a response snippet) is never handed on.
func jniText(s string) string {
	s = strings.ToValidUTF8(s, "?")
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if r == 0 || utf8.RuneLen(r) > 3 {
			sb.WriteByte('?')
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

type regRequest struct {
	// "wg", "masque", or "team": a Zero Trust team's WireGuard device at path and its MASQUE
	// device at masque_path (either path empty: that one is skipped)
	Kind       string `json:"kind"`
	Path       string `json:"path"`
	MasquePath string `json:"masque_path,omitempty"`
	TeamToken  string `json:"team_token,omitempty"`
	Team       string `json:"team,omitempty"`
	// a Zero Trust service token instead of the login page's token
	ServiceID     string `json:"service_id,omitempty"`
	ServiceSecret string `json:"service_secret,omitempty"`
	TimeoutS      int    `json:"timeout_s,omitempty"`
	// reach the API through a MASQUE tunnel of this account file (when the API is blocked)
	Via   string `json:"via,omitempty"`
	ViaH2 bool   `json:"via_h2,omitempty"`
	// how the API is reached
	Proxy string         `json:"proxy,omitempty"`
	IP    string         `json:"ip,omitempty"`
	TLS   *core.TLSPrint `json:"tls,omitempty"`
	ECH   bool           `json:"ech,omitempty"`
	From  core.ECHOpts   `json:"ech_from,omitempty"`
	Frag  bool           `json:"fragment,omitempty"`
	FragS string         `json:"frag_size,omitempty"`
	FragD string         `json:"frag_delay,omitempty"`
	FragM string         `json:"frag_mode,omitempty"`
}

// netCtx is ctx carrying how this request reaches the network.
func (r *regRequest) netCtx(ctx context.Context) (context.Context, error) {
	o := core.APIOpts{Print: r.TLS, ECH: r.ECH, From: r.From}
	if r.Frag {
		f, err := core.ParseFrag(r.FragS, r.FragD, r.FragM)
		if err != nil {
			return nil, err
		}
		o.Frag = f
	}
	return core.WithNet(ctx, core.Outbound{Proxy: r.Proxy, IP: r.IP}, o), nil
}

// kanki_register makes one WARP account and saves it; it blocks until Cloudflare answers.
//
//export kanki_register
func kanki_register(req *C.char) *C.char {
	return C.CString(safely("kanki_register", func() string { return registerJSON(cStr(req)) }))
}

// registerJSON is kanki_register without C: the request and the reply as JSON text.
func registerJSON(raw string) string {
	var r regRequest
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return failText(err)
	}
	if r.TimeoutS <= 0 {
		r.TimeoutS = 120
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.TimeoutS)*time.Second)
	defer cancel()
	ctx, err := r.netCtx(ctx)
	if err != nil {
		return failText(err)
	}
	regOne := func(ctx context.Context, kind, path, tok, team string) (*core.Account, error) {
		if r.Via != "" {
			return core.RegisterThrough(ctx, r.Via, r.ViaH2, kind, path, tok, team)
		}
		return core.Register(ctx, kind, path, tok, team)
	}
	token := func(ctx context.Context) (string, error) {
		if r.ServiceID != "" {
			// a fresh enrolment token for every device
			return core.TeamTokenFromService(ctx, r.Team, r.ServiceID, r.ServiceSecret)
		}
		return r.TeamToken, nil
	}
	if r.Kind == "team" {
		res, err := core.RegisterTeam(ctx, r.Team, r.Path, r.MasquePath, token, regOne)
		out := map[string]any{"ok": err == nil, "team": core.TeamName(r.Team)}
		if res != nil {
			out["wg"] = deviceReply(r.Path, res.WG, res.WGErr)
			out["masque"] = deviceReply(r.MasquePath, res.Masque, res.MasqueErr)
		}
		if err != nil {
			out["error"], out["error_fa"], out["code"] = err.Error(), core.Persian(err.Error()), core.ErrCode(err)
		}
		return replyText(out)
	}
	tok, err := token(ctx)
	if err != nil {
		return failText(err)
	}
	a, err := regOne(ctx, r.Kind, r.Path, tok, r.Team)
	if err != nil {
		return failText(err)
	}
	if a == nil {
		return failText(fmt.Errorf("%s registration gave no account", r.Kind))
	}
	return replyText(map[string]any{"ok": true, "v4": a.V4, "v6": a.V6})
}

// deviceReply says how one device of a team registration came out.
// A device that was not reached says so; it never reads an account that is not there.
func deviceReply(path string, a *core.Account, err error) map[string]any {
	switch {
	case path == "":
		return map[string]any{"ok": false, "skipped": true}
	case err != nil:
		return map[string]any{"ok": false, "error": err.Error(), "code": core.ErrCode(err)}
	case a == nil:
		return map[string]any{"ok": false, "error": "not tried", "code": "NOT_TRIED"}
	}
	return map[string]any{"ok": true, "v4": a.V4, "v6": a.V6, "endpoint": a.EndpointV4}
}

// kanki_scan probes gateways and answers with those that answered, fastest first. It blocks
// for at most the scan's budget (kanki_scan_cancel ends it sooner).
//
//export kanki_scan
func kanki_scan(req *C.char) *C.char {
	return C.CString(safely("kanki_scan", func() string { return scanJSON(cStr(req)) }))
}

// scanJSON is kanki_scan without C.
func scanJSON(raw string) string {
	{
		var r struct {
			core.ScanReq
			Proxy string `json:"proxy,omitempty"`
			IP    string `json:"ip,omitempty"`
		}
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return failText(err)
		}
		ctx := core.WithNet(context.Background(), core.Outbound{Proxy: r.Proxy, IP: r.IP}, core.APIOpts{})
		res, err := core.Scan(ctx, r.ScanReq)
		if err != nil {
			return failText(err)
		}
		if res.Hits == nil {
			res.Hits = []core.ScanHit{}
		}
		return replyText(map[string]any{"ok": true, "hits": res.Hits, "sent": res.Sent, "rate": res.Rate, "slowdowns": res.Slowdowns, "cut": res.Cut})
	}
}

// kanki_scan_progress says how far the running scan is (polled while kanki_scan blocks).
//
//export kanki_scan_progress
func kanki_scan_progress() *C.char {
	return C.CString(safely("kanki_scan_progress", func() string { return replyText(core.ScanProgress()) }))
}

//export kanki_scan_cancel
func kanki_scan_cancel() { quietly("kanki_scan_cancel", core.CancelScan) }

// kanki_probe: a short tunnel to one gateway and one request through it (its city).
//
//export kanki_probe
func kanki_probe(req *C.char) *C.char {
	return C.CString(safely("kanki_probe", func() string { return probeJSON(cStr(req)) }))
}

// probeJSON is kanki_probe without C.
func probeJSON(raw string) string {
	{
		var r struct {
			Account  string    `json:"account"`
			Kind     string    `json:"kind"`
			Endpoint string    `json:"endpoint"`
			AWG      *core.AWG `json:"awg,omitempty"`
			// the Amnezia level learned for this network (tried first)
			Level    string `json:"level,omitempty"`
			TimeoutS int    `json:"timeout_s,omitempty"`
			Proxy    string `json:"proxy,omitempty"`
			IP       string `json:"ip,omitempty"`
		}
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return failText(err)
		}
		if r.TimeoutS <= 0 {
			r.TimeoutS = 20
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.TimeoutS)*time.Second)
		defer cancel()
		ctx = core.WithNet(ctx, core.Outbound{Proxy: r.Proxy, IP: r.IP}, core.APIOpts{})
		t, err := core.ProbeThrough(ctx, r.Account, r.Kind, r.Endpoint, r.AWG, r.Level)
		if err != nil {
			return failText(err)
		}
		return replyText(map[string]any{"ok": true, "ip": t.IP, "colo": t.Colo, "loc": t.Loc, "warp": t.Warp, "rtt_ms": t.RTT})
	}
}

// kanki_helper reads (and, with «probe», tries) a config of the user's for the exit's country.
//
//export kanki_helper
func kanki_helper(req *C.char) *C.char {
	return C.CString(safely("kanki_helper", func() string { return helperJSON(cStr(req)) }))
}

// helperJSON is kanki_helper without C.
func helperJSON(raw string) string {
	var r struct {
		Config string `json:"config"`
		// a MASQUE account's file: the gateways' key is checked against it
		Account  string `json:"account,omitempty"`
		Probe    bool   `json:"probe"`
		TimeoutS int    `json:"timeout_s,omitempty"`
		Proxy    string `json:"proxy,omitempty"`
		IP       string `json:"ip,omitempty"`
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return failText(fmt.Errorf("helper request: %w", err))
	}
	if r.TimeoutS <= 0 {
		r.TimeoutS = 25
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.TimeoutS)*time.Second)
	defer cancel()
	ctx = core.WithNet(ctx, core.Outbound{Proxy: r.Proxy, IP: r.IP}, core.APIOpts{})
	rep, err := core.CheckHelper(ctx, r.Config, r.Account, r.Probe)
	if err != nil {
		return failText(err)
	}
	return replyText(struct {
		OK bool `json:"ok"`
		*core.HelperReport
	}{true, rep})
}

// kanki_import turns the old core's account files into ours.
//
//export kanki_import
func kanki_import(req *C.char) *C.char {
	return C.CString(safely("kanki_import", func() string {
		raw := cStr(req)
		var r struct {
			From string `json:"from"`
			To   string `json:"to"`
		}
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return failText(err)
		}
		made, err := core.ImportAether(r.From, r.To)
		if err != nil {
			return failText(err)
		}
		if made == nil {
			made = []string{}
		}
		return replyText(map[string]any{"ok": true, "made": made})
	}))
}

func main() {}
