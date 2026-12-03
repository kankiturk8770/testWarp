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
	"strings"
	"sync"
	"time"
	"unsafe"

	core "kanki/core"
)

// Version is set at build time (-X main.Version=...).
var Version = "dev"

var (
	mu      sync.Mutex
	session *core.Session
)

func init() {
	// libraries below the core print to the standard logger; the app shows our own log
	log.SetOutput(io.Discard)
}

func reply(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"ok":false,"error":"encode"}`)
	}
	return C.CString(asciiJSON(b))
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

func fail(err error) *C.char {
	return reply(map[string]any{"ok": false, "error": err.Error(), "error_fa": core.Persian(err.Error())})
}

//export kanki_free
func kanki_free(p *C.char) { C.free(unsafe.Pointer(p)) }

//export kanki_version
func kanki_version() *C.char { return reply(map[string]any{"version": Version}) }

// kanki_start stops a running session and starts one from the JSON config.
//
//export kanki_start
func kanki_start(cfg *C.char) *C.char {
	raw := []byte(C.GoString(cfg))
	mu.Lock()
	defer mu.Unlock()
	if session != nil {
		session.Stop()
		session = nil
	}
	s, err := core.Start(raw)
	if err != nil {
		return fail(err)
	}
	session = s
	return reply(map[string]any{"ok": true})
}

//export kanki_status
func kanki_status() *C.char {
	mu.Lock()
	s := session
	mu.Unlock()
	if s == nil {
		return reply(core.Status{State: "stopped"})
	}
	return reply(s.Status())
}

//export kanki_stop
func kanki_stop() {
	mu.Lock()
	s := session
	session = nil
	mu.Unlock()
	if s != nil {
		s.Stop()
	}
}

//export kanki_log
func kanki_log() *C.char { return C.CString(core.DrainLog()) }

type regRequest struct {
	Kind      string `json:"kind"`
	Path      string `json:"path"`
	TeamToken string `json:"team_token,omitempty"`
	Team      string `json:"team,omitempty"`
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

func (r *regRequest) apply() error {
	core.SetOutbound(core.Outbound{Proxy: r.Proxy, IP: r.IP})
	o := core.APIOpts{Print: r.TLS, ECH: r.ECH, From: r.From}
	if r.Frag {
		f, err := core.ParseFrag(r.FragS, r.FragD, r.FragM)
		if err != nil {
			return err
		}
		o.Frag = f
	}
	core.SetAPIOpts(o)
	return nil
}

// kanki_register makes one WARP account and saves it; it blocks until Cloudflare answers.
//
//export kanki_register
func kanki_register(req *C.char) *C.char {
	var r regRequest
	if err := json.Unmarshal([]byte(C.GoString(req)), &r); err != nil {
		return fail(err)
	}
	if err := r.apply(); err != nil {
		return fail(err)
	}
	if r.TimeoutS <= 0 {
		r.TimeoutS = 120
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.TimeoutS)*time.Second)
	defer cancel()
	if r.ServiceID != "" {
		tok, err := core.TeamTokenFromService(ctx, r.Team, r.ServiceID, r.ServiceSecret)
		if err != nil {
			return fail(err)
		}
		r.TeamToken = tok
	}
	var a *core.Account
	var err error
	if r.Via != "" {
		a, err = core.RegisterThrough(ctx, r.Via, r.ViaH2, r.Kind, r.Path, r.TeamToken, r.Team)
	} else {
		a, err = core.Register(ctx, r.Kind, r.Path, r.TeamToken, r.Team)
	}
	if err != nil {
		return fail(err)
	}
	return reply(map[string]any{"ok": true, "v4": a.V4, "v6": a.V6})
}

// kanki_scan probes gateways and answers with those that answered, fastest first. It blocks
// for at most the scan's budget (kanki_scan_cancel ends it sooner).
//
//export kanki_scan
func kanki_scan(req *C.char) *C.char {
	var r struct {
		core.ScanReq
		Proxy string `json:"proxy,omitempty"`
		IP    string `json:"ip,omitempty"`
	}
	if err := json.Unmarshal([]byte(C.GoString(req)), &r); err != nil {
		return fail(err)
	}
	core.SetOutbound(core.Outbound{Proxy: r.Proxy, IP: r.IP})
	hits, err := core.Scan(context.Background(), r.ScanReq)
	if err != nil {
		return fail(err)
	}
	if hits == nil {
		hits = []core.ScanHit{}
	}
	return reply(map[string]any{"ok": true, "hits": hits})
}

//export kanki_scan_cancel
func kanki_scan_cancel() { core.CancelScan() }

// kanki_probe: a short tunnel to one gateway and one request through it (its city).
//
//export kanki_probe
func kanki_probe(req *C.char) *C.char {
	var r struct {
		Account  string    `json:"account"`
		Kind     string    `json:"kind"`
		Endpoint string    `json:"endpoint"`
		AWG      *core.AWG `json:"awg,omitempty"`
		TimeoutS int       `json:"timeout_s,omitempty"`
	}
	if err := json.Unmarshal([]byte(C.GoString(req)), &r); err != nil {
		return fail(err)
	}
	if r.TimeoutS <= 0 {
		r.TimeoutS = 20
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.TimeoutS)*time.Second)
	defer cancel()
	t, err := core.ProbeThrough(ctx, r.Account, r.Kind, r.Endpoint, r.AWG)
	if err != nil {
		return fail(err)
	}
	return reply(map[string]any{"ok": true, "ip": t.IP, "colo": t.Colo, "loc": t.Loc, "warp": t.Warp, "rtt_ms": t.RTT})
}

// kanki_import turns the old core's account files into ours.
//
//export kanki_import
func kanki_import(req *C.char) *C.char {
	var r struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := json.Unmarshal([]byte(C.GoString(req)), &r); err != nil {
		return fail(err)
	}
	made, err := core.ImportAether(r.From, r.To)
	if err != nil {
		return fail(err)
	}
	if made == nil {
		made = []string{}
	}
	return reply(map[string]any{"ok": true, "made": made})
}

func main() {}
