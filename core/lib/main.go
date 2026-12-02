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
	"io"
	"log"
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
	return C.CString(string(b))
}

func fail(err error) *C.char { return reply(map[string]any{"ok": false, "error": err.Error()}) }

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
	TimeoutS  int    `json:"timeout_s,omitempty"`
}

// kanki_register makes one WARP account and saves it; it blocks until Cloudflare answers.
//
//export kanki_register
func kanki_register(req *C.char) *C.char {
	var r regRequest
	if err := json.Unmarshal([]byte(C.GoString(req)), &r); err != nil {
		return fail(err)
	}
	if r.TimeoutS <= 0 {
		r.TimeoutS = 120
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.TimeoutS)*time.Second)
	defer cancel()
	a, err := core.Register(ctx, r.Kind, r.Path, r.TeamToken, r.Team)
	if err != nil {
		return fail(err)
	}
	return reply(map[string]any{"ok": true, "v4": a.V4, "v6": a.V6})
}

func main() {}
