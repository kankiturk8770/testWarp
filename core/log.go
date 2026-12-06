package core

import (
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// A small ring of log lines the app drains every second. Lines carry the local time
// and never secrets: keys and tokens are not passed to logf.
var logRing = struct {
	sync.Mutex
	lines []string
}{}

const logKeep = 400

func logf(format string, args ...any) {
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)
	logRing.Lock()
	logRing.lines = append(logRing.lines, line)
	if n := len(logRing.lines); n > logKeep {
		logRing.lines = append([]string(nil), logRing.lines[n-logKeep:]...)
	}
	logRing.Unlock()
}

// DrainLog returns the lines written since the last call, newline separated.
func DrainLog() string {
	logRing.Lock()
	defer logRing.Unlock()
	if len(logRing.lines) == 0 {
		return ""
	}
	out := strings.Join(logRing.lines, "\n")
	// the old lines' strings are let go (the backing array stays for the next ones)
	clear(logRing.lines)
	logRing.lines = logRing.lines[:0]
	return out
}

// clip cuts s to at most n bytes without splitting a character, with «…» when it was cut.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
