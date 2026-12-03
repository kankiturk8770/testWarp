package core

import (
	"context"
	"fmt"
	"net/http"
	"runtime/debug"
)

// AccessFunc answers one request to a team's Access host (what accessDo sends).
type AccessFunc = func(ctx context.Context, host string, req *http.Request) (*http.Response, []byte, error)

// APIFunc answers one WARP API call (what apiCall sends), filling out from the JSON reply.
type APIFunc = func(ctx context.Context, method, path, token string, headers map[string]string, raw []byte, out any) error

// SetTestHooks points the Access sign-in and the WARP API at functions in this process, for
// the shared library's own end-to-end tests (package core's tests set the variables directly).
// The app never calls it. It gives back a function that puts the real ones back.
func SetTestHooks(access AccessFunc, api APIFunc) (restore func()) {
	oldAccess, oldAPI := accessDo, apiTest
	if access != nil {
		accessDo = access
	}
	apiTest = api
	return func() { accessDo, apiTest = oldAccess, oldAPI }
}

// LogPanic writes a recovered panic and its stack to the log the app drains (the «گزارش» screen).
func LogPanic(where string, p any) {
	logf("PANIC in %s: %v", where, p)
	for _, line := range splitLines(string(debug.Stack())) {
		logf("  %s", line)
	}
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// PanicError is a recovered panic as an error («CORE_PANIC»).
func PanicError(where string, p any) error { return fmt.Errorf("internal error in %s: %v", where, p) }
