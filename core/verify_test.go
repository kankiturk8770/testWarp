package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func plainDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// A redirect is not proof the tunnel reaches Cloudflare (a captive portal or a filter answers
// one too): only 2xx with an exit address, or 204, counts.
func TestTraceWantsARealAnswer(t *testing.T) {
	cases := []struct {
		name string
		h    http.HandlerFunc
		ok   bool
	}{
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.invalid/cdn-cgi/trace", http.StatusMovedPermanently)
		}, false},
		{"page without ip", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>blocked</html>")) }, false},
		{"bad ip", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ip=nonsense\ncolo=IST\n")) }, false},
		{"no content", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }, true},
		{"trace", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ip=203.0.113.9\ncolo=IST\n")) }, true},
	}
	for _, c := range cases {
		srv := httptest.NewTLSServer(c.h)
		old := verifyRoots
		verifyRoots = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		tr, err := traceVia(context.Background(), plainDial, []string{srv.URL + "/cdn-cgi/trace"}, 3*time.Second)
		verifyRoots = old
		srv.Close()
		if (err == nil && tr != nil) != c.ok {
			t.Fatalf("%s: ok=%v err=%v", c.name, c.ok, err)
		}
	}
}

func TestTraceOverHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fl=1\nip=203.0.113.9\ncolo=IST\nloc=TR\nwarp=on\n"))
	}))
	defer srv.Close()
	old := verifyRoots
	verifyRoots = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	defer func() { verifyRoots = old }()
	tr, err := traceVia(context.Background(), plainDial, []string{srv.URL + "/cdn-cgi/trace"}, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Colo != "IST" || tr.Loc != "TR" || tr.IP != "203.0.113.9" {
		t.Fatalf("trace %+v", tr)
	}
	// a certificate the check does not trust is no answer
	verifyRoots = nil
	if _, err := traceVia(context.Background(), plainDial, []string{srv.URL + "/cdn-cgi/trace"}, 3*time.Second); err == nil {
		t.Fatal("an untrusted certificate passed")
	}
}
