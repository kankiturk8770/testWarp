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

// 0.15.0 on a phone: http://1.1.1.1 answered 301 through a working tunnel and every MASQUE
// gateway was dropped as "no answer". A redirect is an answer.
func TestTraceTakesARedirectAsAnAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/cdn-cgi/trace", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	tr, err := traceVia(context.Background(), plainDial, []string{srv.URL + "/cdn-cgi/trace"}, 3*time.Second)
	if err != nil || tr == nil {
		t.Fatalf("301 should pass: %v", err)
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
