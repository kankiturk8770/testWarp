package core

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

// A gateway that brings the tunnel up but carries no traffic: every dial hangs. hopTrace must give
// up within hopBudget for all URLs together (it was URLs × VerifyWait = 20s), and each URL gets
// at most hopTry.
func TestHopTraceHasOneBudget(t *testing.T) {
	oldB, oldT := hopBudget, hopTry
	hopBudget, hopTry = 600*time.Millisecond, 400*time.Millisecond
	defer func() { hopBudget, hopTry = oldB, oldT }()
	var mu sync.Mutex
	var tries []time.Duration
	hang := func(ctx context.Context, network, addr string) (net.Conn, error) {
		start := time.Now()
		<-ctx.Done()
		mu.Lock()
		tries = append(tries, time.Since(start))
		mu.Unlock()
		return nil, ctx.Err()
	}
	start := time.Now()
	_, err := hopTrace(context.Background(), hang, []string{"http://1.1.1.1/cdn-cgi/trace", "http://1.0.0.1/cdn-cgi/trace", "http://1.1.1.1/x"}, 10)
	took := time.Since(start)
	if err == nil {
		t.Fatal("a hop with no traffic passed")
	}
	if took > 900*time.Millisecond {
		t.Fatalf("hop check took %v, budget %v", took, hopBudget)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tries) == 0 || tries[0] > 550*time.Millisecond {
		t.Fatalf("first URL waited %v, want about hopTry", tries)
	}
	// the real numbers: 6s in all, 4s for one URL
	if oldB != 6*time.Second || oldT != 4*time.Second {
		t.Fatalf("budget %v / %v, want 6s / 4s", oldB, oldT)
	}
}

// The trace's warp= reaches the status the app reads (the "verified via … warp=" line was empty).
func TestStatusCarriesWarp(t *testing.T) {
	s := &Session{}
	s.noteTrace(&Trace{IP: "104.28.1.1", Colo: "IST", Loc: "TR", Warp: "on", RTT: 80})
	st := s.Status()
	if st.Warp != "on" || st.Colo != "IST" {
		t.Fatalf("status %+v", st)
	}
	b, _ := json.Marshal(st)
	if !strings.Contains(string(b), `"warp":"on"`) {
		t.Fatalf("json %s", b)
	}
}
