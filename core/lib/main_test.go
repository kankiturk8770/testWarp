package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	core "kanki/core"
)

// The whole «فعال‌سازی مسیر Z» call as the app makes it (kanki_register with kind "team" and a
// service token), Access and the WARP API answered from this process: the JSON request in, the
// JSON reply out, the account files on disk. 0.18.0 closed the app when Access said no: the
// skipped MASQUE device had neither an account nor an error and deviceReply read a nil account.

type fakeCloudflare struct {
	t        *testing.T
	access   http.HandlerFunc
	api      func(method, path string, headers map[string]string, body map[string]any) (string, error)
	accessN  int32
	regCalls int32
}

func (f *fakeCloudflare) install(t *testing.T) {
	restore := core.SetTestHooks(
		func(ctx context.Context, host string, req *http.Request) (*http.Response, []byte, error) {
			atomic.AddInt32(&f.accessN, 1)
			if req.Header.Get("CF-Access-Client-Id") == "" || req.Header.Get("CF-Access-Client-Secret") == "" {
				t.Errorf("Access asked without the service token headers")
			}
			rec := httptest.NewRecorder()
			f.access(rec, req)
			rsp := rec.Result()
			body, _ := io.ReadAll(rsp.Body)
			return rsp, body, nil
		},
		func(ctx context.Context, method, path, token string, headers map[string]string, raw []byte, out any) error {
			atomic.AddInt32(&f.regCalls, 1)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			reply, err := f.api(method, path, headers, body)
			if err != nil {
				return err
			}
			return json.Unmarshal([]byte(reply), out)
		})
	t.Cleanup(restore)
}

func jwt(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	e := base64.RawURLEncoding
	return e.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + e.EncodeToString(b) + ".c2ln"
}

// tokenLink: Access lets the service token in and ends on the WARP link with a fresh token.
func tokenLink(n *int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		k := atomic.AddInt32(n, 1)
		w.Header().Set("Location", "com.cloudflare.warp://acme.cloudflareaccess.com/auth?token="+jwt(map[string]any{"n": k}))
		w.WriteHeader(http.StatusFound)
	}
}

func teamAPI(peerPEM string, masque func() (string, error)) func(string, string, map[string]string, map[string]any) (string, error) {
	return func(method, path string, h map[string]string, body map[string]any) (string, error) {
		switch {
		case method == http.MethodPost && path == "/reg":
			if h["CF-Access-Jwt-Assertion"] == "" {
				return "", errors.New("api 401: no team token")
			}
			return `{"id":"dev-1","token":"tok-1","account":{"license":"L"},"config":{"client_id":"AQID",
				"peers":[{"public_key":"bmq9uxV8B1JQfQuYp5ppZ7wGgw+u5UpgYiGzIYZbQEE=","endpoint":{"v4":"162.159.193.10:0","v6":""}}],
				"interface":{"addresses":{"v4":"100.96.0.7","v6":"2606:4700:cf1:1000::7"}}}}`, nil
		case method == http.MethodPatch && path == "/reg/dev-1":
			if body["key_type"] != "secp256r1" || body["tunnel_type"] != "masque" {
				return "", errors.New("bad masque patch")
			}
			if masque != nil {
				return masque()
			}
			p, _ := json.Marshal(peerPEM)
			return `{"id":"dev-1","token":"tok-1","config":{"client_id":"AQID",
				"peers":[{"public_key":` + string(p) + `,"endpoint":{"v4":"162.159.197.3:0","v6":""}}],
				"interface":{"addresses":{"v4":"100.96.0.8","v6":"2606:4700:cf1:1000::8"}}}}`, nil
		}
		return "", errors.New("unexpected " + method + " " + path)
	}
}

func peerPEM() string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type devReply struct {
	OK       bool   `json:"ok"`
	Skipped  bool   `json:"skipped"`
	V4       string `json:"v4"`
	Endpoint string `json:"endpoint"`
	Code     string `json:"code"`
	Error    string `json:"error"`
}

type teamReply struct {
	OK     bool      `json:"ok"`
	Team   string    `json:"team"`
	WG     *devReply `json:"wg"`
	Masque *devReply `json:"masque"`
	Code   string    `json:"code"`
	Error  string    `json:"error"`
}

// activate is the app's request (Kanki.registerTeam) for code KZ1 of team acme.
func activate(t *testing.T, dir string) (teamReply, string) {
	t.Helper()
	req, _ := json.Marshal(map[string]any{
		"kind": "team", "team": "acme", "timeout_s": 20,
		"path": filepath.Join(dir, "team-acme.json"), "masque_path": filepath.Join(dir, "team-acme-masque.json"),
		"service_id": "4f3c2b1a0d9e8f7a.access", "service_secret": "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e",
	})
	raw := safely("kanki_register", func() string { return registerJSON(string(req)) })
	for i := 0; i < len(raw); i++ {
		if raw[i] >= 0x80 {
			t.Fatalf("the reply must be plain ASCII for JNI: %q", raw)
		}
	}
	var r teamReply
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("reply is not JSON: %v: %s", err, raw)
	}
	if strings.Contains(raw, "PANIC") || r.Code == "CORE_PANIC" {
		t.Fatalf("a panic inside the call: %s\n%s", raw, core.DrainLog())
	}
	return r, raw
}

func TestActivateWhenAccessRefusesTheServiceToken(t *testing.T) {
	// exactly the phone's case: Access sends the request to its login page (the token is not let in)
	f := &fakeCloudflare{t: t, access: func(w http.ResponseWriter, r *http.Request) {
		meta := jwt(map[string]any{"service_token_status": false, "is_warp": false})
		http.Redirect(w, r, "/cdn-cgi/access/login/acme.cloudflareaccess.com?kid=1&meta="+meta+"&redirect_url=%2Fwarp", http.StatusFound)
	}, api: teamAPI(peerPEM(), nil)}
	f.install(t)
	dir := t.TempDir()
	r, raw := activate(t, dir)
	if r.OK || r.Code != core.CodeTeamAuthRejected || !strings.Contains(r.Error, "did not accept the service token") {
		t.Fatalf("got %s", raw)
	}
	if r.WG == nil || r.WG.OK || r.WG.Code != core.CodeTeamAuthRejected {
		t.Fatalf("wg: %s", raw)
	}
	if r.Masque == nil || r.Masque.OK || r.Masque.Skipped || !strings.Contains(r.Masque.Error, "not tried") || r.Masque.Code != core.CodeTeamAuthRejected {
		t.Fatalf("masque: %s", raw)
	}
	if f.regCalls != 0 {
		t.Fatalf("the API must not be asked when Access said no (%d calls)", f.regCalls)
	}
	if _, err := os.Stat(filepath.Join(dir, "team-acme.json")); err == nil {
		t.Fatal("no account file may be written")
	}
}

func TestActivateUnknownTeamAndUnreachableAccess(t *testing.T) {
	(&fakeCloudflare{t: t, access: func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, api: teamAPI(peerPEM(), nil)}).install(t)
	if r, raw := activate(t, t.TempDir()); r.OK || r.Code != core.CodeTeamNotFound || r.Masque == nil {
		t.Fatalf("got %s", raw)
	}
	restore := core.SetTestHooks(func(ctx context.Context, host string, req *http.Request) (*http.Response, []byte, error) {
		return nil, nil, errors.New("dial tcp: connection refused")
	}, nil)
	defer restore()
	if r, raw := activate(t, t.TempDir()); r.OK || r.Code != core.CodeTeamUnreachable || r.Masque == nil || r.Masque.OK {
		t.Fatalf("got %s", raw)
	}
}

func TestActivateMakesBothDevices(t *testing.T) {
	var n int32
	f := &fakeCloudflare{t: t, access: tokenLink(&n), api: teamAPI(peerPEM(), nil)}
	f.install(t)
	dir := t.TempDir()
	r, raw := activate(t, dir)
	if !r.OK || r.Team != "acme" || !r.WG.OK || !r.Masque.OK {
		t.Fatalf("got %s", raw)
	}
	if r.WG.Endpoint != "162.159.193.10" || r.Masque.Endpoint != "162.159.197.3" {
		t.Fatalf("gateways %s", raw)
	}
	if n != 2 {
		t.Fatalf("one fresh enrolment token per device, got %d", n)
	}
	for _, name := range []string{"team-acme.json", "team-acme-masque.json"} {
		a, err := core.LoadAccount(filepath.Join(dir, name))
		if err != nil || a.Team != "acme" {
			t.Fatalf("%s: %v %+v", name, err, a)
		}
	}
}

func TestActivateKeepsWireGuardWhenMasqueIsRefused(t *testing.T) {
	var n int32
	(&fakeCloudflare{t: t, access: tokenLink(&n), api: teamAPI(peerPEM(), func() (string, error) {
		return "", errors.New("api 403: masque not enabled for this team")
	})}).install(t)
	r, raw := activate(t, t.TempDir())
	if !r.OK || !r.WG.OK || r.Masque.OK || r.Masque.Error == "" {
		t.Fatalf("got %s", raw)
	}
}

// Cloudflare answering with half a reply, or something else than JSON: an error, never a panic.
func TestActivateSurvivesIncompleteCloudflareReplies(t *testing.T) {
	cases := map[string]func() (string, error){
		"no peers": func() (string, error) {
			return `{"id":"dev-1","token":"tok-1","config":{"peers":[],"interface":{"addresses":{}}}}`, nil
		},
		"no config":    func() (string, error) { return `{"id":"dev-1","token":"tok-1"}`, nil },
		"empty object": func() (string, error) { return `{}`, nil },
		"not json":     func() (string, error) { return `<html>502 Bad Gateway</html>`, nil },
		"null config":  func() (string, error) { return `{"id":"dev-1","token":"tok-1","config":null}`, nil },
		"peer no key": func() (string, error) {
			return `{"id":"dev-1","token":"tok-1","config":{"peers":[{"endpoint":{"v4":""}}]}}`, nil
		},
		"bad pem": func() (string, error) {
			return `{"id":"dev-1","token":"tok-1","config":{"peers":[{"public_key":"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----","endpoint":{"v4":"162.159.197.3:0"}}],"interface":{"addresses":{"v4":"100.96.0.8"}}}}`, nil
		},
	}
	for name, masque := range cases {
		t.Run(name, func(t *testing.T) {
			var n int32
			(&fakeCloudflare{t: t, access: tokenLink(&n), api: teamAPI(peerPEM(), masque)}).install(t)
			r, raw := activate(t, t.TempDir())
			if !r.WG.OK || r.Masque.OK || r.Masque.Error == "" {
				t.Fatalf("got %s", raw)
			}
		})
		t.Run("wg "+name, func(t *testing.T) {
			var n int32
			reg := masque
			(&fakeCloudflare{t: t, access: tokenLink(&n), api: func(method, path string, h map[string]string, b map[string]any) (string, error) {
				if path == "/reg" {
					return reg()
				}
				return teamAPI(peerPEM(), nil)(method, path, h, b)
			}}).install(t)
			r, raw := activate(t, t.TempDir())
			if r.WG == nil || r.WG.OK || r.WG.Error == "" {
				t.Fatalf("got %s", raw)
			}
		})
	}
	// Access answering 200 without any token, and one with a broken UTF-8 body (cut mid-character)
	for _, body := range []string{"<html>sign in</html>", "<html>\xd8\xa7\xd8</html>"} {
		(&fakeCloudflare{t: t, access: func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }, api: teamAPI(peerPEM(), nil)}).install(t)
		r, raw := activate(t, t.TempDir())
		if r.OK || r.Code != core.CodeTeamNoToken {
			t.Fatalf("got %s", raw)
		}
	}
	if l := jniText(core.DrainLog() + "\xd8 cut \xf0\x9f\x98\x80 emoji"); !utf8.ValidString(l) || strings.ContainsRune(l, 0x1F600) {
		t.Fatalf("log text for JNI must be valid UTF-8 of at most 3 bytes a character: %q", l)
	}
}

func TestBadRequestsAnswerAndDoNotPanic(t *testing.T) {
	for _, req := range []string{"", "{", `{"kind":"team"}`, `{"kind":"team","team":"bad team!"}`, `{"kind":"team","team":"acme"}`, `null`} {
		raw := safely("kanki_register", func() string { return registerJSON(req) })
		var r map[string]any
		if json.Unmarshal([]byte(raw), &r) != nil || r["ok"] == true {
			t.Fatalf("%q → %s", req, raw)
		}
	}
}

func TestSafelyTurnsAPanicIntoAnErrorReply(t *testing.T) {
	core.DrainLog()
	raw := safely("kanki_test", func() string {
		var a *core.Account
		return a.V4 // the 0.18.0 crash: a nil account read
	})
	var r map[string]any
	if err := json.Unmarshal([]byte(raw), &r); err != nil || r["ok"] != false || r["code"] != "CORE_PANIC" {
		t.Fatalf("got %s", raw)
	}
	if l := core.DrainLog(); !strings.Contains(l, "PANIC in kanki_test") || !strings.Contains(l, "main_test.go") {
		t.Fatalf("the panic and its stack must be in the log: %s", l)
	}
	quietly("kanki_test_void", func() { panic("boom") })
	if l := core.DrainLog(); !strings.Contains(l, "PANIC in kanki_test_void: boom") {
		t.Fatalf("log: %s", l)
	}
}

func TestCrashFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "go-crash.txt")
	var r map[string]any
	if err := json.Unmarshal([]byte(crashFileText(p)), &r); err != nil || r["ok"] != true {
		t.Fatalf("%v %v", err, r)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(crashFileText(filepath.Join(t.TempDir(), "no", "such", "dir", "x"))), &r); err != nil || r["ok"] != false {
		t.Fatalf("%v", r)
	}
}

// With KANKI_FIXTURES=<dir>, the replies and account files the core really makes in the cases above
// are written there; the app's test (ZActivationTest) plays them back through the whole activation.
func TestWriteAppFixtures(t *testing.T) {
	out := os.Getenv("KANKI_FIXTURES")
	if out == "" {
		t.Skip("KANKI_FIXTURES not set")
	}
	save := func(name, raw string) {
		if err := os.WriteFile(filepath.Join(out, name), []byte(raw+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var n int32
	(&fakeCloudflare{t: t, access: tokenLink(&n), api: teamAPI(peerPEM(), nil)}).install(t)
	dir := t.TempDir()
	_, raw := activate(t, dir)
	save("both.reply.json", raw)
	for _, f := range []string{"team-acme.json", "team-acme-masque.json"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		save(f, strings.TrimSpace(string(b)))
	}
	(&fakeCloudflare{t: t, access: func(w http.ResponseWriter, r *http.Request) {
		meta := jwt(map[string]any{"service_token_status": false, "is_warp": false})
		http.Redirect(w, r, "/cdn-cgi/access/login/acme.cloudflareaccess.com?kid=1&meta="+meta+"&redirect_url=%2Fwarp", http.StatusFound)
	}, api: teamAPI(peerPEM(), nil)}).install(t)
	_, raw = activate(t, t.TempDir())
	save("rejected.reply.json", raw)
	(&fakeCloudflare{t: t, access: func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, api: teamAPI(peerPEM(), nil)}).install(t)
	_, raw = activate(t, t.TempDir())
	save("notfound.reply.json", raw)
	n = 0
	(&fakeCloudflare{t: t, access: tokenLink(&n), api: teamAPI(peerPEM(), func() (string, error) {
		return `{"id":"dev-1","token":"tok-1","config":{"peers":[],"interface":{"addresses":{}}}}`, nil
	})}).install(t)
	_, raw = activate(t, t.TempDir())
	save("incomplete.reply.json", raw)
	save("panic.reply.json", safely("kanki_register", func() string { var a *core.Account; return a.V4 }))
}
