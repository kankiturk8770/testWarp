package core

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
)

// accessServer answers accessDo from an http.Handler in this process (Access's side of the
// sign-in, as its redirects and cookies are shaped); it gives back the old one.
func accessServer(t *testing.T, h http.Handler) {
	t.Helper()
	old := accessDo
	accessDo = func(ctx context.Context, host string, req *http.Request) (*http.Response, []byte, error) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		rsp := rec.Result()
		body, _ := io.ReadAll(rsp.Body)
		return rsp, body, nil
	}
	t.Cleanup(func() { accessDo = old })
}

func jwtWith(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + enc.EncodeToString(b) + ".c2ln"
}

func TestServiceTokenFollowsAccessToTheWarpLink(t *testing.T) {
	const tok = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL3RlYW0uY2xvdWRmbGFyZWFjY2Vzcy5jb20ifQ.sig"
	var hops int32
	accessServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hops, 1)
		if r.Header.Get("CF-Access-Client-Id") != "id.access" || r.Header.Get("CF-Access-Client-Secret") != "s3cret" {
			t.Errorf("hop %s without the service token headers", r.URL.Path)
		}
		switch r.URL.Path {
		case "/warp":
			if r.Host != "my-team.cloudflareaccess.com" {
				t.Errorf("host %q", r.Host)
			}
			http.SetCookie(w, &http.Cookie{Name: "CF_AppSession", Value: "abc"})
			http.Redirect(w, r, "/cdn-cgi/access/authorized?kid=1", http.StatusFound)
		case "/cdn-cgi/access/authorized":
			if !strings.Contains(r.Header.Get("Cookie"), "CF_AppSession=abc") {
				t.Errorf("Access's cookie was not sent back: %q", r.Header.Get("Cookie"))
			}
			w.Header().Set("Location", "com.cloudflare.warp://my-team.cloudflareaccess.com/auth?token="+tok)
			w.WriteHeader(http.StatusFound)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	got, err := TeamTokenFromService(context.Background(), "https://My-Team.cloudflareaccess.com/warp", "id.access", "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if got != tok || hops != 2 {
		t.Fatalf("token %q after %d hops", got, hops)
	}
}

func TestServiceTokenRejectedSaysWhy(t *testing.T) {
	meta := jwtWith(map[string]any{"service_token_status": false, "is_warp": false})
	accessServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://t.cloudflareaccess.com/cdn-cgi/access/login/t.cloudflareaccess.com?kid=1&meta="+meta+"&redirect_url=%2Fwarp", http.StatusFound)
	}))
	_, err := TeamTokenFromService(context.Background(), "t", "id", "bad")
	var ta *TeamAuthError
	if !errors.As(err, &ta) || ta.Code != CodeTeamAuthRejected || ta.Status != 302 || !strings.Contains(ta.Detail, "did not accept the service token") {
		t.Fatalf("got %v", err)
	}
	if ErrCode(err) != "TEAM_AUTH_REJECTED" || CodeOf(err.Error()) != "TEAM_AUTH_REJECTED" {
		t.Fatalf("code %q / %q", ErrCode(err), CodeOf(err.Error()))
	}
	if strings.Contains(err.Error(), "bad") {
		t.Fatal("the secret must never be in the error")
	}

	// a valid token the enrollment rule does not let in
	meta = jwtWith(map[string]any{"service_token_status": true})
	accessServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/cdn-cgi/access/login/t.cloudflareaccess.com?meta="+meta, http.StatusFound)
	}))
	_, err = TeamTokenFromService(context.Background(), "t", "id", "ok")
	if !errors.As(err, &ta) || !strings.Contains(ta.Detail, "Service Auth") {
		t.Fatalf("got %v", err)
	}
}

func TestServiceTokenUnknownTeamAndCookieOnly(t *testing.T) {
	accessServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	if _, err := TeamTokenFromService(context.Background(), "nobody", "id", "s"); ErrCode(err) != CodeTeamNotFound {
		t.Fatalf("got %v", err)
	}
	const tok = "aaa.bbb.ccc"
	accessServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "CF_Authorization", Value: tok})
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	got, err := TeamTokenFromService(context.Background(), "t", "id", "s")
	if err != nil || got != tok {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := TeamTokenFromService(context.Background(), "bad team!", "id", "s"); err == nil {
		t.Fatal("a bad team name must be refused before anything is sent")
	}
}

// teamAPI answers the WARP API the way Cloudflare does for a Zero Trust device: /reg with the
// team's token makes a WireGuard device on 162.159.193.x, PATCH with a P-256 key turns it into
// a MASQUE device whose gateway (162.159.197.x) holds peerPEM.
type teamAPI struct {
	t        *testing.T
	peerPEM  string
	tokens   []string
	patches  int32
	failMasq bool
}

func (a *teamAPI) call(ctx context.Context, method, path, token string, headers map[string]string, raw []byte, out any) error {
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	var reply string
	switch {
	case method == http.MethodPost && path == "/reg":
		jwt := headers["CF-Access-Jwt-Assertion"]
		if jwt == "" {
			return &apiError{Status: 401, Body: `{"success":false,"errors":[{"message":"no team token"}]}`}
		}
		a.tokens = append(a.tokens, jwt)
		if body["key_type"] != "curve25519" {
			a.t.Errorf("reg key_type %v", body["key_type"])
		}
		reply = `{"id":"dev-1","token":"tok-1","account":{"license":"L"},"config":{"client_id":"AQID",
			"peers":[{"public_key":"bmq9uxV8B1JQfQuYp5ppZ7wGgw+u5UpgYiGzIYZbQEE=","endpoint":{"v4":"162.159.193.10:0","v6":"[2606:4700:100::a29f:c10a]:0"}}],
			"interface":{"addresses":{"v4":"100.96.0.7","v6":"2606:4700:cf1:1000::7"}}}}`
	case method == http.MethodPatch && path == "/reg/dev-1":
		atomic.AddInt32(&a.patches, 1)
		if token != "tok-1" || body["key_type"] != "secp256r1" || body["tunnel_type"] != "masque" {
			a.t.Errorf("patch token %q body %v", token, body)
		}
		if a.failMasq {
			return &apiError{Status: 403, Body: `{"success":false,"errors":[{"message":"masque not enabled for this team"}]}`}
		}
		pemJSON, _ := json.Marshal(a.peerPEM)
		reply = `{"id":"dev-1","token":"tok-1","config":{"client_id":"AQID",
			"peers":[{"public_key":` + string(pemJSON) + `,"endpoint":{"v4":"162.159.197.3:0","v6":""}}],
			"interface":{"addresses":{"v4":"100.96.0.8","v6":"2606:4700:cf1:1000::8"}}}}`
	default:
		a.t.Errorf("unexpected %s %s", method, path)
		return &apiError{Status: 404, Body: `{"success":false}`}
	}
	return json.Unmarshal([]byte(reply), out)
}

func newTeamAPI(t *testing.T) *teamAPI {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	a := &teamAPI{t: t, peerPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	old := apiTest
	apiTest = a.call
	t.Cleanup(func() { apiTest = old })
	return a
}

func TestRegisterTeamMakesBothDevicesWithAFreshTokenEach(t *testing.T) {
	api := newTeamAPI(t)
	var issued int32
	accessServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&issued, 1)
		w.Header().Set("Location", "com.cloudflare.warp://t.cloudflareaccess.com/auth?token=h.p"+string(rune('0'+n))+".s")
		w.WriteHeader(http.StatusFound)
	}))
	dir := t.TempDir()
	wgPath, mqPath := filepath.Join(dir, "team-t.json"), filepath.Join(dir, "team-t-masque.json")
	res, err := RegisterTeam(context.Background(), "T", wgPath, mqPath,
		func(ctx context.Context) (string, error) { return TeamTokenFromService(ctx, "t", "id", "s") }, Register)
	if err != nil || res.WGErr != nil || res.MasqueErr != nil {
		t.Fatalf("%v / %v / %v", err, res.WGErr, res.MasqueErr)
	}
	if len(api.tokens) != 2 || api.tokens[0] == api.tokens[1] {
		t.Fatalf("each device must get its own enrolment token: %v", api.tokens)
	}
	wg, err := LoadAccount(wgPath)
	if err != nil || wg.Kind != "wg" || wg.Team != "t" || wg.EndpointV4 != "162.159.193.10" || !strings.HasPrefix(wg.V4, "100.96.") {
		t.Fatalf("wg %+v %v", wg, err)
	}
	if _, _, err := wg.WgKeys(); err != nil {
		t.Fatal(err)
	}
	mq, err := LoadAccount(mqPath)
	if err != nil || mq.Kind != "masque" || mq.Team != "t" || mq.EndpointV4 != "162.159.197.3" {
		t.Fatalf("masque %+v %v", mq, err)
	}
	if _, err := mq.MasqueKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := mq.MasquePeerKey(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(mqPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestRegisterTeamKeepsWireGuardWhenMasqueIsRefused(t *testing.T) {
	api := newTeamAPI(t)
	api.failMasq = true
	dir := t.TempDir()
	wgPath, mqPath := filepath.Join(dir, "team-t.json"), filepath.Join(dir, "team-t-masque.json")
	res, err := RegisterTeam(context.Background(), "t", wgPath, mqPath,
		func(context.Context) (string, error) { return "a.b.c", nil }, Register)
	if err != nil || res.WGErr != nil {
		t.Fatalf("the WireGuard device alone is still a success: %v %v", err, res.WGErr)
	}
	if res.MasqueErr == nil || ErrCode(res.MasqueErr) != "API_REJECTED" {
		t.Fatalf("masque %v", res.MasqueErr)
	}
	if _, err := os.Stat(mqPath); err == nil {
		t.Fatal("no MASQUE file when Cloudflare refused it")
	}
	// «complete the team's MASQUE certificate» later: only the MASQUE path
	api.failMasq = false
	res, err = RegisterTeam(context.Background(), "t", "", mqPath, func(context.Context) (string, error) { return "a.b.c", nil }, Register)
	if err != nil || res.Masque == nil || res.WG != nil {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestRegisterTeamStopsWhenAccessSaysNo(t *testing.T) {
	api := newTeamAPI(t)
	accessServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	dir := t.TempDir()
	_, err := RegisterTeam(context.Background(), "t", filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json"),
		func(ctx context.Context) (string, error) { return TeamTokenFromService(ctx, "t", "id", "s") }, Register)
	if ErrCode(err) != CodeTeamAuthRejected || len(api.tokens) != 0 || api.patches != 0 {
		t.Fatalf("%v, api calls %d/%d", err, len(api.tokens), api.patches)
	}
}

func TestErrCodes(t *testing.T) {
	for msg, want := range map[string]string{
		"no MASQUE gateway answered: 162.159.197.3:443: gateway key does not match the account's: not a Cloudflare gateway": "GATEWAY_KEY_MISMATCH",
		"no WireGuard gateway answered: 162.159.193.10:2408: no handshake answer from x (5s)":                                "HANDSHAKE_TIMEOUT",
		"no answer through the tunnel: context deadline exceeded":                                                           "TUNNEL_NO_INTERNET",
		"remote error: tls: unknown certificate":                                                                            "CERT_REJECTED",
		"cloudflare api unreachable: dial tcp: i/o timeout":                                                                 "API_UNREACHABLE",
		"":                                                                                                                  "",
	} {
		if got := CodeOf(msg); got != want {
			t.Errorf("%q → %q, want %q", msg, got, want)
		}
	}
}
