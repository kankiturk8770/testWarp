package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Account is one WARP device as we keep it on disk (JSON, 0600). Kind "wg" carries a
// WireGuard key, "masque" a P-256 key whose public half Cloudflare holds; Team is set for a
// Zero Trust device.
type Account struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	Token      string `json:"token"`
	License    string `json:"license,omitempty"`
	ClientID   string `json:"client_id,omitempty"`
	Team       string `json:"team,omitempty"`
	PrivateKey string `json:"private_key"`
	PeerPublic string `json:"peer_public"`
	V4         string `json:"v4"`
	V6         string `json:"v6"`
	EndpointV4 string `json:"endpoint_v4,omitempty"`
	EndpointV6 string `json:"endpoint_v6,omitempty"`
	Created    string `json:"created"`
}

const (
	// newer clients (Cloudflare One 2026.6 on) call this one; the older name stays a fallback
	apiHostNew    = "api.devices.cloudflare.com"
	apiHost       = "api.cloudflareclient.com"
	apiVersion    = "v0a4471"
	clientVersion = "a-6.35-4471"
)

// Cloudflare's front addresses that answer for both API names, for when the names do not
// resolve (a blocked or poisoned resolver); the TLS name stays the API's.
var apiFrontIPs = []string{"104.24.4.6", "104.18.0.6"}

// Addresses the older API name answered on.
var apiFallbackIPs = []string{"162.159.143.174", "172.66.3.170", "162.159.137.105", "162.159.138.105"}

// LoadAccount reads one account file.
func LoadAccount(path string) (*Account, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a Account
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("account %s: %w", filepath.Base(path), err)
	}
	if a.ID == "" || a.PrivateKey == "" || a.PeerPublic == "" {
		return nil, fmt.Errorf("account %s is incomplete", filepath.Base(path))
	}
	return &a, nil
}

// Save writes the account atomically, readable by this app only.
func (a *Account) Save(path string) error {
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Register makes a new WARP device of kind "wg" or "masque" and saves it at path.
// teamToken, when set, is the Zero Trust enrolment token (the JWT the team's login page hands
// to the WARP app) and makes it a device of that team.
func Register(ctx context.Context, kind, path, teamToken, team string) (*Account, error) {
	return registerWith(ctx, kind, path, teamToken, team)
}

func registerWith(ctx context.Context, kind, path, teamToken, team string) (*Account, error) {
	if kind != "wg" && kind != "masque" {
		return nil, fmt.Errorf("unknown account kind %q", kind)
	}
	wgPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}
	body := map[string]any{
		"key":           base64.StdEncoding.EncodeToString(wgPriv.PublicKey().Bytes()),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		"model":         "PC",
		"serial_number": hex.EncodeToString(serial),
		"locale":        "en_US",
		"key_type":      "curve25519",
		"tunnel_type":   "wireguard",
	}
	headers := map[string]string{}
	if teamToken != "" {
		headers["CF-Access-Jwt-Assertion"] = teamToken
	}
	logf("account: registering a %s device%s", kind, map[bool]string{true: " for a Zero Trust team", false: ""}[teamToken != ""])
	var reg regReply
	if err := apiCall(ctx, http.MethodPost, "/reg", "", headers, body, &reg); err != nil {
		return nil, err
	}
	if reg.ID == "" || reg.Token == "" {
		return nil, errors.New("cloudflare answered without a device id")
	}
	a := &Account{
		Kind: kind, ID: reg.ID, Token: reg.Token, License: reg.Account.License,
		ClientID: reg.Config.ClientID, Team: team, Created: time.Now().UTC().Format(time.RFC3339),
	}
	if kind == "wg" {
		a.PrivateKey = base64.StdEncoding.EncodeToString(wgPriv.Bytes())
		if err := a.takeConfig(&reg); err != nil {
			return nil, err
		}
	} else {
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(ec)
		if err != nil {
			return nil, err
		}
		pub, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
		if err != nil {
			return nil, err
		}
		logf("account: enrolling the MASQUE key")
		var upd regReply
		patch := map[string]any{
			"key":         base64.StdEncoding.EncodeToString(pub),
			"key_type":    "secp256r1",
			"tunnel_type": "masque",
		}
		if err := apiCall(ctx, http.MethodPatch, "/reg/"+reg.ID, reg.Token, nil, patch, &upd); err != nil {
			return nil, fmt.Errorf("masque key: %w", err)
		}
		a.PrivateKey = base64.StdEncoding.EncodeToString(der)
		if err := a.takeConfig(&upd); err != nil {
			return nil, err
		}
		if _, err := a.MasquePeerKey(); err != nil {
			return nil, err
		}
	}
	if err := a.Save(path); err != nil {
		return nil, err
	}
	logf("account: %s device ready (%s)", kind, a.V4)
	return a, nil
}

func (a *Account) takeConfig(r *regReply) error {
	if len(r.Config.Peers) == 0 {
		return errors.New("cloudflare answered without a peer")
	}
	p := r.Config.Peers[0]
	a.PeerPublic = p.PublicKey
	a.EndpointV4 = hostOnly(p.Endpoint.V4)
	a.EndpointV6 = hostOnly(p.Endpoint.V6)
	a.V4 = r.Config.Interface.Addresses.V4
	a.V6 = r.Config.Interface.Addresses.V6
	if r.Config.ClientID != "" {
		a.ClientID = r.Config.ClientID
	}
	if a.PeerPublic == "" || a.V4 == "" {
		return errors.New("cloudflare answered with an incomplete config")
	}
	if a.Kind == "wg" {
		// a WireGuard peer is a 32-byte key; anything else would only fail later, at connect
		if k, err := base64.StdEncoding.DecodeString(a.PeerPublic); err != nil || len(k) != 32 {
			return errors.New("cloudflare answered with a WireGuard peer key that is not one")
		}
	}
	return nil
}

// hostOnly drops the ":0" Cloudflare appends to endpoint addresses (and the brackets of v6).
func hostOnly(s string) string {
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

// WgKeys returns the WireGuard private key and the peer's public key, both raw 32 bytes.
func (a *Account) WgKeys() (priv, peer []byte, err error) {
	priv, err = base64.StdEncoding.DecodeString(a.PrivateKey)
	if err == nil && len(priv) != 32 {
		err = errors.New("bad wireguard private key")
	}
	if err != nil {
		return nil, nil, err
	}
	peer, err = base64.StdEncoding.DecodeString(a.PeerPublic)
	if err == nil && len(peer) != 32 {
		err = errors.New("bad wireguard peer key")
	}
	return priv, peer, err
}

// MasqueKey returns the device's P-256 key.
func (a *Account) MasqueKey() (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(a.PrivateKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseECPrivateKey(der)
}

// MasquePeerKey returns the gateway's public key the TLS handshake is pinned to.
func (a *Account) MasquePeerKey() (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(a.PeerPublic))
	if block == nil {
		return nil, errors.New("masque peer key is not PEM")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("masque peer key is not ECDSA")
	}
	return ec, nil
}

type regReply struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Account struct {
		License string `json:"license"`
	} `json:"account"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// APIOpts are the anti-filter knobs of the calls to the WARP API.
type APIOpts struct {
	Print *TLSPrint
	Frag  *Frag
	ECH   bool
	From  ECHOpts
	// Dial, when set, carries the calls (through another tunnel when the API is blocked)
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

var apiOpts struct {
	sync.Mutex
	o APIOpts
}

// SetAPIOpts changes how the API is reached from now on.
func SetAPIOpts(o APIOpts) {
	apiOpts.Lock()
	apiOpts.o = o
	apiOpts.Unlock()
}

func currentAPIOpts() APIOpts {
	apiOpts.Lock()
	defer apiOpts.Unlock()
	return apiOpts.o
}

// apiTarget is one way of reaching the API: a name, and an address when the name is not
// looked up.
type apiTarget struct {
	host string
	ip   string
}

func (t apiTarget) String() string {
	if t.ip == "" {
		return t.host
	}
	return t.host + "@" + t.ip
}

// apiTargets: the name newer clients use, the older one, then both through Cloudflare's
// front addresses, then the older one's own known addresses.
func apiTargets() []apiTarget {
	out := []apiTarget{{host: apiHostNew}, {host: apiHost}}
	for _, ip := range apiFrontIPs {
		out = append(out, apiTarget{apiHostNew, ip}, apiTarget{apiHost, ip})
	}
	for _, ip := range apiFallbackIPs {
		out = append(out, apiTarget{apiHost, ip})
	}
	return out
}

// apiCall sends one JSON request to the WARP API and decodes the answer into out. Each way of
// reaching it gets its own time; an answer counts only when it is the API's own JSON (a block
// page or a captive portal is not).
func apiCall(ctx context.Context, method, path, token string, headers map[string]string, body, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if apiTest != nil {
		return apiTest(ctx, method, path, token, headers, raw, out)
	}
	var last error
	for _, t := range apiTargets() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := apiOnce(ctx, t, method, path, token, headers, raw, out)
		if err == nil {
			return nil
		}
		var api *apiError
		if errors.As(err, &api) {
			return err // Cloudflare itself said no: another address will say the same
		}
		last = err
		logf("account: api via %s: %s", t, shortErr(err))
	}
	return fmt.Errorf("cloudflare api unreachable: %w", last)
}

// apiTest, set by tests only, answers the API calls from a local server instead of Cloudflare's.
var apiTest func(ctx context.Context, method, path, token string, headers map[string]string, raw []byte, out any) error

type apiError struct {
	Status int
	Body   string
}

func (e *apiError) Error() string {
	b := e.Body
	if len(b) > 300 {
		b = b[:300]
	}
	return fmt.Sprintf("cloudflare api %d: %s", e.Status, b)
}

// isAPIJSON says whether a body is the API's own JSON object (it carries "success" or
// "errors" when it says no, an id when it says yes).
func isAPIJSON(b []byte) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil, false
	}
	_, s := m["success"]
	_, e := m["errors"]
	_, id := m["id"]
	_, r := m["result"]
	return m, s || e || id || r
}

func apiOnce(ctx context.Context, t apiTarget, method, path, token string, headers map[string]string, raw []byte, out any) error {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	o := currentAPIOpts()
	ht := httpsTarget{Host: t.host, Print: o.Print, Frag: o.Frag, Dial: o.Dial}
	if d := apiDialFrom(ctx); d != nil {
		ht.Dial = d
	}
	if t.ip != "" {
		ip, err := netip.ParseAddr(t.ip)
		if err != nil {
			return err
		}
		ht.Addr = netip.AddrPortFrom(ip, 443)
	}
	if o.ECH {
		ht.ECH = echConfigs(cctx, o.From)
	}
	req, err := http.NewRequestWithContext(cctx, method, "https://"+t.host+"/"+apiVersion+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", clientVersion)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rsp, data, err := httpsDo(cctx, ht, req, 1<<20)
	if err != nil {
		return err
	}
	_, ours := isAPIJSON(data)
	if rsp.StatusCode != http.StatusOK {
		if ours {
			return &apiError{Status: rsp.StatusCode, Body: string(data)}
		}
		return fmt.Errorf("http %d, not the API's answer", rsp.StatusCode)
	}
	if !ours {
		return errors.New("answer is not the API's JSON")
	}
	return json.Unmarshal(data, out)
}

// ClientIDBytes is the team device's 3-byte id Cloudflare reads from WireGuard packets (nil
// when the account has none).
func (a *Account) ClientIDBytes() []byte {
	if a.ClientID == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(a.ClientID)
	if err != nil || len(b) < 3 {
		return nil
	}
	return b[:3]
}
