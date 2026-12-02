package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
	apiHost       = "api.cloudflareclient.com"
	apiVersion    = "v0a4471"
	clientVersion = "a-6.35-4471"
)

// Addresses the API host answered on when its name does not resolve (a blocked or poisoned
// resolver); the TLS name stays api.cloudflareclient.com, so these are only used to reach it.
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

// apiCall sends one JSON request to the WARP API and decodes the answer into out. The host
// is reached by its name first and then by its known addresses, each with its own time.
func apiCall(ctx context.Context, method, path, token string, headers map[string]string, body, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	targets := append([]string{""}, apiFallbackIPs...)
	var last error
	for _, ip := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := apiOnce(ctx, ip, method, path, token, headers, raw, out)
		if err == nil {
			return nil
		}
		var api *apiError
		if errors.As(err, &api) {
			return err // Cloudflare itself said no: another address will say the same
		}
		last = err
		if ip == "" {
			logf("account: api by name failed (%v); trying its addresses", err)
		}
	}
	return fmt.Errorf("cloudflare api unreachable: %w", last)
}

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

func apiOnce(ctx context.Context, ip, method, path, token string, headers map[string]string, raw []byte, out any) error {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{ServerName: apiHost, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 12 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if ip != "" {
				if host, port, err := net.SplitHostPort(addr); err == nil && host == apiHost {
					addr = net.JoinHostPort(ip, port)
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(cctx, method, "https://"+apiHost+"/"+apiVersion+path, bytes.NewReader(raw))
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
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &apiError{Status: resp.StatusCode, Body: string(data)}
	}
	return json.Unmarshal(data, out)
}
