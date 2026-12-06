package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ------------------------------------------------------------ the API through a tunnel

// RegisterThrough makes an account with the API reached through a MASQUE tunnel of an account
// we already have (for when the API is blocked but a gateway is not): the tunnel ends in a
// stack of its own and lives only for this call.
func RegisterThrough(ctx context.Context, masqueFile string, h2 bool, kind, path, teamToken, team string) (*Account, error) {
	acc, err := LoadAccount(masqueFile)
	if err != nil {
		return nil, fmt.Errorf("the tunnel's account: %w", err)
	}
	addrs, err := accountAddrs(acc)
	if err != nil {
		return nil, err
	}
	st, err := NewStack(addrs, 1280, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err != nil {
		return nil, err
	}
	dev := newStackDevice(st)
	defer dev.Close()
	o := MasqueOpts{H2: h2, Keepalive: 20 * time.Second}
	var t *masqueTunnel
	var errs peerErrors
	// the account's own gateway, then the base gateways of its pool (the team's own for a team device)
	for _, p := range peerList(ctx, masqueBase(acc), acc, 443) {
		t, err = dialMasque(ctx, acc, p, o, 8*time.Second)
		if err == nil {
			logf("account: API through the MASQUE tunnel via %s", p)
			break
		}
		errs.add(p, err)
	}
	if t == nil {
		return nil, fmt.Errorf("no tunnel for the API: %s", errs)
	}
	defer t.Close()
	pctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { _ = pumpMasque(pctx, dev, t) }()
	return registerWith(withAPIDial(ctx, st.DialContext), kind, path, teamToken, team)
}

// masqueBase are the first MASQUE gateways of an account's pool, after its own: the personal
// 162.159.198.x, a Zero Trust team's 162.159.197.x.
func masqueBase(acc *Account) []string {
	base := "162.159.198."
	if acc.Team != "" {
		base = "162.159.197."
	}
	var out []string
	if acc.EndpointV4 != "" {
		out = append(out, net.JoinHostPort(acc.EndpointV4, "443"))
	}
	for i := 1; i <= 4; i++ {
		out = append(out, base+strconv.Itoa(i)+":443")
	}
	return out
}

// ------------------------------------------------------------ the old core's accounts

// ImportAether turns the old core's account files (TOML) in from into our JSON files in to, so
// a phone that had Aether's accounts does not have to register again. It returns the files
// made; a file already there is left alone.
func ImportAether(from, to string) ([]string, error) {
	names := map[string]string{
		"identity.toml":                  "wg.json",
		"identity-masque.toml":           "masque.json",
		"identity-masque-secondary.toml": "masque2.json",
	}
	entries, err := os.ReadDir(from)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil // no old core on this phone: nothing to bring over
	}
	if err != nil {
		return nil, err
	}
	var made []string
	for _, e := range entries {
		n := e.Name()
		out, ok := names[n]
		if !ok && strings.HasPrefix(n, "identity-team-") && strings.HasSuffix(n, ".toml") {
			out = "team-" + strings.TrimSuffix(strings.TrimPrefix(n, "identity-team-"), ".toml") + ".json"
			ok = true
		}
		if !ok {
			continue
		}
		dst := filepath.Join(to, out)
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(from, n))
		if err != nil {
			continue
		}
		a, err := accountFromTOML(parseTOML(string(raw)), strings.Contains(n, "masque"))
		if err != nil {
			logf("import: %s: %v", n, err)
			continue
		}
		if strings.HasPrefix(n, "identity-team-") {
			a.Team = strings.TrimSuffix(strings.TrimPrefix(n, "identity-team-"), ".toml")
		}
		if err := a.Save(dst); err != nil {
			return made, err
		}
		logf("import: %s → %s", n, out)
		made = append(made, out)
	}
	return made, nil
}

func accountFromTOML(kv map[string]string, masque bool) (*Account, error) {
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(kv[k]); v != "" {
				return v
			}
		}
		return ""
	}
	a := &Account{
		ID:       pick("device_id", "id"),
		Token:    pick("access_token", "token"),
		License:  pick("license", "license_key"),
		ClientID: pick("client_id"),
		V4:       pick("ipv4", "v4"),
		V6:       pick("ipv6", "v6"),
		Created:  time.Now().UTC().Format(time.RFC3339),
	}
	a.EndpointV4 = hostOnly(pick("assigned_endpoint", "endpoint_v4", "endpoint"))
	a.EndpointV6 = hostOnly(pick("endpoint_v6"))
	if !masque {
		a.Kind = "wg"
		a.PrivateKey = pick("wg_private_key", "private_key")
		a.PeerPublic = pick("wg_peer_public_key", "peer_public_key", "public_key")
		if a.ID == "" {
			a.ID = "imported"
		}
		if _, _, err := a.WgKeys(); err != nil {
			return nil, err
		}
		if a.V4 == "" {
			return nil, errors.New("no tunnel address")
		}
		return a, nil
	}
	a.Kind = "masque"
	var key *ecdsa.PrivateKey
	var peer string
	for _, v := range kv {
		if !strings.Contains(v, "-----BEGIN") {
			continue
		}
		for rest := []byte(v); ; {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			switch b.Type {
			case "EC PRIVATE KEY":
				key, _ = x509.ParseECPrivateKey(b.Bytes)
			case "PRIVATE KEY":
				if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
					key, _ = k.(*ecdsa.PrivateKey)
				}
			case "PUBLIC KEY":
				if peer == "" {
					peer = string(pem.EncodeToMemory(b))
				}
			}
		}
	}
	if key == nil || peer == "" {
		return nil, errors.New("no MASQUE key pair found")
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	a.PrivateKey = base64.StdEncoding.EncodeToString(der)
	a.PeerPublic = peer
	if a.ID == "" {
		a.ID = "imported"
	}
	if _, err := a.MasquePeerKey(); err != nil {
		return nil, err
	}
	if a.V4 == "" {
		return nil, errors.New("no tunnel address")
	}
	return a, nil
}

// parseTOML reads the flat key = value lines of an account file: basic strings with escapes,
// literal strings, multi-line strings, bare values. Tables and arrays are not needed.
func parseTOML(s string) map[string]string {
	out := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == '#' || line[0] == '[' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.Trim(strings.TrimSpace(k), `"`)
		v = strings.TrimSpace(v)
		for _, q := range []string{`"""`, `'''`} {
			if strings.HasPrefix(v, q) {
				body := strings.TrimPrefix(v, q)
				for !strings.Contains(body, q) && i+1 < len(lines) {
					i++
					body += "\n" + lines[i]
				}
				body, _, _ = strings.Cut(body, q)
				body = strings.TrimPrefix(body, "\n")
				if q == `"""` {
					body = unescapeTOML(body)
				}
				out[k] = body
				goto next
			}
		}
		switch {
		case strings.HasPrefix(v, `"`):
			// up to the closing quote of the string itself (a comment after it may hold quotes too)
			end := closingQuote(v)
			if end < 0 {
				v = unescapeTOML(v[1:]) // never closed: the rest of the line
			} else if u, err := strconv.Unquote(v[:end+1]); err == nil {
				v = u
			} else {
				v = unescapeTOML(v[1:end])
			}
		case strings.HasPrefix(v, `'`):
			if end := strings.IndexByte(v[1:], '\''); end >= 0 {
				v = v[1 : end+1]
			} else {
				v = v[1:]
			}
		default:
			if j := strings.Index(v, "#"); j >= 0 {
				v = strings.TrimSpace(v[:j])
			}
		}
		out[k] = v
	next:
	}
	return out
}

// closingQuote is the index of the quote that ends the basic string v starts with (an escaped
// quote inside it does not), or -1 when it never ends.
func closingQuote(v string) int {
	for i := 1; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func unescapeTOML(s string) string {
	return strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\"`, `"`, `\\`, `\`).Replace(s)
}
