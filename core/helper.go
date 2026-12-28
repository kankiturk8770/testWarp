package core

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Helper is a server of the user's own somewhere else in the world (a proxy or a VPN config),
// used for the first handshake only: Cloudflare hands out the country of an address by where the
// handshake comes from, so a handshake that leaves the helper's machine gets that machine's
// country. handoff.go says what happens after it.
//
// It is read from whatever the user pastes: a share link (socks5, http, ss, trojan, vless, vmess,
// hysteria2, wireguard), a WireGuard/AmneziaWG .conf, an Xray/v2rayNG JSON, or plain
// host:port[:user:password].
type Helper struct {
	Kind string // socks5, http, https, ss, trojan, vless, vmess, hysteria2, wireguard
	Name string
	Host string
	Port int

	User, Pass string // socks5/http user and password; ss, trojan and hysteria2 password in Pass
	ID         string // vless/vmess uuid
	Method     string // ss cipher, vmess security
	Flow       string // vless flow

	Net     string // tcp, http (tcp with an HTTP/1 header), ws, httpupgrade, grpc, xhttp
	Path    string
	HostHdr string
	Service string // grpc service name
	Mode    string // xhttp mode

	Sec      string // "", tls, reality
	SNI      string
	FP       string
	ALPN     []string
	Insecure bool
	PBK, SID string // reality public key (base64url) and short id (hex)
	Pin      string // sha256 of the server's certificate (hysteria2)

	Obfs, ObfsPass string // hysteria2 salamander

	WG *helperWG
}

// helperWG is a WireGuard (or AmneziaWG) config.
type helperWG struct {
	Private, Public, Preshared []byte
	Addrs                      []netip.Addr
	DNS                        []netip.Addr
	MTU                        int
	Extra                      []string // Amnezia's lines of the engine's config (jc=4, h1=…)
}

var errNoHelper = errors.New("helper config: empty")

// Label is how the log names it: the kind, never the address, the password or the name.
func (h *Helper) Label() string {
	s := h.Kind
	if h.Net != "" && h.Net != "tcp" {
		s += "+" + h.Net
	}
	if h.Sec != "" {
		s += "+" + h.Sec
	}
	return s
}

// ParseHelper reads one config in any of the forms above.
func ParseHelper(text string) (*Helper, error) {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return nil, errNoHelper
	}
	var h *Helper
	var err error
	switch {
	case strings.HasPrefix(text, "{") || strings.HasPrefix(text, "["+"{"):
		h, err = helperFromJSON([]byte(text))
	case strings.Contains(strings.ToLower(text), "[interface]"):
		h, err = helperFromConf(text)
	default:
		if i := strings.IndexAny(text, "\r\n"); i >= 0 {
			text = strings.TrimSpace(text[:i])
		}
		h, err = helperFromLink(text)
	}
	if err != nil {
		return nil, err
	}
	return h, h.check()
}

// check refuses a config that cannot work, saying what is missing.
func (h *Helper) check() error {
	if h.Host == "" || strings.ContainsAny(h.Host, " /\\@\"'<>\r\n\t") {
		return errors.New("helper config: no server address")
	}
	if h.Port < 1 || h.Port > 65535 {
		return errors.New("helper config: no server port")
	}
	need := func(v, what string) error {
		if v == "" {
			return fmt.Errorf("helper config: %s without %s", h.Kind, what)
		}
		return nil
	}
	switch h.Kind {
	case "socks5", "http", "https":
	case "ss":
		if ssCipher(h.Method) == nil {
			return fmt.Errorf("helper config: shadowsocks cipher %q is not supported", h.Method)
		}
		return need(h.Pass, "a password")
	case "trojan", "hysteria2":
		return need(h.Pass, "a password")
	case "vless", "vmess":
		if _, err := uuidBytes(h.ID); err != nil {
			return err
		}
		if h.Flow != "" && h.Flow != visionFlow {
			return fmt.Errorf("helper config: vless flow %q is not supported", h.Flow)
		}
		if h.Flow == visionFlow && (h.Sec == "" || h.Net != "tcp") {
			return errors.New("helper config: vless flow vision needs tcp with tls or reality")
		}
	case "wireguard":
		if h.WG == nil || len(h.WG.Private) != 32 || len(h.WG.Public) != 32 {
			return errors.New("helper config: wireguard without its keys")
		}
		if len(h.WG.Addrs) == 0 {
			return errors.New("helper config: wireguard without an address")
		}
		return nil
	default:
		return fmt.Errorf("helper config: kind %q is not supported", h.Kind)
	}
	switch h.Net {
	case "tcp", "http", "ws", "httpupgrade", "grpc", "xhttp":
	default:
		return fmt.Errorf("helper config: transport %q is not supported", h.Net)
	}
	if h.Net == "xhttp" && h.Sec == "" {
		return errors.New("helper config: xhttp without tls is not supported")
	}
	switch h.Sec {
	case "", "tls":
	case "reality":
		if k, err := b64Any(h.PBK); err != nil || len(k) != 32 {
			return errors.New("helper config: reality without a good public key (pbk)")
		}
		if sid, err := hex.DecodeString(h.SID); err != nil || len(sid) > 8 {
			return errors.New("helper config: reality short id (sid) is not good")
		}
	default:
		return fmt.Errorf("helper config: security %q is not supported", h.Sec)
	}
	return nil
}

// ------------------------------------------------------------------ share links

func helperFromLink(link string) (*Helper, error) {
	scheme, rest, ok := strings.Cut(link, "://")
	if !ok {
		return helperFromPlain(link)
	}
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	name := ""
	if scheme != "vmess" || strings.Contains(rest, "@") {
		rest, name, _ = strings.Cut(rest, "#")
		name = unescape(name)
	}
	switch scheme {
	case "socks", "socks5", "socks5h", "http", "https", "tg":
		h, err := helperFromProxyLink(scheme, rest)
		if err == nil {
			h.Name = name
		}
		return h, err
	case "ss":
		h, err := helperFromSS(rest)
		if err == nil {
			h.Name = name
		}
		return h, err
	case "vmess":
		if !strings.Contains(rest, "@") {
			return helperFromVMess(rest)
		}
	case "trojan", "vless", "hysteria2", "hy2", "wireguard", "wg", "awg":
	default:
		return nil, fmt.Errorf("helper config: link %s:// is not supported", clip(scheme, 20))
	}
	u, err := parseLinkURL(scheme, rest)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	h := &Helper{Kind: scheme, Name: name, Host: u.Hostname(), Net: "tcp"}
	h.Port, _ = strconv.Atoi(u.Port())
	user := ""
	if u.User != nil {
		user = u.User.Username()
		if p, ok := u.User.Password(); ok {
			user += ":" + p
		}
	}
	switch scheme {
	case "trojan":
		h.Pass, h.Sec = user, "tls"
	case "vless", "vmess":
		h.ID = user
		h.Flow = q.Get("flow")
		if e := q.Get("encryption"); e != "" && e != "none" && scheme == "vless" {
			return nil, errors.New("helper config: vless with its own encryption is not supported")
		} else if scheme == "vmess" {
			h.Method = e
		}
	case "hysteria2", "hy2":
		h.Kind, h.Pass, h.Sec = "hysteria2", user, "tls"
		h.Obfs, h.ObfsPass, h.Pin = q.Get("obfs"), q.Get("obfs-password"), q.Get("pinSHA256")
		if h.Port == 0 {
			h.Port = 443
		}
		if h.Obfs != "" && h.Obfs != "none" && h.Obfs != "salamander" {
			return nil, fmt.Errorf("helper config: hysteria2 obfs %q is not supported", h.Obfs)
		}
	case "wireguard", "wg", "awg":
		return helperFromWGLink(h, user, q)
	}
	h.fromQuery(q)
	return h, nil
}

// parseLinkURL reads user@host:port/path?query of a share link. The user part may hold characters
// a URL does not allow (a password with / or +), so it is taken off before the parse.
func parseLinkURL(scheme, rest string) (*url.URL, error) {
	bad := fmt.Errorf("helper config: the %s link is broken", scheme)
	body, query, _ := strings.Cut(rest, "?")
	user, hostport := "", body
	if i := strings.LastIndex(body, "@"); i >= 0 {
		user, hostport = body[:i], body[i+1:]
	}
	hostport, _, _ = strings.Cut(hostport, "/")
	// hysteria2's port hopping (443,20000-30000): the first port
	if i := strings.LastIndex(hostport, ":"); i >= 0 && !strings.HasSuffix(hostport, "]") {
		p := hostport[i+1:]
		if j := strings.IndexAny(p, ",-"); j >= 0 {
			hostport = hostport[:i+1] + p[:j]
		}
	}
	u, err := url.Parse(scheme + "://" + hostport)
	if err != nil {
		return nil, bad
	}
	u.RawQuery = query
	if user != "" {
		u.User = url.User(unescape(user))
	}
	return u, nil
}

// fromQuery reads the transport and TLS parameters v2rayNG's links share.
func (h *Helper) fromQuery(q url.Values) {
	first := func(keys ...string) string {
		for _, k := range keys {
			if v := q.Get(k); v != "" {
				return v
			}
		}
		return ""
	}
	h.setNet(first("type", "net", "network"), first("headerType"))
	h.Path = first("path")
	h.HostHdr = first("host")
	h.Service = first("serviceName", "service")
	h.Mode = first("mode")
	switch s := strings.ToLower(q.Get("security")); s {
	case "":
	case "none":
		h.Sec = ""
	case "xtls":
		h.Sec = "tls"
	default:
		h.Sec = s
	}
	h.SNI = first("sni", "peer", "servername")
	h.FP = first("fp", "fingerprint")
	h.PBK, h.SID = first("pbk"), first("sid")
	if a := q.Get("alpn"); a != "" {
		h.ALPN = strings.Split(a, ",")
	}
	switch strings.ToLower(first("allowInsecure", "insecure", "allow_insecure", "skip-cert-verify")) {
	case "1", "true":
		h.Insecure = true
	}
}

func (h *Helper) setNet(n, headerType string) {
	switch n = strings.ToLower(n); n {
	case "", "tcp", "raw", "none":
		h.Net = "tcp"
		if headerType == "http" {
			h.Net = "http"
		}
	case "websocket", "ws":
		h.Net = "ws"
	case "splithttp", "xhttp":
		h.Net = "xhttp"
	case "gun", "grpc":
		h.Net = "grpc"
	default:
		h.Net = n
	}
}

// helperFromPlain reads host:port, host:port:user:pass and user:pass@host:port as a SOCKS5 proxy.
func helperFromPlain(s string) (*Helper, error) {
	h := &Helper{Kind: "socks5", Net: "tcp"}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		h.User, h.Pass, _ = strings.Cut(s[:i], ":")
		s = s[i+1:]
	} else if p := strings.SplitN(s, ":", 4); len(p) == 4 && !strings.HasPrefix(s, "[") {
		s = p[0] + ":" + p[1]
		h.User, h.Pass = p[2], p[3]
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("helper config: not a link, a .conf, a JSON or host:port")
	}
	h.Host = host
	h.Port, _ = strconv.Atoi(port)
	return h, nil
}

func helperFromProxyLink(scheme, rest string) (*Helper, error) {
	h := &Helper{Kind: scheme, Net: "tcp"}
	if strings.HasPrefix(scheme, "socks") {
		h.Kind = "socks5"
	}
	path, query, _ := strings.Cut(rest, "?")
	// Telegram's own links: https://t.me/socks?server=…&port=…&user=…&pass=… and tg://socks?…
	if low := strings.ToLower(strings.TrimSuffix(path, "/")); low == "t.me/socks" || low == "telegram.me/socks" || (scheme == "tg" && low == "socks") {
		q, err := url.ParseQuery(query)
		if err != nil {
			return nil, errors.New("helper config: the telegram proxy link is broken")
		}
		h.Kind, h.Host, h.User, h.Pass = "socks5", q.Get("server"), q.Get("user"), q.Get("pass")
		h.Port, _ = strconv.Atoi(q.Get("port"))
		return h, nil
	}
	if scheme == "tg" || strings.HasPrefix(strings.ToLower(path), "t.me/") {
		return nil, errors.New("helper config: a telegram MTProto proxy cannot carry this (only socks)")
	}
	path, _, _ = strings.Cut(path, "/")
	if i := strings.LastIndex(path, "@"); i >= 0 {
		user := unescape(path[:i])
		// v2rayN writes user:password in base64
		if !strings.Contains(user, ":") {
			if b, err := b64Any(user); err == nil && utf8.Valid(b) && strings.Contains(string(b), ":") {
				user = string(b)
			}
		}
		h.User, h.Pass, _ = strings.Cut(user, ":")
		path = path[i+1:]
	}
	host, port, err := net.SplitHostPort(path)
	if err != nil {
		host = strings.Trim(path, "[]")
		port = map[string]string{"http": "80", "https": "443"}[h.Kind]
		if port == "" {
			port = "1080"
		}
	}
	h.Host = host
	h.Port, _ = strconv.Atoi(port)
	if h.Kind == "https" {
		q, _ := url.ParseQuery(query)
		h.Sec, h.SNI = "tls", q.Get("sni")
	}
	return h, nil
}

// helperFromSS reads SIP002 (ss://base64(method:pass)@host:port or with the two in the clear) and the
// older ss://base64(method:pass@host:port).
func helperFromSS(rest string) (*Helper, error) {
	bad := errors.New("helper config: the ss link is broken")
	body, query, _ := strings.Cut(rest, "?")
	body = strings.TrimSuffix(body, "/")
	if !strings.Contains(body, "@") {
		b, err := b64Any(body)
		if err != nil {
			return nil, bad
		}
		body = string(b)
	}
	i := strings.LastIndex(body, "@")
	if i < 0 {
		return nil, bad
	}
	cred, hostport := body[:i], body[i+1:]
	if !strings.Contains(cred, ":") {
		cred = unescape(cred)
		if !strings.Contains(cred, ":") {
			b, err := b64Any(cred)
			if err != nil {
				return nil, bad
			}
			cred = string(b)
		}
	} else {
		cred = unescape(cred)
	}
	q, _ := url.ParseQuery(query)
	if p := q.Get("plugin"); p != "" {
		return nil, fmt.Errorf("helper config: shadowsocks plugin %q is not supported", clip(strings.SplitN(p, ";", 2)[0], 30))
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, bad
	}
	h := &Helper{Kind: "ss", Net: "tcp", Host: host}
	h.Port, _ = strconv.Atoi(port)
	h.Method, h.Pass, _ = strings.Cut(cred, ":")
	h.Method = strings.ToLower(h.Method)
	return h, nil
}

// helperFromVMess reads v2rayN's vmess://base64(JSON).
func helperFromVMess(rest string) (*Helper, error) {
	b, err := b64Any(rest)
	if err != nil {
		return nil, errors.New("helper config: the vmess link is broken")
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New("helper config: the vmess link is broken")
	}
	get := func(k string) string { return jsonText(m[k]) }
	h := &Helper{Kind: "vmess", Name: get("ps"), Host: get("add"), ID: get("id"), Method: get("scy"),
		Path: get("path"), HostHdr: get("host"), SNI: get("sni"), FP: get("fp")}
	h.Port, _ = strconv.Atoi(get("port"))
	if aid, _ := strconv.Atoi(get("aid")); aid > 0 {
		return nil, errors.New("helper config: old vmess (alterId above 0) is not supported")
	}
	h.setNet(get("net"), get("type"))
	if h.Net == "grpc" {
		h.Service, h.Path = h.Path, ""
	}
	if h.Net == "xhttp" {
		h.Mode = get("type")
	}
	if a := get("alpn"); a != "" {
		h.ALPN = strings.Split(a, ",")
	}
	if t := strings.ToLower(get("tls")); t != "" && t != "none" {
		h.Sec = t
	}
	if v := strings.ToLower(get("insecure") + get("allowInsecure")); strings.HasPrefix(v, "1") || strings.HasPrefix(v, "true") {
		h.Insecure = true
	}
	return h, nil
}

// ------------------------------------------------------------------ WireGuard

func helperFromWGLink(h *Helper, key string, q url.Values) (*Helper, error) {
	h.Kind = "wireguard"
	w := &helperWG{}
	h.WG = w
	var err error
	if w.Private, err = b64Any(key); err != nil {
		return nil, errors.New("helper config: wireguard private key is not good")
	}
	get := func(keys ...string) string {
		for k, v := range q {
			for _, want := range keys {
				if strings.EqualFold(strings.ReplaceAll(k, "_", ""), want) && len(v) > 0 && v[0] != "" {
					return v[0]
				}
			}
		}
		return ""
	}
	if w.Public, err = b64Any(get("publickey", "pbk", "peerpublickey")); err != nil {
		return nil, errors.New("helper config: wireguard public key is not good")
	}
	if psk := get("presharedkey", "psk"); psk != "" {
		if w.Preshared, err = b64Any(psk); err != nil || len(w.Preshared) != 32 {
			return nil, errors.New("helper config: wireguard preshared key is not good")
		}
	}
	w.Addrs = addrList(get("address", "ip"))
	w.MTU, _ = strconv.Atoi(get("mtu"))
	for _, k := range awgKeys {
		if v := get(k); v != "" {
			w.Extra = append(w.Extra, k+"="+v)
		}
	}
	return h, w.fixExtra()
}

// awgKeys are Amnezia's keys of the [Interface] section, as the engine's config names them.
var awgKeys = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}

// fixExtra checks the Amnezia lines and adds the message types the engine wants beside them.
func (w *helperWG) fixExtra() error {
	if len(w.Extra) == 0 {
		return nil
	}
	have := map[string]bool{}
	for _, l := range w.Extra {
		if strings.ContainsAny(l, "\r\n\x00") {
			return errors.New("helper config: amnezia value with a line break")
		}
		k, _, _ := strings.Cut(l, "=")
		have[k] = true
	}
	for i := 1; i <= 4; i++ {
		if k := fmt.Sprintf("h%d", i); !have[k] {
			w.Extra = append(w.Extra, fmt.Sprintf("%s=%d", k, i))
		}
	}
	return nil
}

// helperFromConf reads a WireGuard or AmneziaWG .conf.
func helperFromConf(text string) (*Helper, error) {
	h := &Helper{Kind: "wireguard", Net: "tcp", WG: &helperWG{}}
	w := h.WG
	section := ""
	key := func(v string) ([]byte, error) {
		b, err := b64Any(v)
		if err != nil || len(b) != 32 {
			return nil, errors.New("helper config: a wireguard key is not good")
		}
		return b, nil
	}
	var err error
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			if h.Name == "" && section != "" {
				h.Name = clip(strings.TrimSpace(strings.TrimLeft(line, "#; ")), 60)
			}
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch {
		case section == "interface" && k == "privatekey":
			w.Private, err = key(v)
		case section == "interface" && k == "address":
			w.Addrs = append(w.Addrs, addrList(v)...)
		case section == "interface" && k == "dns":
			w.DNS = append(w.DNS, addrList(v)...)
		case section == "interface" && k == "mtu":
			w.MTU, _ = strconv.Atoi(v)
		case section == "interface":
			for _, a := range awgKeys {
				if a == k && v != "" {
					w.Extra = append(w.Extra, k+"="+v)
				}
			}
		case section == "peer" && len(w.Public) > 0 && h.Host != "" && k == "publickey":
			return h, w.fixExtra() // a second peer: the first one is the server
		case section == "peer" && k == "publickey":
			w.Public, err = key(v)
		case section == "peer" && k == "presharedkey":
			w.Preshared, err = key(v)
		case section == "peer" && k == "endpoint":
			host, port, e := net.SplitHostPort(v)
			if e != nil {
				return nil, errors.New("helper config: wireguard endpoint is not good")
			}
			h.Host = host
			h.Port, _ = strconv.Atoi(port)
		}
		if err != nil {
			return nil, err
		}
	}
	return h, w.fixExtra()
}

func addrList(s string) []netip.Addr {
	var out []netip.Addr
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if pf, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pf.Addr())
		} else if a, err := netip.ParseAddr(p); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// ------------------------------------------------------------------ Xray JSON

// helperFromJSON reads an Xray/v2rayNG config: its first outbound that is a server.
func helperFromJSON(raw []byte) (*Helper, error) {
	var one map[string]any
	var many []map[string]any
	if err := json.Unmarshal(raw, &one); err != nil {
		if json.Unmarshal(raw, &many) != nil || len(many) == 0 {
			return nil, errors.New("helper config: the JSON is broken")
		}
		one = many[0]
	}
	outs, _ := one["outbounds"].([]any)
	if outs == nil {
		outs = []any{one}
	}
	var last error = errors.New("helper config: no server in the JSON")
	for _, o := range outs {
		m, _ := o.(map[string]any)
		if m == nil {
			continue
		}
		switch p := strings.ToLower(jsonText(m["protocol"])); p {
		case "", "freedom", "blackhole", "dns", "loopback":
			continue
		default:
			h, err := helperFromOutbound(p, m)
			if err == nil {
				if h.Name == "" {
					h.Name = jsonText(one["remarks"])
				}
				return h, nil
			}
			last = err
		}
	}
	return nil, last
}

func helperFromOutbound(proto string, m map[string]any) (*Helper, error) {
	h := &Helper{Kind: proto, Name: jsonText(m["remarks"])}
	set := jsonMap(m["settings"])
	server := func(list string) map[string]any {
		l, _ := set[list].([]any)
		if len(l) == 0 {
			return set // the flat form newer Xray also takes
		}
		return jsonMap(l[0])
	}
	user := func(sv map[string]any, list string) map[string]any {
		l, _ := sv[list].([]any)
		if len(l) == 0 {
			return sv
		}
		return jsonMap(l[0])
	}
	var sv map[string]any
	switch proto {
	case "vless", "vmess":
		sv = server("vnext")
		u := user(sv, "users")
		h.ID, h.Flow, h.Method = jsonText(u["id"]), jsonText(u["flow"]), jsonText(u["security"])
		if e := jsonText(u["encryption"]); proto == "vless" && e != "" && e != "none" {
			return nil, errors.New("helper config: vless with its own encryption is not supported")
		}
	case "trojan", "shadowsocks":
		sv = server("servers")
		h.Pass, h.Method = jsonText(sv["password"]), strings.ToLower(jsonText(sv["method"]))
		if proto == "shadowsocks" {
			h.Kind = "ss"
		}
	case "socks", "http":
		sv = server("servers")
		u := user(sv, "users")
		h.User, h.Pass = jsonText(u["user"]), jsonText(u["pass"])
		if proto == "socks" {
			h.Kind = "socks5"
		}
	default:
		return nil, fmt.Errorf("helper config: kind %q is not supported in a JSON", proto)
	}
	h.Host = jsonText(sv["address"])
	h.Port, _ = strconv.Atoi(jsonText(sv["port"]))
	st := jsonMap(m["streamSettings"])
	tcp := jsonMap(st["tcpSettings"])
	if len(tcp) == 0 {
		tcp = jsonMap(st["rawSettings"])
	}
	head := jsonMap(tcp["header"])
	h.setNet(jsonText(st["network"]), jsonText(head["type"]))
	first := func(v any) string {
		if l, ok := v.([]any); ok && len(l) > 0 {
			return jsonText(l[0])
		}
		return jsonText(v)
	}
	switch h.Net {
	case "http":
		req := jsonMap(head["request"])
		h.Path, h.HostHdr = first(req["path"]), first(jsonMap(req["headers"])["Host"])
	case "ws", "httpupgrade", "xhttp":
		t := jsonMap(st[h.Net+"Settings"])
		if len(t) == 0 && h.Net == "xhttp" {
			t = jsonMap(st["splithttpSettings"])
		}
		h.Path, h.HostHdr, h.Mode = jsonText(t["path"]), jsonText(t["host"]), jsonText(t["mode"])
		if h.HostHdr == "" {
			h.HostHdr = first(jsonMap(t["headers"])["Host"])
		}
	case "grpc":
		h.Service = jsonText(jsonMap(st["grpcSettings"])["serviceName"])
	}
	if s := strings.ToLower(jsonText(st["security"])); s != "none" {
		h.Sec = s
	}
	t := jsonMap(st[h.Sec+"Settings"])
	h.SNI, h.FP, h.PBK, h.SID = jsonText(t["serverName"]), jsonText(t["fingerprint"]), jsonText(t["publicKey"]), jsonText(t["shortId"])
	if h.PBK == "" {
		h.PBK = jsonText(t["password"]) // its newer name
	}
	h.Insecure, _ = t["allowInsecure"].(bool)
	if l, ok := t["alpn"].([]any); ok {
		for _, a := range l {
			h.ALPN = append(h.ALPN, jsonText(a))
		}
	}
	return h, nil
}

func jsonMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func jsonText(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

// ------------------------------------------------------------------ small tools

// b64Any reads base64 in any of its spellings (URL or standard, padded or not).
func b64Any(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	return base64.RawStdEncoding.DecodeString(s)
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

func uuidBytes(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
	if err != nil || len(b) != 16 {
		return nil, errors.New("helper config: the user id (uuid) is not good")
	}
	return b, nil
}
