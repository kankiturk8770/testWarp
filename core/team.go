package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ------------------------------------------------------------ Zero Trust: service token
//
// A Zero Trust team enrols a device with an enrolment token (a JWT Access signs for the team's
// /warp application). The browser way: the user signs in at https://<team>.cloudflareaccess.com/warp
// and the page ends on com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=<jwt>. The way
// without a browser, the one Cloudflare's own client takes with auth_client_id / auth_client_secret:
// the same page asked with the service token's two Access headers, which a device enrollment rule
// with the action «Service Auth» lets through. Nothing in between: no server or worker of ours.

// Error codes of a team sign-in, also what the app shows (ERR: <code>).
const (
	CodeTeamNotFound     = "TEAM_NOT_FOUND"
	CodeTeamAuthRejected = "TEAM_AUTH_REJECTED"
	CodeTeamNoToken      = "TEAM_NO_TOKEN"
	CodeTeamUnreachable  = "TEAM_UNREACHABLE"
)

// TeamAuthError is Access saying no, with what it said (never the secret).
type TeamAuthError struct {
	Code   string
	Status int
	Detail string
}

func (e *TeamAuthError) Error() string {
	return fmt.Sprintf("zero trust %s (http %d): %s", e.Code, e.Status, e.Detail)
}

// accessDo sends one request to a team's Access host; tests point it at a local server.
var accessDo = func(ctx context.Context, host string, req *http.Request) (*http.Response, []byte, error) {
	o := apiOptsOf(ctx)
	t := httpsTarget{Host: host, Print: o.Print, Frag: o.Frag, Dial: o.Dial}
	if o.ECH {
		t.ECH = echConfigs(ctx, o.From, o.Dial)
	}
	return httpsDo(ctx, t, req, 256<<10)
}

// TeamName is the team as Access names its host: lower case, no scheme, no .cloudflareaccess.com.
func TeamName(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	for _, p := range []string{"https://", "http://", "com.cloudflare.warp://"} {
		t = strings.TrimPrefix(t, p)
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	return strings.Trim(strings.TrimSuffix(t, ".cloudflareaccess.com"), ".")
}

func validTeam(t string) bool {
	if t == "" || len(t) > 63 {
		return false
	}
	for _, r := range t {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return t[0] != '-' && t[len(t)-1] != '-'
}

// TeamTokenFromService signs in to a Zero Trust team with a service token (Client ID and
// Secret made under Access → Service credentials) and returns the enrolment token the team's
// /warp page hands to the WARP client. Redirects inside the team's host are followed with the
// headers and the cookies Access set; a redirect to Access's login page means the token was not
// let through, and Access's own note in it says why.
func TeamTokenFromService(ctx context.Context, team, clientID, secret string) (string, error) {
	team = TeamName(team)
	clientID, secret = strings.TrimSpace(clientID), strings.TrimSpace(secret)
	if !validTeam(team) || clientID == "" || secret == "" {
		return "", errors.New("team name, client id and client secret are all needed")
	}
	host := team + ".cloudflareaccess.com"
	path := "/warp"
	jar := map[string]string{}
	cookieToken := ""
	for hop := 1; hop <= 8; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("CF-Access-Client-Id", clientID)
		req.Header.Set("CF-Access-Client-Secret", secret)
		req.Header.Set("User-Agent", "okhttp/3.12.1")
		req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
		if len(jar) > 0 {
			var parts []string
			for k, v := range jar {
				parts = append(parts, k+"="+v)
			}
			req.Header.Set("Cookie", strings.Join(parts, "; "))
		}
		rsp, body, err := accessDo(ctx, host, req)
		if err != nil {
			return "", &TeamAuthError{Code: CodeTeamUnreachable, Detail: host + ": " + err.Error()}
		}
		loc := rsp.Header.Get("Location")
		for _, c := range rsp.Cookies() {
			token := strings.EqualFold(c.Name, "CF_Authorization")
			if c.Value == "" || c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(time.Now())) {
				// Access takes a cookie back: a session it ended must not be sent, nor used as a token
				delete(jar, c.Name)
				if token {
					cookieToken = ""
				}
				continue
			}
			jar[c.Name] = c.Value
			if token && strings.Count(c.Value, ".") == 2 {
				cookieToken = c.Value
			}
		}
		logf("zero trust: hop %d %s%s → http %d%s%s", hop, host, path, rsp.StatusCode,
			map[bool]string{true: " → " + shortLocation(loc), false: ""}[loc != ""],
			map[bool]string{true: ", Access cookie set", false: ""}[cookieToken != ""])
		if tok := tokenFromLocation(loc); tok != "" {
			return tok, nil
		}
		// a page that hands the token over in its body: the WARP link first (any other token= on
		// the page, a script's say, is only a last resort)
		if tok := tokenFromLocation(warpLink(string(body))); tok != "" {
			return tok, nil
		}
		if tok := tokenFromLocation(string(body)); tok != "" {
			return tok, nil
		}
		switch {
		case rsp.StatusCode == http.StatusNotFound:
			return "", &TeamAuthError{Code: CodeTeamNotFound, Status: 404, Detail: "no Zero Trust team named " + team}
		case loc != "":
			u, err := url.Parse(loc)
			if err != nil {
				return "", &TeamAuthError{Code: CodeTeamNoToken, Status: rsp.StatusCode, Detail: "bad redirect " + shortLocation(loc)}
			}
			if u.Scheme != "" && u.Scheme != "https" && u.Scheme != "http" {
				// com.cloudflare.warp://… without a token
				return "", &TeamAuthError{Code: CodeTeamNoToken, Status: rsp.StatusCode, Detail: "the WARP link carried no token: " + shortLocation(loc)}
			}
			if strings.HasPrefix(u.Path, "/cdn-cgi/access/login") || (u.Host != "" && !strings.EqualFold(u.Host, host)) {
				if cookieToken != "" {
					return cookieToken, nil
				}
				return "", &TeamAuthError{Code: CodeTeamAuthRejected, Status: rsp.StatusCode, Detail: loginReason(u)}
			}
			// a relative redirect is read against the page that sent it
			path = req.URL.ResolveReference(u).RequestURI()
			continue
		case rsp.StatusCode == http.StatusUnauthorized || rsp.StatusCode == http.StatusForbidden:
			return "", &TeamAuthError{Code: CodeTeamAuthRejected, Status: rsp.StatusCode, Detail: "Access refused the service token: " + snippet(body)}
		case rsp.StatusCode >= 200 && rsp.StatusCode < 300:
			if cookieToken != "" {
				return cookieToken, nil
			}
			return "", &TeamAuthError{Code: CodeTeamNoToken, Status: rsp.StatusCode, Detail: "the /warp page answered without a token: " + snippet(body)}
		default:
			return "", &TeamAuthError{Code: CodeTeamNoToken, Status: rsp.StatusCode, Detail: snippet(body)}
		}
	}
	return "", &TeamAuthError{Code: CodeTeamNoToken, Detail: "too many redirects"}
}

// loginReason reads the note Access puts in its login redirect (meta=<jwt>): whether it saw a
// valid service token at all.
func loginReason(u *url.URL) string {
	meta := accessMeta(u.Query().Get("meta"))
	switch v, ok := meta["service_token_status"].(bool); {
	case ok && !v:
		return "Access did not accept the service token (wrong Client ID or Secret, expired or revoked)"
	case ok && v:
		return "the service token is valid but the team's device enrollment rule does not let it in (it must be a «Service Auth» rule for this token)"
	}
	return "Access sent the request to its login page: " + shortLocation(u.String())
}

// accessMeta decodes the payload of Access's meta token (not checked: it is only read for its note).
func accessMeta(jwt string) map[string]any {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// warpLink is the com.cloudflare.warp:// link in a page that carries a token, or "".
func warpLink(page string) string {
	for rest := page; ; {
		i := strings.Index(rest, "com.cloudflare.warp://")
		if i < 0 {
			return ""
		}
		link := rest[i:]
		if j := strings.IndexAny(link, "\"' <>\n"); j >= 0 {
			link = link[:j]
		}
		if strings.Contains(link, "token=") {
			return link
		}
		rest = rest[i+len("com.cloudflare.warp://"):]
	}
}

// tokenFromLocation finds token=… in a redirect such as com.cloudflare.warp://…/auth?token=…
func tokenFromLocation(s string) string {
	for at := 0; ; {
		i := strings.Index(s[at:], "token=")
		if i < 0 {
			return ""
		}
		i += at
		at = i + len("token=")
		// the whole name of a parameter: «org_token=…» before it is another one (0.20.1 read that one)
		if i > 0 && !strings.ContainsRune("?&#;\"' \n\t", rune(s[i-1])) {
			continue
		}
		v := s[at:]
		if j := strings.IndexAny(v, "&\"' <\n#;"); j >= 0 {
			v = v[:j]
		}
		if u, err := url.QueryUnescape(v); err == nil {
			v = u
		}
		if strings.Count(v, ".") == 2 && !strings.HasPrefix(v, ".") && !strings.HasSuffix(v, ".") {
			return v
		}
	}
}

func shortLocation(s string) string {
	if i := strings.Index(s, "?"); i >= 0 {
		s = s[:i]
	}
	return clip(s, 120)
}

func snippet(b []byte) string {
	s := clip(strings.Join(strings.Fields(strings.ToValidUTF8(string(b), "?")), " "), 160)
	if s == "" {
		s = "(empty)"
	}
	return s
}

// ------------------------------------------------------------ both of the team's devices

// TeamResult is what RegisterTeam made: the team's WireGuard device (Zero Trust WireGuard
// gateways, 162.159.193.x) and its MASQUE device (a P-256 key the team's MASQUE gateways,
// 162.159.197.x, know). Either may fail alone; its error says why.
type TeamResult struct {
	WG        *Account
	WGErr     error
	Masque    *Account
	MasqueErr error
}

// RegisterTeam registers the team's WireGuard device at wgPath and its MASQUE device at
// masquePath (an empty path skips that one). token gives an enrolment token for each: a fresh
// one per device for a service token, the same pasted one otherwise. reg is Register, or
// RegisterThrough when the API is reached through a tunnel.
func RegisterTeam(ctx context.Context, team, wgPath, masquePath string,
	token func(context.Context) (string, error),
	reg func(ctx context.Context, kind, path, tok, team string) (*Account, error)) (*TeamResult, error) {
	team = TeamName(team)
	if !validTeam(team) {
		return nil, fmt.Errorf("bad team name %q", team)
	}
	if wgPath == "" && masquePath == "" {
		return nil, errors.New("no device of the team to register (no file path given)")
	}
	r := &TeamResult{}
	one := func(kind, path string) (*Account, error) {
		tok, err := token(ctx)
		if err != nil {
			return nil, err
		}
		a, err := reg(ctx, kind, path, tok, team)
		if err != nil {
			return nil, err
		}
		if a == nil {
			return nil, errors.New(kind + " registration gave no account")
		}
		if a.Team == "" {
			a.Team = team
		}
		return a, nil
	}
	if wgPath != "" {
		r.WG, r.WGErr = one("wg", wgPath)
		var ta *TeamAuthError
		if errors.As(r.WGErr, &ta) {
			// Access said no: the MASQUE device would get the same answer, so it is not asked.
			// It still gets an error of its own: a device with neither an account nor an error
			// made the reply (lib deviceReply) read a nil account, and that Go panic closed the
			// whole app on the phone (0.18.0).
			if masquePath != "" {
				r.MasqueErr = fmt.Errorf("not tried, Access refused the team first: %w", r.WGErr)
			}
			return r, r.WGErr
		}
	}
	if masquePath != "" {
		r.Masque, r.MasqueErr = one("masque", masquePath)
	}
	if (wgPath == "" || r.WGErr != nil) && (masquePath == "" || r.MasqueErr != nil) {
		if r.WGErr != nil {
			return r, r.WGErr
		}
		return r, r.MasqueErr
	}
	return r, nil
}
