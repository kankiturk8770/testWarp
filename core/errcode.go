package core

import (
	"errors"
	"strings"
)

// ErrCode is an error's short English code, what the app's screens show («ERR: <code>»); the
// whole English message goes to the log. "" for no error.
func ErrCode(err error) string {
	if err == nil {
		return ""
	}
	var ta *TeamAuthError
	if errors.As(err, &ta) {
		return ta.Code
	}
	return CodeOf(err.Error())
}

// CodeOf is ErrCode for a message already turned into text (the session's status).
func CodeOf(msg string) string {
	if strings.HasPrefix(msg, "internal error in ") {
		return "CORE_PANIC"
	}
	m := strings.ToLower(msg)
	has := func(s ...string) bool {
		for _, x := range s {
			if strings.Contains(m, x) {
				return true
			}
		}
		return false
	}
	switch {
	case msg == "":
		return ""
	case strings.HasPrefix(m, "helper config:"):
		return "HELPER_BAD_CONFIG"
	case strings.HasPrefix(m, "helper ") && has("carries no udp"):
		return "HELPER_NO_UDP"
	case has("a worker config?"):
		return "HELPER_NO_CLOUDFLARE"
	case strings.HasPrefix(m, "helper "):
		return "HELPER_FAILED"
	case has("which cannot leave the config"):
		return "HANDOFF_TCP"
	case strings.HasPrefix(m, "handoff: "):
		return "HANDOFF_FAILED"
	case strings.HasPrefix(m, "nat64: "):
		return "NAT64_FAILED"
	case has("zero trust team_not_found"):
		return CodeTeamNotFound
	case has("zero trust team_auth_rejected"):
		return CodeTeamAuthRejected
	case has("zero trust team_no_token"):
		return CodeTeamNoToken
	case has("zero trust team_unreachable"):
		return CodeTeamUnreachable
	case has("gateway key does not match", "not a cloudflare gateway"):
		return "GATEWAY_KEY_MISMATCH"
	case has("does not know this device"):
		return "DEVICE_UNKNOWN"
	case has("unknown certificate", "bad certificate", "certificate required"):
		return "CERT_REJECTED"
	case has("no handshake answer"):
		return "HANDSHAKE_TIMEOUT"
	case has("no masque gateway to try", "no wireguard gateway to try", "empty list"):
		return "NO_GATEWAY"
	case has("no masque gateway answered", "no wireguard gateway answered"):
		return "HANDSHAKE_TIMEOUT"
	case has("no answer through the tunnel", "stopped answering", "check page answered"):
		return "TUNNEL_NO_INTERNET"
	case has("exit location"):
		return "EXIT_NOT_ALLOWED"
	case has("cloudflare api unreachable"):
		return "API_UNREACHABLE"
	case has("cloudflare api 429"):
		return "API_RATE_LIMIT"
	case has("cloudflare api "):
		return "API_REJECTED"
	case has("account") && has("no such file", "incomplete"):
		return "NO_ACCOUNT"
	case isProxyErr(m):
		return "PROXY_FAILED"
	case has("allowed family"):
		return "NO_ADDRESS_FAMILY"
	case has("deadline exceeded", "timeout", "timed out"):
		return "HANDSHAKE_TIMEOUT"
	case has("connection refused"):
		return "CONN_REFUSED"
	case has("connection reset", "eof", "broken pipe"):
		return "CONN_RESET"
	case has("network is unreachable", "no route"):
		return "NETWORK_UNREACHABLE"
	case has("unknown transport", "config"):
		return "BAD_CONFIG"
	}
	return "CORE_ERROR"
}

// isProxyErr says whether a (lower-case) message is about the upstream proxy. Only our own
// wording counts: "proxy" alone also matches a SNI such as consumer-masque-proxy.cloudflareclient.com.
func isProxyErr(m string) bool {
	for _, x := range []string{"socks proxy", "http proxy", "proxy scheme", "proxy: ", "upstream proxy"} {
		if strings.Contains(m, x) {
			return true
		}
	}
	return false
}
