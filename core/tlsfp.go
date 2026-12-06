package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// TLSPrint is how our TLS ClientHello looks on the wire. A filter that reads fingerprints
// (JA3/JA4) sees an ordinary Chrome by default; "go" is Go's own handshake.
type TLSPrint struct {
	// chrome (default), firefox, safari, edge, ios, random, go
	Profile string `json:"profile,omitempty"`
	// replace the profile's lists; names (TLS_AES_128_GCM_SHA256, X25519, ecdsa_secp256r1_sha256)
	// or numbers (0x1301)
	Ciphers   []string `json:"ciphers,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	KeyShares []string `json:"key_shares,omitempty"`
	SigAlgs   []string `json:"sigalgs,omitempty"`
	NoGREASE  bool     `json:"no_grease,omitempty"`
	NoTicket  bool     `json:"no_ticket,omitempty"`
	NoOCSP    bool     `json:"no_ocsp,omitempty"`
	NoSCT     bool     `json:"no_sct,omitempty"`
	// Encrypted Client Hello GREASE (a fake ECH extension, as Chrome sends): on unless off
	NoECHGrease bool `json:"no_ech_grease,omitempty"`
}

func (p *TLSPrint) helloID() (utls.ClientHelloID, bool) {
	name := ""
	if p != nil {
		name = strings.ToLower(strings.TrimSpace(p.Profile))
	}
	switch name {
	case "", "chrome":
		return utls.HelloChrome_133, true
	case "firefox":
		return utls.HelloFirefox_Auto, true
	case "safari":
		return utls.HelloSafari_Auto, true
	case "ios":
		return utls.HelloIOS_Auto, true
	case "edge":
		return utls.HelloEdge_Auto, true
	case "random":
		return utls.HelloRandomizedALPN, true
	case "go":
		return utls.ClientHelloID{}, false
	}
	return utls.HelloChrome_133, true
}

// tlsClient runs the TLS handshake on raw with the fingerprint asked for. It returns a
// connection whose negotiated protocol is in alpn. echList, when set, encrypts the real
// ClientHello behind the public name.
func tlsClient(ctx context.Context, raw net.Conn, cfg *tls.Config, p *TLSPrint, echList []byte) (net.Conn, string, error) {
	id, parrot := p.helloID()
	var spec *utls.ClientHelloSpec
	if parrot && id != utls.HelloRandomizedALPN {
		spec = echSpec(id, echList != nil)
		if spec == nil {
			// a profile with no slot for the real ECH would send the hello in the clear
			parrot = false
		}
	} else if parrot && echList != nil {
		// a random hello may lack the ECH slot: Chrome's always has it
		id, spec = utls.HelloChrome_133, echSpec(utls.HelloChrome_133, true)
		if spec == nil {
			parrot = false
		}
	}
	if !parrot {
		c := cfg.Clone()
		if echList != nil {
			c.EncryptedClientHelloConfigList = echList
		}
		tc := tls.Client(raw, c)
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, "", err
		}
		return tc, tc.ConnectionState().NegotiatedProtocol, nil
	}
	uc := toUTLS(cfg)
	if echList != nil {
		uc.EncryptedClientHelloConfigList = echList
	}
	var u *utls.UConn
	if spec == nil {
		u = utls.UClient(raw, uc, id)
	} else {
		if err := shapeSpec(spec, cfg.NextProtos, p, echList != nil); err != nil {
			return nil, "", err
		}
		u = utls.UClient(raw, uc, utls.HelloCustom)
		if err := u.ApplyPreset(spec); err != nil {
			return nil, "", fmt.Errorf("tls fingerprint: %w", err)
		}
	}
	if err := u.HandshakeContext(ctx); err != nil {
		return nil, "", err
	}
	return u, u.ConnectionState().NegotiatedProtocol, nil
}

// echSpec is the profile's hello; with real ECH keys it must carry the ECH extension, else
// Chrome's (which does) stands in, and nil means no profile can (Go's own handshake then).
func echSpec(id utls.ClientHelloID, realECH bool) *utls.ClientHelloSpec {
	for _, try := range []utls.ClientHelloID{id, utls.HelloChrome_133} {
		spec, err := utls.UTLSIdToSpec(try)
		if err != nil {
			continue
		}
		if !realECH || hasECHSlot(&spec) {
			return &spec
		}
	}
	return nil
}

func hasECHSlot(s *utls.ClientHelloSpec) bool {
	for _, e := range s.Extensions {
		if _, ok := e.(*utls.GREASEEncryptedClientHelloExtension); ok {
			return true
		}
	}
	return false
}

func toUTLS(c *tls.Config) *utls.Config {
	u := &utls.Config{
		ServerName:         c.ServerName,
		NextProtos:         c.NextProtos,
		InsecureSkipVerify: c.InsecureSkipVerify,
		MinVersion:         c.MinVersion,
		MaxVersion:         c.MaxVersion,
		RootCAs:            c.RootCAs,
	}
	if u.MinVersion == 0 {
		u.MinVersion = tls.VersionTLS12
	}
	if c.VerifyPeerCertificate != nil {
		u.VerifyPeerCertificate = func(raw [][]byte, chains [][]*x509.Certificate) error {
			return c.VerifyPeerCertificate(raw, chains)
		}
	}
	for _, cert := range c.Certificates {
		u.Certificates = append(u.Certificates, utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, Leaf: cert.Leaf})
	}
	return u
}

// shapeSpec fits a browser's ClientHello to this connection: our ALPN, and the knobs asked for.
func shapeSpec(s *utls.ClientHelloSpec, alpn []string, p *TLSPrint, realECH bool) error {
	if p == nil {
		p = &TLSPrint{}
	}
	if len(p.Ciphers) > 0 {
		ids, err := tlsIDs(p.Ciphers, cipherNames)
		if err != nil {
			return fmt.Errorf("ciphers: %w", err)
		}
		if !p.NoGREASE {
			ids = append([]uint16{utls.GREASE_PLACEHOLDER}, ids...)
		}
		s.CipherSuites = ids
	}
	if p.NoGREASE {
		s.CipherSuites = dropGrease(s.CipherSuites)
	}
	var out []utls.TLSExtension
	for _, e := range s.Extensions {
		switch x := e.(type) {
		case *utls.UtlsGREASEExtension:
			if p.NoGREASE {
				continue
			}
		case *utls.ALPNExtension:
			if len(alpn) > 0 {
				x.AlpnProtocols = browserALPN(alpn)
			}
		case *utls.ApplicationSettingsExtension:
			if !hasH2(alpn) {
				continue
			}
		case *utls.ApplicationSettingsExtensionNew:
			if !hasH2(alpn) {
				continue
			}
		case *utls.SupportedCurvesExtension:
			if len(p.Groups) > 0 {
				ids, err := tlsIDs(p.Groups, groupNames)
				if err != nil {
					return fmt.Errorf("groups: %w", err)
				}
				x.Curves = nil
				if !p.NoGREASE {
					x.Curves = append(x.Curves, utls.GREASE_PLACEHOLDER)
				}
				for _, id := range ids {
					x.Curves = append(x.Curves, utls.CurveID(id))
				}
			} else if p.NoGREASE {
				x.Curves = dropGreaseCurves(x.Curves)
			}
		case *utls.KeyShareExtension:
			if len(p.KeyShares) > 0 {
				ids, err := tlsIDs(p.KeyShares, groupNames)
				if err != nil {
					return fmt.Errorf("key shares: %w", err)
				}
				x.KeyShares = nil
				if !p.NoGREASE {
					x.KeyShares = append(x.KeyShares, utls.KeyShare{Group: utls.CurveID(utls.GREASE_PLACEHOLDER), Data: []byte{0}})
				}
				for _, id := range ids {
					x.KeyShares = append(x.KeyShares, utls.KeyShare{Group: utls.CurveID(id)})
				}
			} else if p.NoGREASE {
				var ks []utls.KeyShare
				for _, k := range x.KeyShares {
					if !isGrease(uint16(k.Group)) {
						ks = append(ks, k)
					}
				}
				x.KeyShares = ks
			}
		case *utls.SignatureAlgorithmsExtension:
			if len(p.SigAlgs) > 0 {
				ids, err := tlsIDs(p.SigAlgs, sigNames)
				if err != nil {
					return fmt.Errorf("sigalgs: %w", err)
				}
				x.SupportedSignatureAlgorithms = nil
				for _, id := range ids {
					x.SupportedSignatureAlgorithms = append(x.SupportedSignatureAlgorithms, utls.SignatureScheme(id))
				}
			}
		case *utls.SupportedVersionsExtension:
			if p.NoGREASE {
				var v []uint16
				for _, n := range x.Versions {
					if !isGrease(n) {
						v = append(v, n)
					}
				}
				x.Versions = v
			}
		case *utls.SessionTicketExtension:
			if p.NoTicket {
				continue
			}
		case *utls.StatusRequestExtension:
			if p.NoOCSP {
				continue
			}
		case *utls.SCTExtension:
			if p.NoSCT {
				continue
			}
		case *utls.GREASEEncryptedClientHelloExtension:
			// the slot of the real ECH when there are keys; a fake one (as Chrome) otherwise
			if !realECH && (p.NoECHGrease || p.NoGREASE) {
				continue
			}
		}
		out = append(out, e)
	}
	s.Extensions = out
	return nil
}

// browserALPN keeps the browser's look ("h2, http/1.1") when we speak h2; anything else is ours alone.
func browserALPN(alpn []string) []string {
	if len(alpn) == 1 && alpn[0] == "h2" {
		return []string{"h2", "http/1.1"}
	}
	return alpn
}

func hasH2(alpn []string) bool {
	for _, a := range alpn {
		if a == "h2" {
			return true
		}
	}
	return len(alpn) == 0
}

func isGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func dropGrease(v []uint16) []uint16 {
	var out []uint16
	for _, n := range v {
		if !isGrease(n) {
			out = append(out, n)
		}
	}
	return out
}

func dropGreaseCurves(v []utls.CurveID) []utls.CurveID {
	var out []utls.CurveID
	for _, n := range v {
		if !isGrease(uint16(n)) {
			out = append(out, n)
		}
	}
	return out
}

func tlsIDs(names []string, known map[string]uint16) ([]uint16, error) {
	var out []uint16
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if v, ok := known[strings.ToLower(n)]; ok {
			out = append(out, v)
			continue
		}
		v, err := strconv.ParseUint(n, 0, 16)
		if err != nil {
			return nil, fmt.Errorf("unknown %q", n)
		}
		out = append(out, uint16(v))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty list")
	}
	return out, nil
}

var cipherNames = func() map[string]uint16 {
	m := map[string]uint16{}
	for _, c := range tls.CipherSuites() {
		m[strings.ToLower(c.Name)] = c.ID
	}
	for _, c := range tls.InsecureCipherSuites() {
		m[strings.ToLower(c.Name)] = c.ID
	}
	return m
}()

var groupNames = map[string]uint16{
	"x25519": uint16(utls.X25519), "p256": uint16(utls.CurveP256), "secp256r1": uint16(utls.CurveP256),
	"p384": uint16(utls.CurveP384), "secp384r1": uint16(utls.CurveP384), "p521": uint16(utls.CurveP521),
	"secp521r1": uint16(utls.CurveP521), "x25519mlkem768": uint16(utls.X25519MLKEM768),
}

var sigNames = map[string]uint16{
	"ecdsa_secp256r1_sha256": 0x0403, "ecdsa_secp384r1_sha384": 0x0503, "ecdsa_secp521r1_sha512": 0x0603,
	"rsa_pss_rsae_sha256": 0x0804, "rsa_pss_rsae_sha384": 0x0805, "rsa_pss_rsae_sha512": 0x0806,
	"rsa_pkcs1_sha256": 0x0401, "rsa_pkcs1_sha384": 0x0501, "rsa_pkcs1_sha512": 0x0601,
	"ed25519": 0x0807, "rsa_pkcs1_sha1": 0x0201, "ecdsa_sha1": 0x0203,
}
