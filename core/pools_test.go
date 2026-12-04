package core

import (
	"net/netip"
	"testing"
)

// The default pools are the personal ones only, and a scan never probes outside the pool it was given.
func TestScanTargetsStayInTheirPool(t *testing.T) {
	inAny := func(a netip.Addr, prefixes []string) bool {
		for _, s := range prefixes {
			if netip.MustParsePrefix(s).Contains(a) {
				return true
			}
		}
		return false
	}
	portIn := func(p uint16, ports []int) bool {
		for _, x := range ports {
			if int(p) == x {
				return true
			}
		}
		return false
	}
	cases := []struct {
		kind     string
		prefixes []string
		ports    []int
	}{
		{"wg", ScanPrefixesWG, ScanPortsWG},
		{"h3", ScanPrefixesMasque, ScanPortsMasque},
		{"wg", []string{"162.159.193.0/24"}, []int{2408, 500, 1701, 4500}},
		{"h3", []string{"162.159.197.0/24"}, []int{443, 500, 1701, 4500, 4443, 8443, 8095}},
	}
	for _, c := range cases {
		r := ScanReq{Kind: c.kind, Prefixes: c.prefixes, Ports: c.ports,
			// another pool's addresses handed in by mistake are dropped
			Targets: []string{"162.159.199.1:443", "162.159.204.1:2408", "162.159.193.5:2408", "162.159.198.7:443"}}
		got, err := scanTargets(r, 600)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			t.Fatalf("%v: no targets", c.prefixes)
		}
		for _, a := range got {
			if !inAny(a.Addr(), c.prefixes) || !portIn(a.Port(), c.ports) {
				t.Fatalf("%v: %s is outside the pool", c.prefixes, a)
			}
		}
	}
	for _, s := range append(append([]string{}, ScanPrefixesWG...), ScanPrefixesMasque...) {
		for _, bad := range []string{"162.159.193.1", "162.159.197.1", "162.159.199.1", "162.159.204.1"} {
			if netip.MustParsePrefix(s).Contains(netip.MustParseAddr(bad)) {
				t.Fatalf("default pool %s holds %s", s, bad)
			}
		}
	}
	// MASQUE H2 with the pool's ports keeps them; without, only 443
	h2, _ := scanTargets(ScanReq{Kind: "h2", Prefixes: ScanPrefixesMasque, Ports: ScanPortsMasque}, 400)
	seen := map[uint16]bool{}
	for _, a := range h2 {
		seen[a.Port()] = true
	}
	if len(seen) < 2 {
		t.Fatalf("h2 with ports given: only %v", seen)
	}
	h2d, _ := scanTargets(ScanReq{Kind: "h2"}, 100)
	for _, a := range h2d {
		if a.Port() != 443 {
			t.Fatalf("h2 default: %s", a)
		}
	}
}
