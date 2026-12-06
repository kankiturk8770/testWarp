package core

import (
	"testing"

	utls "github.com/refraction-networking/utls"
)

// With real ECH keys every profile we send carries the ECH extension; one that has none
// (Safari, iOS) is stood in for by Chrome's.
func TestECHProfilesKeepTheSlot(t *testing.T) {
	for _, name := range []string{"", "chrome", "firefox", "safari", "ios", "edge"} {
		id, _ := (&TLSPrint{Profile: name}).helloID()
		spec := echSpec(id, true)
		if spec == nil || !hasECHSlot(spec) {
			t.Fatalf("%q: no ECH slot", name)
		}
	}
	if s := echSpec(utls.HelloChrome_133, false); s == nil {
		t.Fatal("chrome without ECH")
	}
}
