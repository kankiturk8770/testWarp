# amneziawg-go v1.0.4 (MIT), patched

A copy of https://github.com/amnezia-vpn/amneziawg-go at v1.0.4 (the files the core builds; no
tests, no command), used through `replace` in `core/go.mod`. One change, in `device/device.go`:
the package keeps the four WireGuard message types and two maps in package-level variables that
every device reads from its own goroutines, and the original rewrote them on every `Close` and
every config even when nothing changed. Two devices at once (Gool, MIM, a probe beside a session)
was a data race (`go test -race`). Now they are written only when the value really changes
(`setType`, `maps.Equal`); with Cloudflare's servers the types stay 1..4, so they are never written.
