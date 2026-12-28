module kanki/core

go 1.26.3

require (
	github.com/Diniboy1123/connect-ip-go v0.0.0-20260613064811-66cba32d7d33
	github.com/amnezia-vpn/amneziawg-go v1.0.4
	github.com/quic-go/quic-go v0.60.0
	github.com/refraction-networking/utls v1.8.2
	github.com/yosida95/uritemplate/v3 v3.0.2
	golang.org/x/crypto v0.54.0
	golang.org/x/net v0.56.0
	golang.org/x/sys v0.47.0
	gvisor.dev/gvisor v0.0.0-20260616165937-8e4bc62602eb
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/dunglas/httpsfv v1.0.2 // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/klauspost/compress v1.17.4 // indirect
	github.com/klauspost/cpuid/v2 v2.0.9 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/tevino/abool v1.2.0 // indirect
	go.uber.org/atomic v1.11.0 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/text v0.40.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	lukechampine.com/blake3 v1.4.1 // indirect
)

replace github.com/amnezia-vpn/amneziawg-go => ./third_party/amneziawg-go
