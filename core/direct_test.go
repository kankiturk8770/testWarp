package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// udpPacket builds an IPv4/UDP packet with correct checksums.
func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4(src.Addr().As4()), DstAddr: tcpip.AddrFrom4(dst.Addr().As4())})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(b[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(header.UDPMinimumSize + len(payload))})
	copy(u.Payload(), payload)
	x := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), u.Length())
	x = checksum.Checksum(payload, x)
	u.SetChecksum(^u.CalculateChecksum(x))
	return b
}

// The phone's TUN (a packet socket pair here) goes straight into the tunnel, while the
// session's own stack (the SOCKS listener) shares the same tunnel address.
func TestDirectTunAndSocksShareTheTunnel(t *testing.T) {
	far := farStack(t)
	// a UDP echo on the far side
	echo, err := far.ListenUDPPort(7)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2000)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(buf[:n], from)
		}
	}()
	addr, pemKey := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", pemKey)
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	phone := fds[1]
	defer unix.Close(phone)
	socks := freeTCPAddr(t)
	raw, _ := json.Marshal(Config{Transport: "masque", Accounts: dir, TunFd: fds[0], Socks: socks, Peers: []string{addr.String()}})
	s, err := Start(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	waitReady(t, s)

	src := netip.MustParseAddrPort(nearIP + ":40000")
	dst := netip.MustParseAddrPort(farIP + ":7")
	for i := 0; i < 5; i++ {
		msg := []byte(fmt.Sprint("ping ", i))
		if _, err := unix.Write(phone, udpPacket(src, dst, msg)); err != nil {
			t.Fatal(err)
		}
		_ = unix.SetsockoptTimeval(phone, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
		buf := make([]byte, 2000)
		n, err := unix.Read(phone, buf)
		if err != nil {
			t.Fatalf("no echo: %v\n%s", err, DrainLog())
		}
		ip := header.IPv4(buf[:n])
		u := header.UDP(ip.Payload())
		if ip.DestinationAddress().String() != nearIP || u.DestinationPort() != 40000 || !bytes.Equal(u.Payload(), msg) {
			t.Fatalf("bad echo %x", buf[:n])
		}
		// and the session's own connections keep working beside the phone's
		if got := getViaSocks(t, socks, fmt.Sprint("d", i)); got != fmt.Sprint("hello /d", i) {
			t.Fatalf("got %q", got)
		}
	}
	st := s.Status()
	if st.Up == 0 || st.Down == 0 {
		t.Fatalf("no traffic counted: %+v", st)
	}
	s.Stop()
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end")
	}
}

func TestOwnsPort(t *testing.T) {
	in := udpPacket(netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort(nearIP+":10300"), []byte("x"))
	out := udpPacket(netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort(nearIP+":40000"), []byte("x"))
	if !ownsPort(in) || ownsPort(out) {
		t.Fatal("demux wrong")
	}
}
