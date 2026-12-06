package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// The profile is picked from RAM first: a big phone with few cores is not "low", a small one
// is never "high", and SetPerf from several goroutines at once is safe.
func TestPerfProfile(t *testing.T) {
	for _, c := range []struct {
		mb, cpus int
		want     string
	}{{2048, 8, "low"}, {0, 2, "normal"}, {4096, 2, "normal"}, {8192, 4, "high"}, {8192, 2, "normal"}, {12000, 8, "high"}} {
		if got := perfFor("", c.mb, c.cpus).Name; got != c.want {
			t.Fatalf("%d MB %d cpus: %s, want %s", c.mb, c.cpus, got, c.want)
		}
	}
	if perfFor("low", 16000, 8).Name != "low" {
		t.Fatal("forced profile ignored")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			SetPerf([]string{"low", "high", "auto"}[i%3])
			_ = perfProfile()
		}(i)
	}
	wg.Wait()
	SetPerf("")
}

func openFDs(t *testing.T) int {
	t.Helper()
	es, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc")
	}
	return len(es)
}

// A MASQUE scan of silent targets, run again and again, leaves no socket behind.
func TestScanMasqueClosesItsSockets(t *testing.T) {
	far := farStack(t)
	_, pemKey := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", pemKey)
	silent := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 9).String()
	run := func() {
		for _, kind := range []string{"h3", "h2"} {
			_, _ = Scan(context.Background(), ScanReq{Kind: kind, Accounts: dir, Only: true, Quiet: true,
				Targets: []string{silent}, WaitMs: 200, Tries: 1, Concurrency: 1, Keep: 1, Budget: 3})
		}
	}
	run()
	time.Sleep(200 * time.Millisecond)
	before := openFDs(t)
	for i := 0; i < 5; i++ {
		run()
	}
	time.Sleep(300 * time.Millisecond)
	if after := openFDs(t); after > before+2 {
		t.Fatalf("descriptors %d → %d", before, after)
	}
}

// The ClientHello is cut on the raw TCP connection (the pauses between pieces reach the
// wire) and the coalescer sits above it; bytes arrive whole and in order, and Close closes
// the socket under both.
func TestFragUnderCoalesce(t *testing.T) {
	a, b := net.Pipe()
	f, err := ParseFrag("3-5", "1-2", "tcp")
	if err != nil {
		t.Fatal(err)
	}
	c := newCoalesceConn(newFragConn(context.Background(), a, *f))
	msg := []byte("\x16\x03\x01 a ClientHello with a server name in it, then the rest")
	var got []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 256)
		for len(got) < 2*len(msg) {
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			got = append(got, buf[:n]...)
		}
	}()
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("bytes did not arrive")
	}
	if string(got) != string(msg)+string(msg) {
		t.Fatalf("got %q", got)
	}
	c.Close()
	if _, err := b.Write([]byte{1}); err == nil {
		t.Fatal("raw connection left open")
	}
	// a cancelled dial stops the pauses at once
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow, _ := ParseFrag("1", "200", "tcp")
	x, y := net.Pipe()
	defer y.Close()
	go io.Copy(io.Discard, y)
	start := time.Now()
	_, _ = newFragConn(ctx, x, *slow).Write(msg)
	x.Close()
	if time.Since(start) > time.Second {
		t.Fatalf("pauses went on after cancel: %s", time.Since(start))
	}
}

// A config that does not parse still hands its tun_fd back: the core owns it either way.
func TestStartClosesTunFdOnBadConfig(t *testing.T) {
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(p[0])
	raw := []byte(`{"transport":"wg","tun_fd":` + strconv.Itoa(p[1]) + `,"peers":[`)
	if _, err := Start(raw); err == nil {
		t.Fatal("bad config started")
	}
	if _, err := syscall.Write(p[1], []byte{1}); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("tun fd still open: %v", err)
	}
	if tunFdOf([]byte(`{"tun_fd": 17, "x": [`)) != 17 || tunFdOf([]byte(`{"x":1}`)) != -1 {
		t.Fatal("tunFdOf")
	}
}

// A gateway under load answers a cookie reply instead of a handshake response: it is sealed
// with a key only the gateway's public key gives and our initiation's mac1, and it counts.
func TestWGProbeTakesACookieReply(t *testing.T) {
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	spriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	spub := spriv.PublicKey().Bytes()
	w, err := newWGProber(cpriv.Bytes(), spub, nil)
	if err != nil {
		t.Fatal(err)
	}
	x, err := w.hello()
	if err != nil {
		t.Fatal(err)
	}
	// the gateway's side (WireGuard's cookie reply)
	key := blake2s.Sum256(append([]byte(wgLabelCookie), spub...))
	reply := make([]byte, wgCookieSize)
	reply[0] = 3
	binary.LittleEndian.PutUint32(reply[4:], x.sender)
	_, _ = rand.Read(reply[8:32])
	aead, _ := chacha20poly1305.NewX(key[:])
	cookie := make([]byte, 16)
	_, _ = rand.Read(cookie)
	aead.Seal(reply[32:32], reply[8:32], cookie, x.mac1[:])
	if id, ok := answerFor(reply); !ok || id != x.sender {
		t.Fatal("cookie reply not matched to its initiation")
	}
	if !w.check(x, reply) {
		t.Fatal("real cookie reply refused")
	}
	// the mac1 is checked: a reply for another initiation does not pass
	y, _ := w.hello()
	binary.LittleEndian.PutUint32(reply[4:], y.sender)
	if w.check(y, reply) {
		t.Fatal("cookie reply for another initiation taken")
	}
	// the initiation carries the mac1 the gateway checks
	m, _ := blake2s.New128(w.macKey[:])
	m.Write(x.Packet[:116])
	if string(m.Sum(nil)) != string(x.Packet[116:132]) || string(x.mac1[:]) != string(x.Packet[116:132]) {
		t.Fatal("mac1")
	}
}

// The scanner sends Amnezia's signature packets and junk before the handshake, in the
// engine's tags.
func TestAWGJunkPackets(t *testing.T) {
	s, err := newAWGSender(&AWG{Jc: 3, Jmin: 40, Jmax: 70, I: []string{"<b 0xc0ffee><c><t><r 10>", "", "<b 0x01><wt 10>"}})
	if err != nil {
		t.Fatal(err)
	}
	ps := s.packets()
	if len(ps) != 5 {
		t.Fatalf("%d packets", len(ps))
	}
	if string(ps[0][:3]) != "\xc0\xff\xee" || len(ps[0]) != 3+8+8+10 || binary.BigEndian.Uint64(ps[0][3:]) != 1 {
		t.Fatalf("i1 %x", ps[0])
	}
	if string(ps[1]) != "\x01" {
		t.Fatalf("i3 %x", ps[1])
	}
	for _, p := range ps[2:] {
		if len(p) < 40 || len(p) > 70 {
			t.Fatalf("junk of %d", len(p))
		}
	}
	if second := s.packets(); binary.BigEndian.Uint64(second[0][3:]) != 2 {
		t.Fatal("counter did not move")
	}
	for _, bad := range []string{"<x>", "<b c0>", "<r 5000>", "<b 0x01"} {
		if _, err := newAWGSender(&AWG{I: []string{bad}}); err == nil {
			t.Fatalf("%q taken", bad)
		}
	}
	if s, _ := newAWGSender(&AWG{}); s != nil || s.packets() != nil {
		t.Fatal("no disguise should send nothing")
	}
}

// A cancelled Happy Eyeballs answers at once, and a dial that connects late is closed, not leaked.
func TestHappyEyeballsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	late := make(chan net.Conn, 2)
	release := make(chan struct{})
	dial := func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
		<-release
		x, y := net.Pipe()
		late <- y
		return x, nil
	}
	addrs := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("[2001:db8::1]:443")}
	errc := make(chan error, 1)
	go func() {
		_, err := happyEyeballs(ctx, addrs, dial)
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("did not answer after cancel")
	}
	close(release)
	y := <-late
	y.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := y.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("late connection not closed: %v", err)
	}
}

// The pacer keeps its rate, slows when answers drown and never passes a cancelled context.
func TestPacer(t *testing.T) {
	p := newPacer(50, false)
	start := time.Now()
	for i := 0; i < 11; i++ {
		if !p.wait(context.Background()) {
			t.Fatal("wait failed")
		}
	}
	if el := time.Since(start); el < 150*time.Millisecond {
		t.Fatalf("11 at 50/s took %s", el)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := newPacer(0.5, false)
	slow.wait(context.Background())
	if slow.wait(ctx) {
		t.Fatal("passed a cancelled context")
	}
	a := newPacer(28, true)
	for i := 0; i < 200; i++ {
		a.report(i%10 == 0)
	}
	if a.Rate() >= 28 || a.slowdowns() == 0 {
		t.Fatalf("adaptive pacer did not slow: %.1f/s", a.Rate())
	}
}

// CancelScan ends every visible scan and the quiet ones that asked to be stoppable, never the
// quiet probes of a connection.
func TestCancelScanReachesStoppableOnly(t *testing.T) {
	dir := t.TempDir()
	cpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	spriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	writeWGAccount(t, dir, "wg.json", cpriv, spriv.PublicKey().Bytes(), 9)
	run := func(stoppable bool) time.Duration {
		start := time.Now()
		done := make(chan struct{})
		go func() {
			_, _ = Scan(context.Background(), ScanReq{Kind: "wg", Accounts: dir, Only: true, Quiet: true, Stoppable: stoppable,
				Targets: []string{"127.0.0.1:9"}, WaitMs: 1500, Tries: 1, Budget: 3})
			close(done)
		}()
		time.Sleep(150 * time.Millisecond)
		CancelScan()
		<-done
		return time.Since(start)
	}
	if d := run(true); d > time.Second {
		t.Fatalf("stoppable scan ran on for %s", d)
	}
	if d := run(false); d < 1400*time.Millisecond {
		t.Fatalf("a connection's probe was cut after %s", d)
	}
}

// 0.20.1: a MASQUE scan of a /24 whose live gateways are at its head ends once give_up targets in a
// row gave no answer, and still keeps the answer it had.
func TestScanMasqueGivesUpAfterSilentRun(t *testing.T) {
	far := farStack(t)
	addr, pemKey := h3Server(t, far)
	dir := t.TempDir()
	masqueAccount(t, dir, "masque.json", pemKey)
	targets := []string{addr.String()}
	for p := 20000; p < 20200; p++ {
		targets = append(targets, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(p)).String())
	}
	res, err := Scan(context.Background(), ScanReq{Kind: "h3", Accounts: dir, Only: true, Quiet: true, Targets: targets,
		WaitMs: 150, Tries: 1, Concurrency: 4, Keep: len(targets), Budget: 30, Rate: 200, GiveUp: 12})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || res.Hits[0].Endpoint != addr.String() {
		t.Fatalf("hits %+v", res.Hits)
	}
	if res.Sent > 40 {
		t.Fatalf("sent %d of %d: did not give up after 12 silent in a row", res.Sent, len(targets))
	}
	// without give_up every target is asked
	res, _ = Scan(context.Background(), ScanReq{Kind: "h3", Accounts: dir, Only: true, Quiet: true, Targets: targets[:30],
		WaitMs: 150, Tries: 1, Concurrency: 8, Keep: 30, Budget: 30, Rate: 200})
	if res.Sent != 30 {
		t.Fatalf("sent %d of 30 without give_up", res.Sent)
	}
}
