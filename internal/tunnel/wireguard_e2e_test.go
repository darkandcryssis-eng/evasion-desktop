package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/fitting-1c/evasion/internal/tunnel/masquetest"
)

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	return port
}

func waitUp(t *testing.T, tn *Tunnel) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tn.WaitHandshake(ctx); err != nil {
		t.Fatalf("рукопожатие: %v", err)
	}
}

func echoVia(t *testing.T, tn *Tunnel) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := tn.DialContext(ctx, "tcp", masquetest.EchoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	msg := strings.Repeat("wg-", 1000)
	go func() { _, _ = io.WriteString(c, msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("эхо: %v", err)
	}
}

func TestWireGuardTunnelEndToEnd(t *testing.T) {
	defer SetTraceRoots(masquetest.TraceRoots())()
	srv := masquetest.StartWireGuard(t)
	tn, err := Open(Options{
		Account:     srv.Account(t),
		LogLevel:    "verbose",
		Logger:      slog.New(slog.DiscardHandler),
		Obfuscation: WARPObfuscationProfiles[2],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	waitUp(t, tn)
	if tn.Transport() != "wireguard" || tn.Endpoint() != srv.Addr {
		t.Fatalf("%s %s", tn.Transport(), tn.Endpoint())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tn.ProbeUDP(ctx); err != nil {
		t.Fatal(err)
	}
	echoVia(t, tn)
	ips, err := tn.LookupHost(ctx, masquetest.LookupName)
	if err != nil {
		t.Fatal(err)
	}
	var v4, v6 bool
	for _, ip := range ips {
		v4 = v4 || ip == masquetest.LookupIPv4
		v6 = v6 || ip == masquetest.LookupIPv6
	}
	if !v4 || !v6 {
		t.Fatalf("резолвинг: %v", ips)
	}
	if _, err := tn.LookupHost(ctx, "missing.evasion"); err == nil {
		t.Fatal("NXDOMAIN принят")
	}
	info, err := tn.ExitInfo(ctx)
	if err != nil || info != "colo=TST loc=ZZ ip=203.0.113.9 warp=on" {
		t.Fatalf("ExitInfo %q %v", info, err)
	}
}

func TestWireGuardHTTPSHasOwnProbeBudget(t *testing.T) {
	const transportTimeout = time.Second
	srv := masquetest.StartWireGuardWithTraceDelay(t, transportTimeout+100*time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	opts := Options{Account: srv.Account(t), Service: ServiceHTTPS, VerifyUDP: true,
		Supervisor: Supervisor{Roots: masquetest.TraceRoots()}}
	tn, err := OpenWithFallbackEndpoints(ctx, opts, []string{srv.Addr}, transportTimeout, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
}

func TestDeadTunnelProbesFailOnDeadline(t *testing.T) {
	tn, err := Open(Options{Account: goodAccount(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := tn.ProbeUDP(ctx); err == nil {
		t.Fatal("UDP через мёртвый пир")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	if _, err := tn.ExitInfo(ctx2); err == nil {
		t.Fatal("trace через мёртвый пир")
	}
	if tn.hasHandshake() {
		t.Fatal("рукопожатие с мёртвым пиром")
	}
}

func TestOpenWithFallbackFindsLivePort(t *testing.T) {
	srv := masquetest.StartWireGuard(t)
	acc := srv.Account(t)
	acc.PeerEndpoint = "localhost:1" // имя: перебор сначала его резолвит
	tn, err := OpenWithFallback(Options{Account: acc}, []int{freeUDPPort(t), srv.Port}, 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	echoVia(t, tn)
	tn.Close()

	bad := *acc
	bad.PeerPublicKey = "not-base64"
	if _, err := OpenWithFallback(Options{Account: &bad}, []int{srv.Port}, time.Second); err == nil {
		t.Fatal("битый ключ пира")
	}
	if _, err := OpenWithFallback(Options{Account: acc}, []int{freeUDPPort(t)}, 200*time.Millisecond); err == nil {
		t.Fatal("все порты мертвы")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := OpenWithFallbackContext(ctx, Options{Account: acc}, []int{srv.Port}, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("отмена: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := OpenWithFallbackContext(ctx, Options{Account: acc}, []int{freeUDPPort(t), freeUDPPort(t)}, 5*time.Second); err == nil {
		t.Fatal("отмена во время ожидания")
	}
}

func TestFallbackInputValidation(t *testing.T) {
	acc := goodAccount(t)
	unresolvable := *acc
	unresolvable.PeerEndpoint = "nope.invalid:1"
	broken := *acc
	broken.PeerEndpoint = "no-port"
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"seq nil": func() error { _, err := OpenWithFallbackContext(ctx, Options{}, []int{1}, time.Second); return err },
		"seq empty": func() error {
			_, err := OpenWithFallbackContext(ctx, Options{Account: acc}, nil, time.Second)
			return err
		},
		"seq broken": func() error {
			_, err := OpenWithFallbackContext(ctx, Options{Account: &broken}, []int{1}, time.Second)
			return err
		},
		"seq unresolvable": func() error {
			_, err := OpenWithFallbackContext(ctx, Options{Account: &unresolvable}, []int{1}, time.Second)
			return err
		},
		"par nil": func() error { _, err := OpenWithFallbackParallel(ctx, Options{}, []int{1}, time.Second, 2); return err },
		"par empty": func() error {
			_, err := OpenWithFallbackParallel(ctx, Options{Account: acc}, nil, time.Second, 2)
			return err
		},
		"par broken": func() error {
			_, err := OpenWithFallbackParallel(ctx, Options{Account: &broken}, []int{1}, time.Second, 2)
			return err
		},
		"par unresolvable": func() error {
			_, err := OpenWithFallbackParallel(ctx, Options{Account: &unresolvable}, []int{1}, time.Second, 2)
			return err
		},
		"ep nil": func() error {
			_, err := OpenWithFallbackEndpoints(ctx, Options{}, []string{"1.1.1.1:1"}, time.Second, 2)
			return err
		},
		"ep empty": func() error {
			_, err := OpenWithFallbackEndpoints(ctx, Options{Account: acc}, nil, time.Second, 2)
			return err
		},
		"open unresolvable": func() error { _, err := Open(Options{Account: &unresolvable}); return err },
	} {
		if call() == nil {
			t.Errorf("%s: принято", name)
		}
	}
}

func TestOpenWithFallbackParallelVerifiesUDP(t *testing.T) {
	srv := masquetest.StartWireGuard(t)
	acc := srv.Account(t)
	acc.PeerEndpoint = "localhost:1"
	ctx := context.Background()
	tn, err := OpenWithFallbackParallel(ctx, Options{Account: acc, VerifyUDP: true}, []int{freeUDPPort(t), srv.Port}, 5*time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	echoVia(t, tn)
	tn.Close()

	// Два живых адреса в одной пачке: проигравший закрывается. Оба клиента
	// с одним ключом шлют рукопожатие разом, и пир может отбросить их как
	// повтор (на Windows отметки времени грубые); WireGuard повторяет через
	// 5 с, поэтому срок с запасом на повтор.
	tn, err = OpenWithFallbackEndpoints(ctx, Options{Account: acc}, []string{srv.Addr, srv.Addr}, 15*time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	tn.Close()

	// Одиночная пачка — через последовательный перебор.
	tn, err = OpenWithFallbackParallel(ctx, Options{Account: acc}, []int{srv.Port}, 5*time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	tn.Close()

	bad := *acc
	bad.PeerPublicKey = "not-base64"
	if _, err := OpenWithFallbackEndpoints(ctx, Options{Account: &bad}, []string{srv.Addr}, time.Second, 0); err == nil {
		t.Fatal("битый ключ")
	}
	cctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := OpenWithFallbackEndpoints(cctx, Options{Account: acc}, []string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"}, 5*time.Second, 1); err == nil {
		t.Fatal("отмена во время пачки")
	}
}

type failBind struct {
	conn.Bind
	sends int
}

func (f *failBind) Send([][]byte, conn.Endpoint) error {
	f.sends++
	return errors.New("network down")
}

func TestObfuscationEdgeCases(t *testing.T) {
	if p := buildWGJunkPacket(); len(p) < wgJunkMinLen || len(p) > wgJunkMaxLen || (p[0] >= 1 && p[0] <= 4) {
		t.Fatalf("мусор %d", len(p))
	}
	if p := buildWGJunkPacketSized(0, -5); len(p) != 1 {
		t.Fatalf("минимальный мусор %d", len(p))
	}
	if buildDNSMimic("a..b") != nil || buildDNSMimic(strings.Repeat("x", 64)+".ru") != nil {
		t.Fatal("битое имя в DNS-имитации")
	}
	if buildMimicPacket(Mimic(99), "") != nil {
		t.Fatal("неизвестная имитация")
	}
	if buildMimicPacket(MimicQUIC, strings.Repeat("a", 5000)) != nil {
		t.Fatal("QUIC-имитация с огромным SNI")
	}
	if buildMimicPacket(MimicDNS, "") == nil {
		t.Fatal("DNS-имитация по умолчанию")
	}
	inner := &failBind{}
	if newObfuscatedBind(inner, Obfuscation{}) != conn.Bind(inner) {
		t.Fatal("пустая маскировка оборачивает bind")
	}
	init := make([]byte, wgHandshakeInitiationLen)
	init[0] = wgHandshakeInitiationType
	for _, obfs := range []Obfuscation{{Mimic: MimicDNS, Junk: 3}, {Junk: 3, JunkMin: 10, JunkMax: 5}} {
		fb := &failBind{}
		b := newObfuscatedBind(fb, obfs)
		_ = b.Send([][]byte{init}, nil)
		if fb.sends != 2 { // одна неудачная прелюдия, затем само рукопожатие
			t.Fatalf("%+v: отправок %d", obfs, fb.sends)
		}
	}
	if _, _, ok := WARPObfuscationProfile("nope"); ok {
		t.Fatal("неизвестный профиль")
	}
}

func TestVerifyMasquePeer(t *testing.T) {
	if verifyMasquePeer(nil, nil) == nil {
		t.Fatal("без сертификата")
	}
	if verifyMasquePeer([][]byte{{1, 2, 3}}, nil) == nil {
		t.Fatal("мусор вместо сертификата")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	if verifyMasquePeer([][]byte{der}, nil) == nil {
		t.Fatal("ключ не ECDSA")
	}
}
