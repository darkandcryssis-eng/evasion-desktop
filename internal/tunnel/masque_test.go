package tunnel_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/tunnel/masquetest"
	"github.com/fitting-1c/evasion/internal/warp"
)

func openTestMasque(t *testing.T, srv *masquetest.Server) *tunnel.Tunnel {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tn, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: srv.Account(t), Endpoint: srv.Addr})
	if err != nil {
		t.Fatalf("OpenMasque: %v", err)
	}
	t.Cleanup(func() { _ = tn.Close() })
	return tn
}

func echoThrough(t *testing.T, tn *tunnel.Tunnel) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := tn.DialContext(ctx, "tcp", masquetest.EchoAddr)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	msg := strings.Repeat("evasion-masque-", 200) // больше одного пакета
	go func() { _, _ = io.WriteString(c, msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("эхо через MASQUE: %v", err)
	}
}

func TestOpenMasqueCarriesTCPAndUDP(t *testing.T) {
	srv := masquetest.Start(t)
	tn := openTestMasque(t, srv)
	if tn.Transport() != "masque" || tn.Endpoint() != srv.Addr {
		t.Fatalf("transport=%q endpoint=%q", tn.Transport(), tn.Endpoint())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tn.WaitHandshake(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tn.ProbeUDP(ctx); err != nil {
		t.Fatalf("ProbeUDP: %v", err)
	}
	echoThrough(t, tn)
	if srv.ServerName() != warp.MasqueSNI {
		t.Fatalf("SNI %q", srv.ServerName())
	}
	if srv.ClientKey() == nil {
		t.Fatal("клиент не предъявил сертификат устройства")
	}
}

func TestOpenMasqueReconnectsAfterSessionLoss(t *testing.T) {
	srv := masquetest.Start(t)
	tn := openTestMasque(t, srv)
	srv.SetStatus(http.StatusServiceUnavailable)
	srv.DropSession()
	time.Sleep(700 * time.Millisecond) // хотя бы одна неудачная попытка
	srv.SetStatus(0)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if !srv.WaitSessions(ctx, 2) {
		t.Fatal("туннель не переподключился")
	}
	if err := tn.WaitHandshake(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		pctx, pcancel := context.WithTimeout(ctx, time.Second)
		err := tn.ProbeUDP(pctx)
		pcancel()
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("после переподключения UDP не идёт: %v", err)
		}
	}
	echoThrough(t, tn)
}

func TestOpenMasqueRejectsWrongEndpointKey(t *testing.T) {
	srv := masquetest.Start(t)
	other := masquetest.Start(t)
	acc := srv.Account(t)
	acc.EndpointPublicKey = other.PublicKeyPEM
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: acc, Endpoint: srv.Addr}); err == nil {
		t.Fatal("туннель поднялся на чужом ключе узла")
	}
}

func TestOpenMasqueReportsRefusal(t *testing.T) {
	srv := masquetest.Start(t)
	for _, code := range []int{http.StatusForbidden, http.StatusNoContent} {
		srv.SetStatus(code)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: srv.Account(t), Endpoint: srv.Addr})
		cancel()
		if err == nil {
			t.Fatalf("ответ %d принят как подключение", code)
		}
	}
}

func TestOpenMasqueValidatesInput(t *testing.T) {
	srv := masquetest.Start(t)
	ctx := context.Background()
	if _, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{}); err == nil {
		t.Fatal("без устройства")
	}
	bad := srv.Account(t)
	bad.Token = ""
	if _, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: bad}); err == nil {
		t.Fatal("битое устройство")
	}
	if _, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: srv.Account(t), Endpoint: "nohost"}); err == nil {
		t.Fatal("битый адрес узла")
	}
	acc := srv.Account(t)
	acc.IPv4 = acc.IPv6 // netstack не примет два одинаковых адреса не того типа
	if _, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: acc}); err == nil {
		t.Fatal("битые адреса интерфейса")
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	silent := pc.LocalAddr().String()
	defer pc.Close()
	if _, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: srv.Account(t), Endpoint: silent, DialTimeout: 300 * time.Millisecond}); err == nil {
		t.Fatal("молчащий узел")
	}
	if _, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: srv.Account(t), Endpoint: "[::1]:9", DialTimeout: 300 * time.Millisecond}); err == nil {
		t.Fatal("IPv6-узел без сервера")
	}
}

func TestOpenMasqueDefaultEndpointUsesAccount(t *testing.T) {
	srv := masquetest.Start(t)
	acc := srv.Account(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Узел по умолчанию — EndpointV4:443, где никого нет.
	_, err := tunnel.OpenMasque(ctx, tunnel.MasqueOptions{Account: acc, DialTimeout: 300 * time.Millisecond, MTU: 1280})
	if err == nil {
		t.Fatal("127.0.0.1:443 не должен отвечать")
	}
}

func TestMasqueTunnelCloseIsFinal(t *testing.T) {
	srv := masquetest.Start(t)
	tn := openTestMasque(t, srv)
	if err := tn.Close(); err != nil {
		t.Fatal(err)
	}
	_ = tn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := tn.WaitHandshake(ctx); err == nil {
		t.Fatal("закрытый туннель считается подключённым")
	}
	if c, err := tn.DialContext(ctx, "tcp", "1.1.1.1:443"); err == nil {
		c.Close()
		t.Fatal("соединение через закрытый туннель")
	}
}

func TestMasqueAccountKeyMismatchIsRejectedByValidate(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	acc := &warp.MasqueAccount{DeviceID: "d", Token: "t", PrivateKey: base64.StdEncoding.EncodeToString(der), EndpointPublicKey: "x", EndpointV4: "127.0.0.1"}
	if _, err := tunnel.OpenMasque(context.Background(), tunnel.MasqueOptions{Account: acc}); err == nil {
		t.Fatal("ключ узла не PEM")
	}
}
